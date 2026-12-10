package hookcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// recovered is the one activity record a call must leave when the worker
// that evaluated rules did not live to append it.
func recovered(t *testing.T, s *sandbox, mode string) *event.Event {
	t.Helper()
	acts := s.ofKind(t, event.KindActivity)
	if len(acts) != 1 {
		t.Fatalf("%d activity records, want exactly 1 (health: %v)", len(acts), healthReasons(s.ofKind(t, event.KindHealth)))
	}
	a := acts[0]
	if a.Type != event.TypeToolPre {
		t.Fatalf("record type %q, want %q", a.Type, event.TypeToolPre)
	}
	if a.Labels["hook_recovered"] != "1" || a.Labels["hook_mode"] != mode {
		t.Fatalf("labels %v, want hook_recovered=1 and hook_mode=%s", a.Labels, mode)
	}
	// No rule was evaluated for this record, and it must not say one was.
	for _, k := range []string{"guard_reply", "guard_rule", "guard_timeout", "hook_rules", "hook_state"} {
		if v, ok := a.Labels[k]; ok {
			t.Fatalf("recovered record carries %s=%s", k, v)
		}
	}
	if a.Outcome != nil && (a.Outcome.Decision != "" || a.Outcome.DecisionSource != "") {
		t.Fatalf("recovered record carries a decision: %+v", a.Outcome)
	}
	return a
}

// A worker that evaluates rules appends its records last. When it is
// killed at the deadline or dies before it answered, the call must still
// leave the record observe mode would have written: the supervisor answers
// for it and then has the payload recorded by a second worker that runs no
// rules. The agent is told the same as before.
func TestGuardTimeoutLeavesRecord(t *testing.T) {
	faults := []struct {
		fault  string
		reason string
	}{
		{"hang@eval", ReasonWorkerTimeout},        // an evaluation that does not end
		{"first:hang@reply", ReasonWorkerTimeout}, // stalled just before the answer
		{"kill@eval", ReasonWorkerCrash},          // died while evaluating
		{"first:goroutine-panic@parsed", ReasonWorkerCrash},
	}
	for _, d := range dialects {
		for _, f := range faults {
			t.Run(d.agent+"/"+f.fault, func(t *testing.T) {
				s := newSandbox(t, cfgGuardCrash)
				r := s.supervised(t, d.agent, d.payload("ls -la"), f.fault)
				if r.code != 0 || len(r.stderr) != 0 {
					t.Fatalf("exit %d stderr %q", r.code, r.stderr)
				}
				assertFallback(t, d, true, r.stdout)
				if limit := (time.Second + postReplyWait + 1500*time.Millisecond) * raceSlowdown; r.dur > limit {
					t.Fatalf("took %v, want under %v", r.dur, limit)
				}
				a := recovered(t, s, "guard")
				if a.Target == nil || a.Target.Command != "ls -la" {
					t.Fatalf("recovered record lost the command: %+v", a.Target)
				}
				// On a loaded machine a crash can lose the race with the
				// deadline; the reply and the record are the same.
				got := healthReasons(s.ofKind(t, event.KindHealth))
				if len(got) != 1 || (got[0] != f.reason && got[0] != ReasonWorkerTimeout) {
					t.Fatalf("health reasons %v, want [%s]", got, f.reason)
				}
			})
		}
	}
}

// The same for in-hook detection without guard: nothing is answered, and
// the record is still written.
func TestDetectTimeoutLeavesRecord(t *testing.T) {
	d := dialects[0]
	s := newSandbox(t, cfgDetect)
	r := s.supervised(t, d.agent, d.payload("ls -la"), "hang@eval")
	if r.code != 0 || len(r.stderr) != 0 || len(r.stdout) != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	recovered(t, s, "detect")
	if got := healthReasons(s.ofKind(t, event.KindHealth)); !slices.Equal(got, []string{ReasonWorkerTimeout}) {
		t.Fatalf("health %v", got)
	}
}

// What the second worker must not change.
func TestRecordOnlyWorkerNeighbours(t *testing.T) {
	d := dialects[0]
	me := platform.CurrentUser().Name

	t.Run("healthy guard call recorded once", func(t *testing.T) {
		s := newSandbox(t, cfgGuardCrash)
		r := s.supervised(t, d.agent, d.payload("hawkbell-test-ask now"), "")
		if r.code != 0 || len(r.stdout) == 0 {
			t.Fatalf("exit %d reply %q", r.code, r.stdout)
		}
		acts := s.ofKind(t, event.KindActivity)
		if len(acts) != 1 || acts[0].Labels["hook_recovered"] != "" || acts[0].Labels["guard_rule"] != "HB-TEST-002" {
			t.Fatalf("records %d labels %v", len(acts), acts[0].Labels)
		}
	})

	t.Run("second worker fails too", func(t *testing.T) {
		s := newSandbox(t, cfgGuardCrash)
		r := s.supervised(t, d.agent, d.payload("ls -la"), "hang@parsed")
		if r.code != 0 || len(r.stderr) != 0 {
			t.Fatalf("exit %d stderr %q", r.code, r.stderr)
		}
		assertFallback(t, d, true, r.stdout)
		if acts := s.ofKind(t, event.KindActivity); len(acts) != 0 {
			t.Fatalf("%d activity records from workers that hang before they parse", len(acts))
		}
		if got := healthReasons(s.ofKind(t, event.KindHealth)); !slices.Equal(got, []string{ReasonWorkerTimeout}) {
			t.Fatalf("health %v", got)
		}
		if limit := (time.Second + postReplyWait + 1500*time.Millisecond) * raceSlowdown; r.dur > limit {
			t.Fatalf("took %v, want under %v", r.dur, limit)
		}
	})

	t.Run("observe starts no second worker", func(t *testing.T) {
		// Its worker appends right after parsing: a second attempt would
		// meet whatever stopped the first.
		s := newSandbox(t, cfgObserve)
		r := s.supervised(t, d.agent, d.payload("ls -la"), "first:hang@parsed")
		if r.code != 0 || len(r.stdout) != 0 || len(r.stderr) != 0 {
			t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
		if acts := s.ofKind(t, event.KindActivity); len(acts) != 0 {
			t.Fatalf("%d activity records; observe mode must not start a second worker", len(acts))
		}
	})

	t.Run("answered then failed to append", func(t *testing.T) {
		s := newSandbox(t, cfgGuardCrash)
		r := s.supervised(t, d.agent, d.payload("hawkbell-test-block now"), "nospace")
		if r.code != 0 || len(r.stdout) == 0 {
			t.Fatalf("exit %d reply %q", r.code, r.stdout)
		}
		if got := healthReasons(s.ofKind(t, event.KindHealth)); !slices.Equal(got, []string{ReasonSpool}) {
			t.Fatalf("health %v", got)
		}
	})

	t.Run("excluded account", func(t *testing.T) {
		if me == "" {
			t.Skip("no account name")
		}
		s := newSandbox(t, cfgGuardCrash+"privacy:\n  exclude:\n    users: ["+me+"]\n")
		r := s.supervised(t, d.agent, d.payload("ls -la"), "first:hang@parsed")
		if r.code != 0 || len(r.stderr) != 0 {
			t.Fatalf("exit %d stderr %q", r.code, r.stderr)
		}
		if acts := s.ofKind(t, event.KindActivity); len(acts) != 0 {
			t.Fatalf("%d activity records of an excluded account", len(acts))
		}
	})

	t.Run("kill switch", func(t *testing.T) {
		s := newSandbox(t, cfgGuardCrash)
		if err := os.WriteFile(filepath.Join(s.dir, platform.KillSwitchName), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		r := s.supervised(t, d.agent, d.payload("ls -la"), "first:hang@reply")
		if r.code != 0 || len(r.stdout) != 0 || len(r.stderr) != 0 {
			t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
		}
		if l := s.lines(t); len(l) != 0 {
			t.Fatalf("%d spool lines with the kill switch on", len(l))
		}
	})
}

// --record-only run by hand: no rules, no decision, the label, and the mode
// label of the configuration.
func TestRecordOnlyWorker(t *testing.T) {
	d := dialects[0]
	s := newSandbox(t, cfgGuard)
	r := s.worker(t, OSEnv(), d.agent, d.payload("hawkbell-test-block now"), "--record-only")
	if r.code != exitOK || len(r.stdout) != 0 || len(r.stderr) != 0 {
		t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	recovered(t, s, "guard")
	// The same payload through a normal worker is blocked, so the reply
	// above was not a decision.
	s2 := newSandbox(t, cfgGuard)
	if r := s2.worker(t, OSEnv(), d.agent, d.payload("hawkbell-test-block now")); !bytes.Contains(r.stdout, []byte("deny")) {
		t.Fatalf("guard reply %q", r.stdout)
	}
}

// After the reply everything shares one bounded wait: the health records
// and the second worker run side by side. The second worker is given the
// wait; the health records wait for the spool's lock until healthLockMargin
// before its end and are then written without it, and the supervisor waits
// for them lateHealthWait past the end at most. Once the wait is spent
// nothing is started but the health record, the only count of a worker
// killed with its appends unfinished, which then does not wait for the
// lock at all.
func TestAfterReplyBudgetIsShared(t *testing.T) {
	s := newSandbox(t, cfgGuardCrash)
	cfg, _ := loadConfig(s.cfg)
	newSup := func() *supervisor {
		return &supervisor{o: opts{agent: "claude-code"}, env: OSEnv().withDefaults(), cfg: cfg, m: modeOf(cfg), t0: time.Now()}
	}
	// Both parts take as long as they are allowed: an append that never
	// returns and a worker that runs to the end it was given.
	block := make(chan struct{})
	// Each health append records until when it may wait for the lock, and
	// when it was called.
	type call struct{ until, at time.Time }
	var mu sync.Mutex
	var calls []call
	savedAppend := appendHealthBy
	appendHealthBy = func(_ *spool.Writer, _ *event.Event, until time.Time) error {
		mu.Lock()
		calls = append(calls, call{until, time.Now()})
		mu.Unlock()
		<-block
		return nil
	}
	defer func() {
		close(block)
		healthPending.Wait()
		appendHealthBy = savedAppend
	}()
	lastCall := func() (call, int) {
		mu.Lock()
		defer mu.Unlock()
		if len(calls) == 0 {
			return call{}, 0
		}
		return calls[len(calls)-1], len(calls)
	}

	sup := newSup()
	sup.note(ReasonWorkerTimeout, "test")
	var ends []time.Time
	sup.rerun = func(end time.Time) {
		ends = append(ends, end)
		time.Sleep(time.Until(end))
	}
	start := time.Now()
	sup.flush()
	took := time.Since(start)
	if len(ends) != 1 {
		t.Fatalf("second worker started %d times, want once", len(ends))
	}
	if d := ends[0].Sub(start); d < postReplyWait-20*time.Millisecond || d > postReplyWait+20*time.Millisecond {
		t.Fatalf("second worker was given %v, want %v", d, postReplyWait)
	}
	if c, n := lastCall(); n != 1 || !c.until.Equal(ends[0].Add(-healthLockMargin)) {
		t.Fatalf("health append %d times, waiting for the lock until %v; want once, until %v before the end of the wait %v", n, c.until, healthLockMargin, ends[0])
	}
	// The health append never returns: the wait, then lateHealthWait.
	want := postReplyWait + lateHealthWait
	if took < want-20*time.Millisecond || took > want+150*time.Millisecond*raceSlowdown {
		t.Fatalf("flush took %v, want about %v: the wait, then lateHealthWait for the health record", took, want)
	}

	// The worker's own appends used the time up: no second worker, and
	// the health record is tried without waiting for the lock.
	sup = newSup()
	sup.until = time.Now()
	sup.note(ReasonWorkerTimeout, "test")
	ran := false
	sup.rerun = func(time.Time) { ran = true }
	start = time.Now()
	sup.flush()
	took = time.Since(start)
	if ran {
		t.Fatal("with no time left a second worker ran")
	}
	if c, n := lastCall(); n != 2 || c.until.After(c.at) {
		t.Fatalf("health append %d times, the last one called at %v waiting for the lock until %v; want a second one that does not wait", n, c.at, c.until)
	}
	if took < lateHealthWait-20*time.Millisecond || took > lateHealthWait+100*time.Millisecond*raceSlowdown {
		t.Fatalf("with no time left flush took %v, want about %v for the health record", took, lateHealthWait)
	}
}
