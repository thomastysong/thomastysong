package hookcmd

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// secondFlagPack is a second flag maintainer and the guard rule that needs
// its flag, so two hooks of one session can each set a flag of their own:
// neither hook's change may be lost.
const secondFlagPack = `pack: hooktest2
version: "2026.11.0"
rules:
  - id: HB-TEST-020
    title: Marker command that arms a second session flag
    description: Second flag maintainer for the hook's session state tests.
    kind: activity
    class: signal
    severity: info
    confidence: high
    maturity: experimental
    category: execution
    when:
      type: tool.pre
      tool.kind: shell
    match:
      shell.commands: hawkbell-test-arm2
    flags:
      set: [hawkbell_test_armed2]
      ttl: 30m
    emit: false
    tests:
      - name: arm
        event: { type: tool.pre, tool: { kind: shell, name: Bash }, target: { command: "hawkbell-test-arm2" } }
        expect: match
      - name: other
        event: { type: tool.pre, tool: { kind: shell, name: Bash }, target: { command: "ls" } }
        expect: no_match
  - id: HB-TEST-021
    title: Marker command guarded once the second flag is set
    description: Guard rule that depends on the second flag.
    kind: activity
    class: finding
    severity: medium
    confidence: high
    maturity: experimental
    category: execution
    when:
      type: tool.pre
      tool.kind: shell
    match:
      shell.commands: hawkbell-test-armed2
    flags:
      require: [hawkbell_test_armed2]
    response: ask
    tests:
      - name: armed
        event: { type: tool.pre, tool: { kind: shell, name: Bash }, target: { command: "hawkbell-test-armed2" } }
        flags: [hawkbell_test_armed2]
        expect: match
      - name: not armed
        event: { type: tool.pre, tool: { kind: shell, name: Bash }, target: { command: "hawkbell-test-armed2" } }
        expect: no_match
`

func newTwoFlagSandbox(t *testing.T) *sandbox {
	t.Helper()
	s := newSandbox(t, cfgGuard)
	if err := os.WriteFile(filepath.Join(s.rules, "hooktest2.yaml"), []byte(secondFlagPack), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// flagsKept checks, with two later hooks of the session, that both flags
// are in the saved state, and that no record says a state was dropped.
func flagsKept(t *testing.T, s *sandbox) {
	t.Helper()
	d := dialects[0]
	for _, c := range []struct{ cmd, rule string }{{"hawkbell-test-armed", "HB-TEST-011"}, {"hawkbell-test-armed2", "HB-TEST-021"}} {
		r := s.worker(t, OSEnv(), d.agent, d.payload(c.cmd))
		if !replyCarries(r.stdout, hookio.ActionAsk) {
			t.Errorf("%s: the flag one parallel hook set was lost (guard rule %s did not fire, reply %q; hook_state labels %v)", c.cmd, c.rule, r.stdout, stateLabels(t, s))
		}
	}
	for _, a := range s.ofKind(t, event.KindActivity) {
		if v := a.Labels["hook_state"]; v == "conflict" {
			t.Errorf("a hook's state was not saved (hook_state=%s on %s)", v, a.Type)
		}
	}
}

func stateLabels(t *testing.T, s *sandbox) map[string]int {
	out := map[string]int{}
	for _, a := range s.ofKind(t, event.KindActivity) {
		out[a.Labels["hook_state"]]++
	}
	return out
}

// pauseFirstEval arms the eval fault seam: the first evaluation of the
// test (the first hook's) calls hold, every other evaluation passes.
func pauseFirstEval(t *testing.T, hold func()) {
	saved := faultHook
	t.Cleanup(func() { faultHook = saved })
	var mu sync.Mutex
	first := true
	faultHook = func(stage string) {
		if stage != "eval" {
			return
		}
		mu.Lock()
		h := first
		first = false
		mu.Unlock()
		if h {
			hold()
		}
	}
}

// A hook whose evaluation ends close to its deadline, after a parallel
// hook of the session saved a newer state, has no time left to evaluate
// again before its answer. Its own change (here a flag) must not be
// dropped for that: it is saved on top of the newer state after the
// answer. Neither hook's flag may be lost, and the late hook's answer is
// still its own (proceed).
func TestLateHookKeepsItsStateChange(t *testing.T) {
	saved := exitFunc
	exitFunc = func(int) {} // the watchdog of the worker with --deadline
	t.Cleanup(func() { exitFunc = saved })
	d := dialects[0]
	s := newTwoFlagSandbox(t)
	deadline := time.Now().Add(1500 * time.Millisecond * raceSlowdown)
	reached, release := make(chan struct{}), make(chan struct{})
	pauseFirstEval(t, func() {
		close(reached)
		<-release
		// Resume with less than a retry's worth of time before the
		// deadline, as a hook on a loaded machine does.
		time.Sleep(time.Until(deadline.Add(-minRetryBudget / 2)))
	})
	aDone := make(chan hookResult, 1)
	go func() {
		aDone <- s.worker(t, OSEnv(), d.agent, d.payload("hawkbell-test-arm"), "--deadline", strconv.FormatInt(deadline.UnixNano(), 10))
	}()
	<-reached
	if r := s.worker(t, OSEnv(), d.agent, d.payload("hawkbell-test-arm2")); r.code != 0 || len(r.stdout) != 0 {
		t.Fatalf("arm2: exit %d reply %q", r.code, r.stdout)
	}
	close(release)
	if r := <-aDone; r.code != 0 || len(r.stdout) != 0 {
		t.Fatalf("arm: exit %d reply %q", r.code, r.stdout)
	}
	flagsKept(t, s)
}

// The state lock is busy for longer than a hook may wait for it before
// its answer (on a loaded machine another hook can hold it that long),
// and parallel hooks of the session keep saving newer states, so every
// round of the hook conflicts. Its change must not be dropped, nor saved
// without the lock over a parallel one: it is saved under the lock after
// the answer, once the lock is free. The parallel hooks' flag is kept too.
func TestBusyStateLockKeepsEveryChange(t *testing.T) {
	d := dialects[0]
	s := newTwoFlagSandbox(t)
	if err := os.MkdirAll(filepath.Join(s.spool, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	unlock, ok := tryLock(filepath.Join(s.spool, "state", stateLockName), 0)
	if !ok {
		t.Skip("no state lock on this platform")
	}
	var once sync.Once
	release := func() { once.Do(unlock) }
	t.Cleanup(release)
	saved := faultHook
	t.Cleanup(func() { faultHook = saved })
	var (
		mu       sync.Mutex
		inner    bool // a parallel hook is running inside the first one's seam
		answered bool // the first hook got to its answer
		rounds   int
	)
	faultHook = func(stage string) {
		mu.Lock()
		if inner {
			mu.Unlock()
			return
		}
		switch stage {
		case "reply":
			// The first hook has its answer: the lock holder lets go,
			// well inside the time a hook has after its answer.
			answered = true
			mu.Unlock()
			release()
			return
		case "eval":
			if answered || rounds >= 2*maxStateAttempts {
				mu.Unlock()
				return
			}
			rounds++
			inner = true
			mu.Unlock()
			// A parallel hook of the session saves a newer state while
			// this one evaluates.
			s.worker(t, OSEnv(), d.agent, d.payload("hawkbell-test-arm2"))
			mu.Lock()
			inner = false
		}
		mu.Unlock()
	}
	r := s.worker(t, OSEnv(), d.agent, d.payload("hawkbell-test-arm"))
	faultHook = saved
	if r.code != 0 || len(r.stdout) != 0 {
		t.Fatalf("arm: exit %d reply %q", r.code, r.stdout)
	}
	if rounds == 0 {
		t.Fatal("the seam never ran a parallel hook")
	}
	release()
	flagsKept(t, s)
}
