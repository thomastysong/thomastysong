//go:build linux

package hookcmd

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// runHeld runs one supervised hook while this process holds the spool's
// lock, as any process of the account can, and releases the lock afterwards.
func runHeld(t *testing.T, s *sandbox, agent string, payload []byte, fault string, limit time.Duration) hookResult {
	t.Helper()
	unlock := holdLock(t, filepath.Join(s.spool, ".lock"))
	t.Setenv(envFault, fault)
	done := runSupervisedAsync(t, s, agent, bytes.NewReader(payload))
	// runSupervisedAsync clears the fault for its own callers.
	t.Setenv(envFault, fault)
	var r hookResult
	select {
	case r = <-done:
	case <-time.After(limit * 4):
		unlock()
		r = <-done
		healthPending.Wait()
		t.Fatalf("supervisor still running %v after start; it returned after %v once the lock was released", limit*4, r.dur)
	}
	unlock()
	healthPending.Wait()
	if r.code != 0 || len(r.stderr) != 0 {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
	return r
}

// A spool lock held by another process costs the records, as documented,
// but must not cost the agent the rest of the deadline on every call: the
// answer is final within milliseconds, and what the hook does afterwards
// has one short bound of its own.
func TestHeldSpoolLockCostsOneShortWait(t *testing.T) {
	saved := observeDeadline
	observeDeadline = ObserveDeadline // the shipped 2 s, not the tests' short one
	defer func() { observeDeadline = saved }()
	d := dialects[0]
	for _, c := range []struct {
		name, cfg, cmd string
		deadline       time.Duration
		want           func([]byte) bool
	}{
		{"observe", cfgObserve, "ls", ObserveDeadline, func(b []byte) bool { return len(b) == 0 }},
		{"guard-allow", cfgGuard, "ls -la", 5 * time.Second, func(b []byte) bool { return len(b) == 0 }},
		{"guard-ask", cfgGuard, "hawkbell-test-ask now", 5 * time.Second, func(b []byte) bool { return replyCarries(b, hookio.ActionAsk) }},
		{"guard-deny", cfgGuard, "hawkbell-test-block now", 5 * time.Second, func(b []byte) bool { return replyCarries(b, hookio.ActionDeny) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSandbox(t, c.cfg)
			r := runHeld(t, s, d.agent, d.payload(c.cmd), "", c.deadline)
			if !c.want(r.stdout) {
				t.Fatalf("reply %q", r.stdout)
			}
			if limit := c.deadline / 2 * raceSlowdown; r.dur > limit {
				t.Fatalf("took %v with the spool lock held, want under %v (deadline %v)", r.dur, limit, c.deadline)
			}
			// Nothing can be written while the lock is held, and nothing
			// is left waiting to be written once it is free.
			if l := s.lines(t); len(l) != 0 {
				t.Fatalf("%d spool lines written under a held lock", len(l))
			}
		})
	}
}

// A guard deadline shorter than the wait after the reply: the call ends
// within the deadline plus that wait, whatever the answer was.
func TestHeldSpoolLockShortGuardDeadline(t *testing.T) {
	d := dialects[0]
	s := newSandbox(t, "guard:\n  mode: advisory\n  max_response: block\n  deadline: 150ms\nrules:\n  dirs: [$RULES]\n")
	r := runHeld(t, s, d.agent, d.payload("hawkbell-test-ask now"), "", time.Second)
	if !replyCarries(r.stdout, hookio.ActionAsk) {
		t.Fatalf("reply %q", r.stdout)
	}
	// 250 ms more for a process that does not die at once, as before.
	if limit := (150*time.Millisecond + postReplyWait + 250*time.Millisecond) * raceSlowdown; r.dur > limit {
		t.Fatalf("took %v, want under %v", r.dur, limit)
	}
}

// A worker that never answers, with the spool lock held as well: the
// supervisor's answer, its health record and the second worker together
// cost the deadline plus one wait.
func TestGuardTimeoutWithHeldSpoolLock(t *testing.T) {
	for _, d := range dialects {
		t.Run(d.agent, func(t *testing.T) {
			s := newSandbox(t, cfgGuardCrash)
			r := runHeld(t, s, d.agent, d.payload("ls -la"), "first:hang@reply", 2*time.Second)
			assertFallback(t, d, true, r.stdout)
			// Deadline, the wait after the reply, and up to 250 ms each for
			// two killed workers to be reaped.
			if limit := (time.Second + postReplyWait + 600*time.Millisecond) * raceSlowdown; r.dur > limit {
				t.Fatalf("took %v, want under %v", r.dur, limit)
			}
			if acts := s.ofKind(t, event.KindActivity); len(acts) != 0 {
				t.Fatalf("%d activity records written under a held lock", len(acts))
			}
		})
	}
}
