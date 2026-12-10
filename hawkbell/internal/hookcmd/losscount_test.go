package hookcmd

import (
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// A worker that has answered gets postReplyWait to append its records and
// is then killed. On a loaded machine (many hooks at once, the CPU taken by
// other work) an ordinary worker can need longer than that, and so can one
// whose appends wait for the spool's lock; here the worker stalls right
// before its appends. Its records are lost, and the loss must be counted:
// the supervisor writes its health record although the wait is spent.
// What the agent was told does not change.
func TestAnsweredWorkerKilledIsCounted(t *testing.T) {
	d := dialects[0]
	empty := func(b []byte) bool { return len(b) == 0 }
	deny := func(b []byte) bool { return replyCarries(b, hookio.ActionDeny) }
	for _, c := range []struct {
		name, cfg, cmd string
		deadline       time.Duration
		want           func([]byte) bool
	}{
		{"observe", cfgObserve, "ls", observeDeadline, empty},
		{"detect", cfgDetect, "ls", observeDeadline, empty},
		{"guard-allow", cfgGuardCrash, "ls -la", time.Second, empty},
		{"guard-deny", cfgGuardCrash, "hawkbell-test-block now", time.Second, deny},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSandbox(t, c.cfg)
			r := s.supervised(t, d.agent, d.payload(c.cmd), "hang@append")
			if r.code != 0 || len(r.stderr) != 0 || !c.want(r.stdout) {
				t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
			}
			if acts := s.ofKind(t, event.KindActivity); len(acts) != 0 {
				t.Fatalf("%d activity records from a worker killed before its appends", len(acts))
			}
			if got := healthReasons(s.ofKind(t, event.KindHealth)); !slices.Equal(got, []string{ReasonWorkerTimeout}) {
				t.Fatalf("health %v, want [%s]: a call whose records were lost must be counted", got, ReasonWorkerTimeout)
			}
			if limit := (c.deadline + postReplyWait + 1500*time.Millisecond) * raceSlowdown; r.dur > limit {
				t.Fatalf("took %v, want under %v", r.dur, limit)
			}
		})
	}

	// The neighbour: a worker that finishes in time leaves its record and
	// no health record. A call can only have been cut off once it had run
	// for the wait after the reply (a race-instrumented or starved worker
	// can take that long), so a faster one must have no health record.
	t.Run("healthy", func(t *testing.T) {
		s := newSandbox(t, cfgObserve)
		r := s.supervised(t, d.agent, d.payload("ls"), "")
		if r.code != 0 || len(r.stdout) != 0 {
			t.Fatalf("exit %d stdout %q", r.code, r.stdout)
		}
		acts := s.ofKind(t, event.KindActivity)
		health := healthReasons(s.ofKind(t, event.KindHealth))
		if len(health) != 0 && r.dur < postReplyWait {
			t.Fatalf("health %v from a call that took %v", health, r.dur)
		}
		if len(acts) > 1 || (len(acts) == 0 && !slices.Equal(health, []string{ReasonWorkerTimeout})) {
			t.Fatalf("%d activity records (health %v), want 1, or none and the loss counted", len(acts), health)
		}
	})
}
