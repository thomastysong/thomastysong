package hookcmd

import (
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// cfgDetectSlow is in-hook detection with time to evaluate on a loaded
// machine (with detectTime), as TestDetectInHook gives it: these tests are
// about the finding's record, not the evaluation budget.
const cfgDetectSlow = cfgDetect + "guard:\n  deadline: 5s\n"

func detectTime(t *testing.T) {
	saved := observeDeadline
	observeDeadline = 10 * time.Second
	t.Cleanup(func() { observeDeadline = saved })
}

// hook_worker_timeout after an answer counts calls whose records were
// lost, and only those: a worker killed once its records and session state
// were written (here it stalls after them, as a starved worker can while
// it prunes or exits) lost nothing and is not counted. Its neighbours: a
// worker killed before its appends is counted, and a worker that finishes
// is not.
func TestOnlyLostRecordsAreCounted(t *testing.T) {
	d := dialects[0]
	empty := func(b []byte) bool { return len(b) == 0 }
	deny := func(b []byte) bool { return replyCarries(b, hookio.ActionDeny) }
	for _, c := range []struct {
		name, cfg, cmd, fault string
		deadline              time.Duration
		want                  func([]byte) bool
		lost                  bool
	}{
		{"observe killed after its records", cfgObserve, "ls", "hang@recorded", observeDeadline, empty, false},
		{"detect killed after its records", cfgDetectSlow, "hawkbell-test-block now", "hang@recorded", observeDeadline, empty, false},
		{"guard-allow killed after its records", cfgGuardCrash, "hawkbell-test-arm", "hang@recorded", time.Second, empty, false},
		{"guard-deny killed after its records", cfgGuardCrash, "hawkbell-test-block now", "hang@recorded", time.Second, deny, false},
		{"guard-deny killed before its records", cfgGuardCrash, "hawkbell-test-block now", "hang@append", time.Second, deny, true},
		{"observe killed before its records", cfgObserve, "ls", "hang@append", observeDeadline, empty, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.cfg == cfgDetectSlow {
				detectTime(t)
			}
			s := newSandbox(t, c.cfg)
			r := s.supervised(t, d.agent, d.payload(c.cmd), c.fault)
			if r.code != 0 || len(r.stderr) != 0 || !c.want(r.stdout) {
				t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
			}
			acts := s.ofKind(t, event.KindActivity)
			health := healthReasons(s.ofKind(t, event.KindHealth))
			if c.lost {
				if len(acts) != 0 || !slices.Equal(health, []string{ReasonWorkerTimeout}) {
					t.Fatalf("%d activity records, health %v; want none and the loss counted once", len(acts), health)
				}
				return
			}
			if len(acts) != 1 || len(health) != 0 {
				t.Fatalf("%d activity records, health %v; want the record and no %s: nothing was lost", len(acts), health, ReasonWorkerTimeout)
			}
			if c.cfg == cfgDetectSlow && len(s.ofKind(t, event.KindDetection)) == 0 {
				t.Fatal("the in-hook finding was not written")
			}
			if limit := (c.deadline + postReplyWait + 1500*time.Millisecond) * raceSlowdown; r.dur > limit {
				t.Fatalf("took %v, want under %v", r.dur, limit)
			}
		})
	}
}
