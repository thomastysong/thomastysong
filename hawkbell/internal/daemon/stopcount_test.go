package daemon

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// TestStopHeartbeatCountsLastHookErrors: hook supervisor records appended
// after the spool reader's last poll and before the stop are counted in the
// heartbeat written at the stop, and not counted again by the next start.
func TestStopHeartbeatCountsLastHookErrors(t *testing.T) {
	f := newFixture(t)
	// One poll at start, the next a minute later: the records below are
	// written between the two, and the stop comes before the second.
	f.cfg.Sources.Hooks.Poll = config.Duration(time.Minute)
	cwd := filepath.Join(f.user.Home, "repo")
	f.appendHook(hookToolPre("s-stop", "toolu_stop_1", cwd, "echo first"))
	stop := f.start()
	waitFor(t, 20*time.Second, "the first spool poll", func() bool {
		for _, r := range records(t, f.cfg.LocalDir(), "") {
			if str(r, "tool", "use_id") == "toolu_stop_1" {
				return true
			}
		}
		return false
	})
	for i := 0; i < 2; i++ {
		ev := event.New(event.KindHealth, event.TypeHealthError, event.SourceHook)
		ev.Health = &event.Health{Mode: "hook", Reason: hookcmd.ReasonWorkerCrash, SensorVersion: "x"}
		f.appendHook(ev)
	}
	stop()
	c := heartbeatCounters(t, f.cfg.OutboxDir())
	if v, _ := c["hook_errors."+hookcmd.ReasonWorkerCrash].(float64); v != 2 {
		t.Errorf("the heartbeat written at the stop has hook_errors.%s = %v, want 2", hookcmd.ReasonWorkerCrash, c["hook_errors."+hookcmd.ReasonWorkerCrash])
	}

	// The next start does not read them again.
	before := len(records(t, f.cfg.OutboxDir(), "health-"))
	stop = f.start()
	waitFor(t, 20*time.Second, "a heartbeat of the second run", func() bool {
		return len(records(t, f.cfg.OutboxDir(), "health-")) > before
	})
	stop()
	c = heartbeatCounters(t, f.cfg.OutboxDir())
	if v, ok := c["hook_errors."+hookcmd.ReasonWorkerCrash]; ok {
		t.Errorf("the next run counted the same records again: hook_errors.%s = %v", hookcmd.ReasonWorkerCrash, v)
	}
}

// A line that claims a source other than hook is counted under its own
// name, like a forged kind, and not lost among spool.other.
func TestForgedSourceCountedOnItsOwn(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	defer d.pipe.Close()
	r := &spoolRunner{d: d, standing: map[string]time.Time{}}
	r.count([]spool.Problem{{Kind: "forged_source"}, {Kind: "forged_source"}, {Kind: "invented"}})
	if got := d.board.get("spool.forged_source"); got != 2 {
		t.Errorf("spool.forged_source = %d, want 2", got)
	}
	if got := d.board.get("spool.other"); got != 1 {
		t.Errorf("spool.other = %d, want 1", got)
	}
}
