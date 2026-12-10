package daemon

import (
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// Every reason hookcmd reports gets its own counter, the no-argument hook
// (a registration whose arguments never reach hawkbell) included; a near
// miss of one, or a code hookcmd never writes, stays "other".
func TestHookReasonKeyCoversEveryHookcmdReason(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	defer d.pipe.Close()
	r := &spoolRunner{d: d, standing: map[string]time.Time{}}
	for _, c := range []struct{ reason, key string }{
		{hookcmd.ReasonWorkerStart, hookcmd.ReasonWorkerStart},
		{hookcmd.ReasonWorkerTimeout, hookcmd.ReasonWorkerTimeout},
		{hookcmd.ReasonWorkerCrash, hookcmd.ReasonWorkerCrash},
		{hookcmd.ReasonBadReply, hookcmd.ReasonBadReply},
		{hookcmd.ReasonSpool, hookcmd.ReasonSpool},
		{hookcmd.ReasonRender, hookcmd.ReasonRender},
		{hookcmd.ReasonStdin, hookcmd.ReasonStdin},
		{hookcmd.ReasonNoArguments, hookcmd.ReasonNoArguments},

		{"hook_started_without_argument", "other"},
		{"hook_started_without_arguments_", "other"},
		{"hook_started_without_arguments\x00", "other"},
		{"HOOK_STARTED_WITHOUT_ARGUMENTS", "other"},
		{"hook_made_up", "other"},
		{"", "other"},
	} {
		if got := hookReasonKey(c.reason); got != c.key {
			t.Errorf("hookReasonKey(%q) = %q, want %q", c.reason, got, c.key)
		}
		before := d.board.get("hook_errors." + c.key)
		r.count([]spool.Problem{{Kind: "hook_error", Detail: c.reason}})
		if got := d.board.get("hook_errors." + c.key); got != before+1 {
			t.Errorf("%q: hook_errors.%s went from %d to %d, want one more", c.reason, c.key, before, got)
		}
	}
}
