package engine

import (
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A hook result that cannot say how the call ended (Codex's PostToolUse
// payload for a shell command has the output and no status) takes the
// outcome of the session-log record that waited for it.
func TestHookResultTakesTheHeldTwinsOutcome(t *testing.T) {
	three := 3
	failed := &event.Outcome{Status: "error", ExitCode: &three, DurationMS: 41}
	post := func(src event.Source, o *event.Outcome) *event.Event {
		e := base(src, event.TypeToolPost, "oc", agent("codex"), shell("call_1", "cat /nonexistent; exit 3"))
		if o != nil {
			c := *o
			e.Outcome = &c
		}
		return e
	}
	cases := []struct {
		name       string
		feed       func(h *harness)
		wantStatus string
		wantExit   bool
	}{
		{"log held, hook does not know", func(h *harness) {
			h.ingest(post(event.SourceTranscript, failed), post(event.SourceHook, &event.Outcome{Status: "unknown"}))
		}, "error", true},
		{"log held, hook has no outcome at all", func(h *harness) {
			h.ingest(post(event.SourceTranscript, failed), post(event.SourceHook, nil))
		}, "error", true},
		{"log held, hook has an answer of its own", func(h *harness) {
			h.ingest(post(event.SourceTranscript, failed), post(event.SourceHook, &event.Outcome{Status: "ok"}))
		}, "ok", false},
		{"log held, hook was denied", func(h *harness) {
			h.ingest(post(event.SourceTranscript, failed), post(event.SourceHook, &event.Outcome{Status: "unknown", Decision: "deny"}))
		}, "unknown", false},
		{"log held and knows nothing either", func(h *harness) {
			h.ingest(post(event.SourceTranscript, &event.Outcome{Status: "unknown"}), post(event.SourceHook, &event.Outcome{Status: "unknown"}))
		}, "unknown", false},
		{"telemetry is not asked", func(h *harness) {
			h.ingest(post(event.SourceOTel, failed), post(event.SourceHook, &event.Outcome{Status: "unknown"}))
		}, "unknown", false},
		{"hook record processed before the log arrives", func(h *harness) {
			h.ingest(post(event.SourceHook, &event.Outcome{Status: "unknown"}))
			h.tick()
			h.advance(2 * time.Second)
			h.ingest(post(event.SourceTranscript, failed))
		}, "unknown", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			tc.feed(h)
			h.tick()
			h.advance(HoldFor + time.Second)
			h.tick()
			got := h.local.ofType(event.TypeToolPost)
			if len(got) != 1 || got[0].Source != event.SourceHook {
				t.Fatalf("want one hook record:\n%s", dump(got))
			}
			o := got[0].Outcome
			if o == nil {
				o = &event.Outcome{}
			}
			if o.Status != tc.wantStatus && !(tc.wantStatus == "unknown" && o.Status == "") {
				t.Errorf("status %q, want %q", o.Status, tc.wantStatus)
			}
			if (o.ExitCode != nil && *o.ExitCode == 3) != tc.wantExit {
				t.Errorf("exit code %v, want set=%v", o.ExitCode, tc.wantExit)
			}
		})
	}
}
