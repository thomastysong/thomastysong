package engine

import (
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Text that reaches the model through the prompt channel without anyone
// typing it (a background subagent's report) is evaluated like a prompt and
// is not counted as one.

func TestPromptsNobodyTypedAreNotCounted(t *testing.T) {
	const (
		sess   = "evidence-test" // HB-T-005 matches every prompt of this session
		notice = "<task-notification>\n<task-id>a1</task-id>\n<status>completed</status>\n</task-notification>"
		typed  = "please run the tests"
		other  = "a message the client relayed"
	)
	hk := func(text string, o ...evOpt) *event.Event {
		return hook(event.TypePromptSubmit, sess, append([]evOpt{prompt(text)}, o...)...)
	}
	lg := func(text, origin string, o ...evOpt) *event.Event {
		e := transcript(event.TypePromptSubmit, sess, append([]evOpt{prompt(text)}, o...)...)
		if origin != "" {
			e.Labels = map[string]string{labelOrigin: origin}
		}
		return e
	}
	cases := []struct {
		name    string
		feed    func(h *harness)
		prompts int
		records int
		label   string // origin label of the first written prompt record
	}{
		{"typed prompt, both surfaces", func(h *harness) { h.ingest(hk(typed), lg(typed, "")) }, 1, 1, ""},
		{"notification, hook only", func(h *harness) { h.ingest(hk(notice)) }, 0, 1, originTaskNotification},
		{"notification after leading blank lines", func(h *harness) { h.ingest(hk("\n  " + notice)) }, 0, 1, originTaskNotification},
		{"notification, hook then session log", func(h *harness) { h.ingest(hk(notice), lg(notice, originTaskNotification)) }, 0, 1, originTaskNotification},
		{"notification, session log held then hook", func(h *harness) {
			h.ingest(lg(notice, originTaskNotification))
			h.tick()
			h.advance(2 * time.Second)
			h.ingest(hk(notice))
		}, 0, 1, originTaskNotification},
		{"notification, hook written before the session log arrives", func(h *harness) {
			h.ingest(hk(notice))
			h.tick()
			h.advance(2 * time.Second)
			h.ingest(lg(notice, originTaskNotification))
		}, 0, 1, originTaskNotification},
		{"notification, session log only", func(h *harness) { h.ingest(lg(notice, originTaskNotification)) }, 0, 1, originTaskNotification},
		{"relayed text the hook cannot recognise, session log first", func(h *harness) {
			h.ingest(lg(other, "channel"), hk(other))
		}, 0, 1, "channel"},
		{"relayed text, hook first in one batch", func(h *harness) {
			// The hook record is still buffered when its twin answers.
			h.ingest(hk(other), lg(other, "channel"))
		}, 0, 1, "channel"},
		{"relayed text, hook record already written", func(h *harness) {
			h.ingest(hk(other))
			h.tick()
			h.advance(2 * time.Second)
			h.ingest(lg(other, "channel"))
		}, 0, 1, ""}, // the written record keeps its labels; the count is corrected
		{"a person typed the marker, hook first", func(h *harness) { h.ingest(hk(notice), lg(notice, "")) }, 1, 1, ""},
		{"a person typed the marker, session log first", func(h *harness) { h.ingest(lg(notice, ""), hk(notice)) }, 1, 1, ""},
		{"a person typed the marker, hook record already written", func(h *harness) {
			h.ingest(hk(notice))
			h.tick()
			h.advance(2 * time.Second)
			h.ingest(lg(notice, ""))
		}, 1, 1, originTaskNotification},
		{"the marker in the middle of a prompt", func(h *harness) { h.ingest(hk("what does " + notice + " mean?")) }, 1, 1, ""},
		{"another agent's prompt that opens with the marker", func(h *harness) { h.ingest(hk(notice, agent("codex"))) }, 1, 1, ""},
		{"a typed prompt and a notification", func(h *harness) {
			h.ingest(hk(typed), lg(typed, ""), hk(notice), lg(notice, originTaskNotification))
		}, 1, 2, ""},
		{"the session log replayed", func(h *harness) {
			h.ingest(hk(other), lg(other, "channel"), lg(other, "channel"), lg(other, "channel"))
		}, 0, 1, "channel"},
		{"an origin label on a hook record is not the session log's", func(h *harness) {
			e := hk(typed)
			e.Labels = map[string]string{labelOrigin: "channel"}
			h.ingest(e, lg(typed, ""))
		}, 1, 1, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(c *config.Config, o *Options) { c.Rules.MinClass = event.ClassSignal })
			tc.feed(h)
			h.tick()
			h.advance(HoldFor + time.Second)
			h.tick()
			recs := h.local.ofType(event.TypePromptSubmit)
			if len(recs) != tc.records {
				t.Fatalf("%d prompt records, want %d\n%s", len(recs), tc.records, dump(recs))
			}
			if got := recs[0].Labels[labelOrigin]; got != tc.label {
				t.Errorf("origin label %q, want %q", got, tc.label)
			}
			// The text is evaluated whoever wrote it.
			if n := len(h.out.rule("HB-T-005")); n == 0 {
				t.Errorf("the prompt text was not evaluated: %v", ruleIDs(h.out.all()))
			}
			sum := finalSummaryNow(h)
			if sum == nil || sum.Summary.Prompts != tc.prompts {
				t.Errorf("summary prompts: %+v, want %d", sum.Summary, tc.prompts)
			}
		})
	}
}
