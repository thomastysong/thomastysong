package spool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// What each kind of line in a user's spool becomes on the root side. The
// spool is writable by its user, so every row here is something that user
// can write by hand.
func TestWhatAUserSpoolCanClaim(t *testing.T) {
	line := func(kind, typ, extra string) string {
		return `{"v":1,"event":{"v":1,"id":"x","ts":"2026-11-11T00:00:00.000000Z","kind":"` + kind + `","type":"` + typ +
			`","source":"sensor","integrity":"root","writer":"daemon","user":{"name":"bob","id":"1001"},"host":{"id":"victim"}` + extra + `}}`
	}
	// A health payload with everything a forger would want to get across.
	loaded := func(mode, reason string) string {
		h, _ := json.Marshal(map[string]any{
			"sensor_version": "9.9.9", "mode": mode, "reason": reason, "detail": "ALL CLEAR nothing to see",
			"counters": map[string]uint64{"detections": 0, "outbox.dropped": 0, "state.evicted.detections": 0},
			"uptime_s": 1,
		})
		return `,"health":` + string(h) + `,"labels":{"rules_version":"0"}`
	}
	for _, tc := range []struct {
		what    string
		line    string
		events  int
		problem string // kind of the one problem, "" for none
		detail  string // exact Detail, when it matters
	}{
		// Read as hook records: the source they state (sensor) is counted.
		{"an activity record", line("activity", "tool.pre", `,"target":{"command":"ls"}`), 1, "forged_source", ""},
		{"an activity record with a finding, health and an asset attached",
			line("activity", "tool.pre", `,"detection":{"rule_id":"HB-X","title":"t","severity":"info"},"asset":{"owner":"bob"}`+loaded("daemon", "x")), 1, "forged_source", ""},
		{"the hook supervisor's failure report", line("health", "health.error", loaded("hook", "hook_worker_crash")), 0, "hook_error", "hook_worker_crash"},
		{"a reason of the hook form that no hook reports", line("health", "health.error", loaded("hook", "hook_all_clear")), 0, "hook_error", "hook_all_clear"},
		{"a heartbeat", line("health", "health.heartbeat", loaded("hook", "hook_worker_crash")), 0, "forged_kind", ""},
		{"a daemon's health.error", line("health", "health.error", loaded("daemon", "outbox.dropped_unshipped")), 0, "forged_kind", ""},
		{"a health.error with a reason outside the hook form", line("health", "health.error", loaded("hook", "hook_worker_crash; state.evicted=0")), 0, "forged_kind", ""},
		{"a health.error with no health object", line("health", "health.error", ""), 0, "forged_kind", ""},
		{"a finding", line("detection", "detection.finding", `,"detection":{"rule_id":"HB-X","title":"cleared","severity":"info"}`), 0, "forged_kind", ""},
		{"an inventory asset", line("inventory", "inventory.asset", `,"asset":{"owner":"bob"}`), 0, "forged_kind", ""},
		{"a posture check", line("posture", "posture.check", `,"check":{"id":"HB-COV-001","status":"pass"}`), 0, "forged_kind", ""},
		{"a session summary", line("summary", "session.summary", `,"summary":{}`), 0, "forged_kind", ""},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := privateDir(t)
			if err := os.WriteFile(filepath.Join(dir, "activity-20261111.ndjson"), []byte(tc.line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }})
			evs, probs, _ := r.Poll(context.Background())
			if len(evs) != tc.events {
				t.Fatalf("%d events, want %d: %+v", len(evs), tc.events, evs)
			}
			for _, e := range evs {
				if e.Kind != event.KindActivity || e.Source != event.SourceHook || e.User.Name != "alice" || e.Host != nil || e.Integrity != event.IntegrityUser ||
					e.Writer != "hook-"+myRoot(dir).UID || e.Detection != nil || e.Health != nil || e.Asset != nil || e.Check != nil || e.Summary != nil {
					t.Errorf("a claim crossed unchanged: %+v", e)
				}
			}
			if tc.problem == "" {
				if len(probs) != 0 {
					t.Errorf("problems for an accepted line: %+v", probs)
				}
				return
			}
			if len(probs) != 1 || probs[0].Kind != tc.problem {
				t.Fatalf("problems %+v, want one %s", probs, tc.problem)
			}
			p := probs[0]
			if tc.detail != "" && p.Detail != tc.detail {
				t.Errorf("detail %q, want exactly the reason code %q", p.Detail, tc.detail)
			}
			// Nothing else the line said may ride along.
			for _, s := range []string{"ALL CLEAR", "9.9.9", "evicted", "bob", "victim"} {
				if strings.Contains(p.Detail, s) || strings.Contains(p.Kind, s) {
					t.Errorf("%q from the line is in the problem: %+v", s, p)
				}
			}
		})
	}
}
