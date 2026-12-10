package engine

import (
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// What the process monitor's labels on a running agent mean for the
// coverage statement. A run that skips hook trust (Codex
// --dangerously-bypass-hook-trust) runs hooks, so it is judged by what
// delivers; a root-observed hook-free start stays blind whatever
// user-written records say.

func TestCoverageOfLabelledRuns(t *testing.T) {
	cases := []struct {
		name   string
		labels map[string]string
		// records the run delivers after the process started
		hooks, log bool
		wait       time.Duration
		want       string
	}{
		{"hook trust skipped, hooks and log deliver", map[string]string{"hook_trust_bypassed": "true"}, true, true, 0, "covered"},
		{"hook trust skipped, hooks deliver", map[string]string{"hook_trust_bypassed": "true"}, true, false, 0, "partial"},
		{"hook trust skipped, only the log delivers", map[string]string{"hook_trust_bypassed": "true"}, false, true, 0, "partial"},
		{"hook trust skipped, nothing delivers yet", map[string]string{"hook_trust_bypassed": "true"}, false, false, 0, "partial"},
		{"hook trust skipped, nothing delivers for a long time", map[string]string{"hook_trust_bypassed": "true"}, false, false, BlindAfter + time.Second, "blind"},
		{"ordinary run, hooks and log deliver", nil, true, true, 0, "covered"},
		{"no hook dialect", map[string]string{"hook_free": "true"}, false, true, 0, "blind"},
		{"no hook dialect, a hook record claims otherwise", map[string]string{"hook_free": "true"}, true, true, 0, "blind"},
		{"no session log, hooks deliver", map[string]string{"persistence_free": "true"}, true, false, 0, "blind"},
		{"hook trust skipped and no session log", map[string]string{"hook_trust_bypassed": "true", "persistence_free": "true"}, true, false, 0, "blind"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(c *config.Config, o *Options) {
				o.Hooked = func(string, string) string { return "user" }
			})
			ps := procStart(820, userDev, tc.labels)
			ps.Agent = &event.Agent{ID: "codex"}
			h.ingest(ps)
			h.tick()
			h.advance(time.Second)
			if tc.hooks {
				h.ingest(hook(event.TypeToolPre, "ht", agent("codex"), shell("call_1", "ls")))
			}
			if tc.log {
				h.ingest(transcript(event.TypeToolPre, "ht", agent("codex"), shell("call_1", "ls")))
			}
			h.tick()
			h.advance(tc.wait)
			h.tick()
			var got string
			for _, c := range h.p.Coverage() {
				if c.AgentID == "codex" && c.User == "dev" {
					got = c.State
					if c.Processes != 1 {
						t.Errorf("processes %d, want 1", c.Processes)
					}
				}
			}
			if got != tc.want {
				t.Errorf("coverage state %q, want %q", got, tc.want)
			}
		})
	}
}
