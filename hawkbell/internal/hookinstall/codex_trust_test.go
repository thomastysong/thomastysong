package hookinstall

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestCodexUserTrustRecord: Codex runs a user's hooks only after the user
// trusted them, and records that per hook under hooks.state in the user's
// config.toml. A config.toml with no such record at all means no hook of
// that user runs; Status says so instead of listing trust as unknowable.
// With records present it cannot tell whether they still match (Codex
// compares a hash), and says that.
func TestCodexUserTrustRecord(t *testing.T) {
	c := testCatalog(t)
	const never = "no trust record"
	const stale = "still matches"
	state := func(path string) string {
		return "[hooks.state.\"" + path + ":pre_tool_use:0:0\"]\ntrusted_hash = \"sha256:0000\"\n"
	}
	cases := []struct {
		name     string
		config   *string // nil: no config.toml
		want     string
		wantNot  string
		mustRead bool
	}{
		{"no config.toml", nil, never, stale, false},
		{"config.toml without hooks.state", ptr("model = \"gpt-5\"\n\n[otel]\nexporter = \"none\"\n"), never, stale, false},
		{"empty hooks.state", ptr("[hooks.state]\n"), never, stale, false},
		{"a record without a hash", ptr("[hooks.state.\"x:pre_tool_use:0:0\"]\nenabled = true\n"), never, stale, false},
		{"records present", ptr("model = \"gpt-5\"\n" + state("/home/dev/.codex/hooks.json")), stale, never, false},
		{"records for another file only", ptr(state("/home/dev/proj/.codex/hooks.json")), stale, never, false},
		{"config.toml is not TOML", ptr("[hooks.state\n"), "whether the user trusted", never, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", event.ScopeUser, "codex")
			plans := mustPlan(t, c, o)
			mustApply(t, plans)
			if tc.config != nil {
				writeFile(t, filepath.Join(filepath.Dir(only(t, plans, "codex").Path), "config.toml"), []byte(*tc.config), 0o644)
			}
			s := stateOf(t, c, o, "codex")
			// The registration is there and exact: the status stays user.
			if s.Status != StatusUser {
				t.Errorf("status %s (%s)", s.Status, s.Detail)
			}
			if !strings.Contains(s.Detail, tc.want) {
				t.Errorf("detail lacks %q: %s", tc.want, s.Detail)
			}
			if strings.Contains(s.Detail, tc.wantNot) {
				t.Errorf("detail claims %q: %s", tc.wantNot, s.Detail)
			}
		})
	}
	// The managed and system tiers need no trust: nothing about it there.
	for _, sc := range []event.Scope{event.ScopeManaged, event.ScopeSystem} {
		o := opts(t, "linux", sc, "codex")
		mustApply(t, mustPlan(t, c, o))
		for _, s := range states(t, c, o) {
			if s.AgentID == "codex" && (strings.Contains(s.Detail, never) || strings.Contains(s.Detail, stale)) {
				t.Errorf("%s: %s", sc, s.Detail)
			}
		}
	}
}

func ptr(s string) *string { return &s }
