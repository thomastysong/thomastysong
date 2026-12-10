package fleetgen

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// The state database evicts the rows a policy fails on last, so that a
// flood of harmless rows cannot push such a row out of a capped table and
// turn the policy green. For the policies that match flag names, state
// keeps its own copy of the names (it cannot import this package). This
// test holds the two together: a flag added to a policy here must also be
// added to internal/state/evict.go, and the other way round.
func sorted(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func TestStateEvictionKnowsPolicyFlags(t *testing.T) {
	keys := func(m map[string]string) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		return out
	}
	want := map[string][]string{
		"agent_processes": keys(bypassArgs),
		"agents":          keys(bypassSettings),
		"mcp_servers":     riskyMCPFlags,
		"extensions":      autorunFlags,
	}
	got := state.PolicyFlags()
	if len(got) != len(want) {
		t.Errorf("state.PolicyFlags() covers %d tables, the policies need %d", len(got), len(want))
	}
	for table, flags := range want {
		w := append([]string(nil), flags...)
		g := append([]string(nil), got[table]...)
		sort.Strings(w)
		sort.Strings(g)
		if !reflect.DeepEqual(g, w) {
			t.Errorf("%s: internal/state/evict.go protects\n  %q\nthe policy in this package fails on\n  %q\nmake the two lists equal",
				table, g, w)
		}
	}

	// The hooks policy covers the agents state keeps ahead of eviction.
	if g, w := state.HookAgents(), vocabularyOf(loadCatalog(t)).hookAgents; !reflect.DeepEqual(sorted(g), sorted(w)) {
		t.Errorf("agents: internal/state/evict.go protects unmanaged hooks of\n  %q\nthe hooks policy covers\n  %q\nmake the two lists equal", g, w)
	}
	// Both sides use one window: state protects rows for as long as the
	// policies here look back, never shorter.
	if DetectionLookback != state.PolicyLookback {
		t.Errorf("DetectionLookback %v, state.PolicyLookback %v", DetectionLookback, state.PolicyLookback)
	}

	// The policies still filter on the columns the eviction order reads.
	stock, _ := mustBuild(t, Options{}).Profile(ProfileStock)
	violation := map[string]string{}
	for _, p := range stock.Policies {
		violation[p.Key] = p.Violation
	}
	for _, c := range []struct{ policy, table, filter string }{
		{"no_bypass", "agent_processes", "flags"},
		{"no_bypass", "agents", "risk_flags"},
		{"no_bypass", "sessions", "permission_mode = 'bypass'"},
		{"no_risky_mcp", "mcp_servers", "risk_flags"},
		{"no_autorun_plant", "extensions", "kind = 'project_config'"},
		{"hooks_effective", "agents", "hooks != 'managed'"},
		{"no_high_detections_24h", "detections", "severity IN ('high', 'critical')"},
		{"no_critical_posture", "posture", "severity IN ('high', 'critical')"},
	} {
		v := violation[c.policy]
		if !strings.Contains(v, tbl(c.table)) || !strings.Contains(v, c.filter) {
			t.Errorf("policy %s no longer filters %s on %q; review that table's eviction order in internal/state:\n%s",
				c.policy, c.table, c.filter, v)
		}
	}
}
