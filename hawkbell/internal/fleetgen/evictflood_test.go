package fleetgen

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// Every shipped policy that reads a capped table must keep failing after
// that table is flooded past its cap with newer rows the policy does not
// fail on. This runs the generated policy SQL itself, before and after,
// so a violation the state eviction order does not know about (a value the
// policy fails on that the order treats as harmless) shows up here.
func TestShippedPoliciesSurviveTableFloods(t *testing.T) {
	if testing.Short() {
		t.Skip("fills each capped table past its cap")
	}
	c := mustBuild(t, Options{})
	stock := mustProfile(t, c, ProfileStock)
	other := &event.User{Name: "dev", ID: "1001"}
	type scenario struct {
		name   string
		policy string
		table  string
		plant  func(f *fixture) *event.Event // the violation, older than the flood
		filler func(f *fixture, i int) *event.Event
	}
	agentFill := func(f *fixture, i int) *event.Event {
		return f.agent(fmt.Sprintf("fill-%05d", i), "claude-code", event.AssetAgent, "managed")
	}
	scenarios := []scenario{
		{"hook-capable install with no hook state", "hooks_effective", "agents",
			func(f *fixture) *event.Event {
				e := f.asset(event.Asset{ID: "target", Kind: event.AssetAgent, Name: "claude-code", CatalogID: "claude-code",
					Path: "/usr/lib/node_modules/claude", Scope: event.ScopeSystem, Confidence: "high"})
				e.User = nil
				return e
			}, agentFill},
		{"hook-capable agent with hooks missing", "hooks_effective", "agents",
			func(f *fixture) *event.Event { return f.agent("target", "gemini-cli", event.AssetAgent, "missing") }, agentFill},
		{"hook-capable agent with user hooks only", "hooks_effective", "agents",
			func(f *fixture) *event.Event { return f.agent("target", "codex", event.AssetAgent, "user") }, agentFill},
		{"agent configured to bypass approvals", "no_bypass", "agents",
			func(f *fixture) *event.Event {
				return f.agent("target", "claude-code", event.AssetAgent, "managed", "bypass_permissions_default")
			}, agentFill},
		{"session in bypass mode", "no_bypass", "sessions",
			func(f *fixture) *event.Event { return f.summary("target", "bypass") },
			func(f *fixture, i int) *event.Event { return f.summary(fmt.Sprintf("fill-%05d", i), "default") }},
		{"unpinned MCP server", "no_risky_mcp", "mcp_servers",
			func(f *fixture) *event.Event { return f.mcp("target", false, "unpinned_package") },
			func(f *fixture, i int) *event.Event { return f.mcp(fmt.Sprintf("fill-%05d", i), true) }},
		{"planted auto-run task", "no_autorun_plant", "extensions",
			func(f *fixture) *event.Event { return f.ext("target", event.AssetProjectConfig, "autorun_task") },
			func(f *fixture, i int) *event.Event { return f.ext(fmt.Sprintf("fill-%05d", i), event.AssetSkill) }},
		{"high detection, the same account floods", "no_high_detections_24h", "detections",
			func(f *fixture) *event.Event { return f.detection("target", "HB-EXEC-001", event.SevHigh, 2*time.Hour) },
			func(f *fixture, i int) *event.Event {
				return f.detection(fmt.Sprintf("fill-%05d", i), "HB-NOISE-001", event.SevLow, time.Hour)
			}},
		{"high detection, another account floods", "no_high_detections_24h", "detections",
			func(f *fixture) *event.Event { return f.detection("target", "HB-EXEC-001", event.SevHigh, 2*time.Hour) },
			func(f *fixture, i int) *event.Event {
				e := f.detection(fmt.Sprintf("fill-%05d", i), "HB-NOISE-001", event.SevMedium, time.Hour)
				e.User = other
				return e
			}},
		{"high posture failure", "no_critical_posture", "posture",
			func(f *fixture) *event.Event { return f.check("HB-POST-HIGH", event.SevHigh) },
			func(f *fixture, i int) *event.Event { return f.check(fmt.Sprintf("HB-POST-LOW-%05d", i), event.SevLow) }},
	}
	run := func(t *testing.T, sc scenario, flood bool) []string {
		t.Helper()
		f := newFixture(t)
		f.healthy()
		target := sc.plant(f)
		target.TS = event.At(f.now.Add(-3 * time.Hour))
		if sc.table == "detections" {
			target.TS = event.At(f.now.Add(-2 * time.Hour))
		}
		f.apply(target)
		if flood {
			n := state.RowCaps()[sc.table] + 200
			for start := 0; start < n; start += 1000 {
				var evs []*event.Event
				for i := start; i < min(start+1000, n); i++ {
					e := sc.filler(f, i)
					if e.TS.Time.Before(f.now.Add(-time.Minute)) {
						e.TS = event.At(e.TS.Time.Add(time.Duration(i) * time.Millisecond))
					} else {
						e.TS = event.At(f.now.Add(time.Duration(i) * time.Millisecond))
					}
					evs = append(evs, e)
				}
				f.apply(evs...)
			}
		}
		path := f.close()
		var all []string
		for _, fl := range []flavour{atcFlavour, typedFlavour} {
			got := failing(policyResults(newEmu(t, path, fl), stock))
			all = append(all, fl.String()+":"+strings.Join(got, ","))
		}
		return all
	}
	for _, sc := range scenarios {
		t.Run(sc.name, func(t *testing.T) {
			want := []string{"atc:" + sc.policy, "typed:" + sc.policy}
			sort.Strings(want)
			before := run(t, sc, false)
			if strings.Join(before, " ") != strings.Join(want, " ") {
				t.Fatalf("planted violation alone: failing %v, want %v", before, want)
			}
			if after := run(t, sc, true); strings.Join(after, " ") != strings.Join(before, " ") {
				t.Errorf("after flooding %s past its cap: failing %v, before %v", sc.table, after, before)
			}
		})
	}
}
