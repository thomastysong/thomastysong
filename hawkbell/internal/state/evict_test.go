package state

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A row cap must not be a way to turn a fail-closed policy green: filling a
// table with rows no policy looks at must leave the rows a policy fails on
// in place, whoever writes the flood.

const floodExtra = 200

func count(t *testing.T, s *Store, where string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow("SELECT count(*) FROM "+where, args...).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", where, err)
	}
	return n
}

// violates runs the violation half of one of Policies the way osquery
// would, through the ATC views.
func violates(t *testing.T, db *sql.DB, policy string) bool {
	t.Helper()
	p, ok := PolicyByName(policy)
	if !ok {
		t.Fatalf("no policy %s", policy)
	}
	var n int
	if err := db.QueryRow("SELECT count(*) FROM (" + p.Violation + ")").Scan(&n); err != nil {
		t.Fatalf("%s: %v", policy, err)
	}
	return n > 0
}

func applyChunks(t *testing.T, s *Store, table string, evs []*event.Event) {
	t.Helper()
	for i := 0; i < len(evs); i += 1000 {
		mustApply(t, s, evs[i:min(i+1000, len(evs))]...)
		if n := count(t, s, table); n > RowCaps()[table] {
			t.Fatalf("%s exceeded its cap between batches: %d", table, n)
		}
	}
}

func TestDetectionFloodCannotHideHighFinding(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the detections table past its cap")
	}
	limit := RowCaps()["detections"]
	victim, dev := user("victim", "1001"), user("dev", "1000")
	flood := func(now time.Time, who *event.User, sev string, n int) []*event.Event {
		evs := make([]*event.Event, n)
		for i := range evs {
			// Every forged record has its own session, hence its own dedup
			// key and its own row, and is newer than the finding to hide.
			e := detectionEvent(fmt.Sprintf("f%05d", i), 0, "HB-NOISE-001", sev, fmt.Sprintf("k%05d", i), who, fmt.Sprintf("s%05d", i))
			e.TS = event.At(now.Add(-30*time.Minute + time.Duration(i)*time.Millisecond))
			evs[i] = e
		}
		return evs
	}
	for _, tc := range []struct {
		name     string
		genuine  string // severity of the finding recorded an hour ago; "" for none
		flooder  *event.User
		floodSev string
		wantKept bool // the genuine finding is still in the table
		wantFail bool // the policy still has a violating row
	}{
		{"another account floods medium findings", "high", dev, "medium", true, true},
		{"the same account floods low findings", "critical", victim, "low", true, true},
		{"another account's forged high findings keep the policy failing and the finding", "high", dev, "high", true, true},
		{"the same account's forged high findings keep the policy failing", "high", victim, "high", false, true},
		{"another account's flood leaves a medium finding alone", "medium", dev, "medium", true, false},
		{"a medium finding is ordinary and goes with the oldest", "medium", victim, "medium", false, false},
		{"nothing to hide: the flood alone is not a violation", "", dev, "info", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newStore(t)
			s.now = time.Now // the policy compares against SQLite's own clock
			now := time.Now()
			if tc.genuine != "" {
				e := detectionEvent("genuine", 0, "HB-EXEC-001", tc.genuine, "curl-bash", victim, "real")
				e.Integrity = event.IntegrityRoot
				e.TS = event.At(now.Add(-time.Hour))
				mustApply(t, s, e)
			}
			db := atcViews(t, s)
			if got := violates(t, db, "no_high_detections_24h"); got != (tc.genuine == "high" || tc.genuine == "critical") {
				t.Fatalf("before the flood: violation = %v", got)
			}
			applyChunks(t, s, "detections", flood(now, tc.flooder, tc.floodSev, limit+floodExtra))

			if n := count(t, s, "detections"); n != limit {
				t.Fatalf("detections = %d rows, want the cap %d", n, limit)
			}
			if kept := count(t, s, "detections WHERE event_id = 'genuine'") == 1; kept != tc.wantKept {
				t.Errorf("genuine %s finding kept = %v, want %v", tc.genuine, kept, tc.wantKept)
			}
			if got := violates(t, db, "no_high_detections_24h"); got != tc.wantFail {
				t.Errorf("policy violation after the flood = %v, want %v", got, tc.wantFail)
			}
			// Within one class the oldest rows still go first.
			if n := count(t, s, "detections WHERE event_id IN ('f00000', 'f00001')"); n != 0 {
				t.Errorf("the oldest flood rows survived (%d of 2) while newer ones were evicted", n)
			}
			if n := count(t, s, "detections WHERE event_id = ?", fmt.Sprintf("f%05d", limit+floodExtra-1)); n != 1 {
				t.Error("the newest flood row was evicted")
			}
			// What the cap dropped is counted, for the heartbeat.
			want := uint64(floodExtra)
			if tc.genuine != "" {
				want++
			}
			if got := s.Evicted(); got["detections"] != want || len(got) != 1 {
				t.Errorf("Evicted() = %v, want detections:%d only", got, want)
			}
		})
	}
}

func TestPostureFloodCannotHideHighFailure(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the posture table past its cap")
	}
	limit := RowCaps()["posture"]
	check := func(id, sev, subject, owner string, ts time.Duration) *event.Event {
		return &event.Event{
			ID: "p-" + subject, TS: at(ts), Kind: event.KindPosture, Type: event.TypePostureCheck,
			Check: &event.Check{ID: id, Status: "fail", Severity: sev, Subject: subject, Owner: owner, Title: "t"},
		}
	}
	for _, tc := range []struct {
		sev      string
		wantKept bool
	}{{"critical", true}, {"high", true}, {"medium", false}} {
		t.Run(tc.sev, func(t *testing.T) {
			s, _ := newStore(t)
			// The failure to hide is the oldest row when the flood arrives.
			mustApply(t, s, check("HB-POST-001", tc.sev, "/etc/claude-code/managed-settings.json", "", -time.Minute))
			evs := make([]*event.Event, limit+floodExtra)
			for i := range evs {
				evs[i] = check("HB-POST-020", "low", fmt.Sprintf("/home/dev/p/%05d/.mcp.json", i), "dev", 0)
			}
			applyChunks(t, s, "posture", evs)
			if n := count(t, s, "posture"); n != limit {
				t.Fatalf("posture = %d rows, want the cap %d", n, limit)
			}
			if kept := count(t, s, "posture WHERE check_id = 'HB-POST-001'") == 1; kept != tc.wantKept {
				t.Errorf("%s failure kept = %v, want %v", tc.sev, kept, tc.wantKept)
			}
			if got := violates(t, atcViews(t, s), "no_critical_posture"); got != tc.wantKept {
				t.Errorf("policy violation after the flood = %v, want %v", got, tc.wantKept)
			}
		})
	}
}

func TestSessionFloodCannotHideBypassSession(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the sessions table past its cap")
	}
	limit := RowCaps()["sessions"]
	summary := func(id, mode string, u *event.User, ts time.Duration) *event.Event {
		return &event.Event{
			ID: "sum-" + id, TS: at(ts), Kind: event.KindSummary, User: u, Agent: &event.Agent{ID: "claude-code"},
			Session: &event.Session{ID: id, PermissionMode: mode}, Summary: &event.Summary{},
		}
	}
	dev := user("dev", "1000")
	for _, mode := range []string{"bypass", "default"} {
		t.Run(mode, func(t *testing.T) {
			s, _ := newStore(t)
			mustApply(t, s, summary("the-session", mode, dev, -time.Hour))
			evs := make([]*event.Event, limit+floodExtra)
			for i := range evs {
				evs[i] = summary(fmt.Sprintf("forged-%05d", i), "default", dev, time.Duration(i)*time.Millisecond-time.Minute)
			}
			applyChunks(t, s, "sessions", evs)
			if n := count(t, s, "sessions"); n != limit {
				t.Fatalf("sessions = %d rows, want the cap %d", n, limit)
			}
			kept := count(t, s, "sessions WHERE session_ref = ?", SessionRef("1000", "claude-code", "the-session")) == 1
			if kept != (mode == "bypass") {
				t.Errorf("%s session kept = %v", mode, kept)
			}
		})
	}
}

func TestProcessFloodCannotHideBypassProcess(t *testing.T) {
	limit := RowCaps()["agent_processes"]
	live := func(base int, n int, start time.Time) []AgentProcess {
		out := make([]AgentProcess, n)
		for i := range out {
			out[i] = AgentProcess{PID: base + i, StartTime: start.Add(time.Duration(i) * time.Millisecond), AgentID: "claude-code", User: "dev", UserID: "1000"}
		}
		return out
	}
	for _, tc := range []struct {
		name     string
		flags    []string
		wantKept bool
	}{
		{"approvals switched off", []string{"--bare", "--dangerously-skip-permissions"}, true},
		{"another agent's bypass switch", []string{"--yolo"}, true},
		{"a flag no policy fails on", []string{"--bare"}, false},
		{"no flag", nil, false},
	} {
		t.Run(tc.name+"/exited", func(t *testing.T) {
			s, c := newStore(t)
			p := AgentProcess{PID: 77, StartTime: t0.Add(-time.Hour), AgentID: "claude-code", User: "dev", UserID: "1000", Flags: tc.flags}
			if err := s.SetAgentProcesses([]AgentProcess{p}); err != nil {
				t.Fatal(err)
			}
			// It exits, and more agent processes than the table holds start.
			c.add(2 * time.Minute)
			if err := s.SetAgentProcesses(live(1000, limit+floodExtra, c.now())); err != nil {
				t.Fatal(err)
			}
			if n := count(t, s, "agent_processes"); n != limit {
				t.Fatalf("agent_processes = %d rows, want the cap %d", n, limit)
			}
			if kept := count(t, s, "agent_processes WHERE pid = 77") == 1; kept != tc.wantKept {
				t.Errorf("exited process with flags %v kept = %v, want %v", tc.flags, kept, tc.wantKept)
			}
		})
		t.Run(tc.name+"/running", func(t *testing.T) {
			s, _ := newStore(t)
			// The oldest of more live processes than the table holds.
			p := AgentProcess{PID: 77, StartTime: t0.Add(-time.Hour), AgentID: "claude-code", User: "dev", UserID: "1000", Flags: tc.flags}
			if err := s.SetAgentProcesses(append(live(1000, limit+floodExtra, t0.Add(-time.Minute)), p)); err != nil {
				t.Fatal(err)
			}
			if n := count(t, s, "agent_processes"); n != limit {
				t.Fatalf("agent_processes = %d rows, want the cap %d", n, limit)
			}
			if kept := count(t, s, "agent_processes WHERE pid = 77 AND running = 1") == 1; kept != tc.wantKept {
				t.Errorf("running process with flags %v kept = %v, want %v", tc.flags, kept, tc.wantKept)
			}
		})
	}
}

func TestInventoryFloodCannotHideFlaggedAsset(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the inventory tables past their caps")
	}
	dev := user("dev", "1000")
	for _, tc := range []struct {
		name     string
		table    string
		target   event.Asset // the oldest row when the flood arrives
		filler   func(i int) event.Asset
		wantKept bool
	}{
		{
			name: "unpinned MCP server", table: "mcp_servers", wantKept: true,
			target: event.Asset{ID: "target", Kind: event.AssetMCPServer, Name: "x", RiskFlags: []string{"shell_wrapper", "unpinned_package"}},
			// The filler rows carry a flag too, one the policy does not fail on.
			filler: func(i int) event.Asset {
				return event.Asset{Kind: event.AssetMCPServer, Name: "f", RiskFlags: []string{"shell_wrapper"}}
			},
		},
		{
			name: "MCP server with a token in its URL", table: "mcp_servers", wantKept: true,
			target: event.Asset{ID: "target", Kind: event.AssetMCPServer, Name: "x", RiskFlags: []string{"token_in_url"}},
			filler: func(i int) event.Asset { return event.Asset{Kind: event.AssetMCPServer, Name: "f"} },
		},
		{
			name: "MCP server with a flag no policy fails on", table: "mcp_servers", wantKept: false,
			target: event.Asset{ID: "target", Kind: event.AssetMCPServer, Name: "x", RiskFlags: []string{"deprecated_transport"}},
			filler: func(i int) event.Asset { return event.Asset{Kind: event.AssetMCPServer, Name: "f"} },
		},
		{
			name: "planted auto-run file", table: "extensions", wantKept: true,
			target: event.Asset{ID: "target", Kind: event.AssetProjectConfig, Name: ".claude/settings.json", RiskFlags: []string{"autorun_hook"}},
			filler: func(i int) event.Asset {
				return event.Asset{Kind: event.AssetSkill, Name: "f", RiskFlags: []string{"autorun_hook"}}
			},
		},
		{
			name: "project file without an auto-run flag", table: "extensions", wantKept: false,
			target: event.Asset{ID: "target", Kind: event.AssetProjectConfig, Name: "AGENTS.md", RiskFlags: []string{"hidden_unicode"}},
			filler: func(i int) event.Asset { return event.Asset{Kind: event.AssetSkill, Name: "f"} },
		},
		{
			name: "agent whose hooks are missing", table: "agents", wantKept: true,
			target: event.Asset{ID: "target", Kind: event.AssetAgent, CatalogID: "claude-code", Telemetry: &event.Telemetry{Hooks: "missing"}},
			filler: func(i int) event.Asset {
				return event.Asset{Kind: event.AssetIDEExtension, CatalogID: "copilot", Telemetry: &event.Telemetry{Hooks: "unsupported"}}
			},
		},
		{
			name: "agent whose hooks a user switched off", table: "agents", wantKept: true,
			target: event.Asset{ID: "target", Kind: event.AssetAgent, CatalogID: "gemini-cli", Telemetry: &event.Telemetry{Hooks: "disabled"}},
			filler: func(i int) event.Asset {
				return event.Asset{Kind: event.AssetAgent, CatalogID: "claude-code", Telemetry: &event.Telemetry{Hooks: "managed"}}
			},
		},
		{
			name: "agent configured to skip approvals", table: "agents", wantKept: true,
			target: event.Asset{ID: "target", Kind: event.AssetAgent, CatalogID: "claude-code", RiskFlags: []string{"bypass_permissions_default"},
				Telemetry: &event.Telemetry{Hooks: "managed"}},
			filler: func(i int) event.Asset {
				return event.Asset{Kind: event.AssetAgent, CatalogID: "claude-code", RiskFlags: []string{"project_trusted"},
					Telemetry: &event.Telemetry{Hooks: "managed"}}
			},
		},
		{
			name: "agent with managed hooks and no bypass setting", table: "agents", wantKept: false,
			target: event.Asset{ID: "target", Kind: event.AssetAgent, CatalogID: "claude-code", RiskFlags: []string{"project_trusted"},
				Telemetry: &event.Telemetry{Hooks: "managed"}},
			filler: func(i int) event.Asset {
				return event.Asset{Kind: event.AssetIDEExtension, CatalogID: "copilot", Telemetry: &event.Telemetry{Hooks: "unsupported"}}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newStore(t)
			limit := RowCaps()[tc.table]
			mustApply(t, s, assetEvent(-time.Minute, tc.target, dev))
			evs := make([]*event.Event, limit+floodExtra)
			for i := range evs {
				a := tc.filler(i)
				a.ID = fmt.Sprintf("fill-%05d", i)
				evs[i] = assetEvent(0, a, dev)
			}
			applyChunks(t, s, tc.table, evs)
			if n := count(t, s, tc.table); n != limit {
				t.Fatalf("%s = %d rows, want the cap %d", tc.table, n, limit)
			}
			if kept := count(t, s, tc.table+" WHERE asset_id = 'target'") == 1; kept != tc.wantKept {
				t.Errorf("kept = %v, want %v", kept, tc.wantKept)
			}
		})
	}

	// A removed row is still the first to go, flagged or not.
	t.Run("removed rows go first", func(t *testing.T) {
		s, _ := newStore(t)
		limit := RowCaps()["mcp_servers"]
		risky := event.Asset{ID: "target", Kind: event.AssetMCPServer, Name: "x", RiskFlags: []string{"inline_secret"}}
		mustApply(t, s, assetEvent(0, risky, dev))
		risky.Change = event.ChangeRemoved
		mustApply(t, s, assetEvent(time.Second, risky, dev))
		evs := make([]*event.Event, limit)
		for i := range evs {
			evs[i] = assetEvent(0, event.Asset{ID: fmt.Sprintf("fill-%05d", i), Kind: event.AssetMCPServer, Name: "f"}, dev)
		}
		applyChunks(t, s, "mcp_servers", evs)
		if n := count(t, s, "mcp_servers WHERE asset_id = 'target'"); n != 0 {
			t.Error("a removed MCP server was kept while present ones were evicted")
		}
	})
}

// The flags named in the eviction order are whole list elements: a longer
// flag that merely contains one must not count.
func TestEvictionFlagsMatchWholeElements(t *testing.T) {
	s, c := newStore(t)
	limit := RowCaps()["agent_processes"]
	p := AgentProcess{PID: 77, StartTime: t0.Add(-time.Hour), AgentID: "a", Flags: []string{"--yes-always-not", "x--yolo"}}
	if err := s.SetAgentProcesses([]AgentProcess{p}); err != nil {
		t.Fatal(err)
	}
	c.add(2 * time.Minute)
	var procs []AgentProcess
	for i := 0; i < limit; i++ {
		procs = append(procs, AgentProcess{PID: 1000 + i, StartTime: c.now(), AgentID: "a"})
	}
	if err := s.SetAgentProcesses(procs); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, "agent_processes WHERE pid = 77"); n != 0 {
		t.Error("a look-alike flag protected its row from eviction")
	}
}

// Every table that a shipped policy reads names, in its eviction order, the
// column that policy filters on.
func TestEvictionOrderCoversPolicyColumns(t *testing.T) {
	for table, col := range map[string]string{
		"detections": "severity", "posture": "severity", "sessions": "permission_mode",
		"agent_processes": "flags", "agents": "hooks", "mcp_servers": "risk_flags", "extensions": "risk_flags",
	} {
		td, _ := Table(table)
		if !strings.Contains(td.evict, col) {
			t.Errorf("%s evicts by %q, which ignores %s", table, td.evict, col)
		}
	}
	for name, flags := range PolicyFlags() {
		if _, ok := Table(name); !ok || len(flags) == 0 {
			t.Errorf("PolicyFlags()[%q] = %v", name, flags)
		}
	}
}
