package state

import (
	"database/sql"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// everyCell returns every value of every column of every table, internal
// columns included, as "table.column=value".
func everyCell(t *testing.T, s *Store) []string {
	t.Helper()
	var out []string
	for _, td := range Tables {
		rows, err := s.db.Query("SELECT * FROM " + quoteIdent(td.Name))
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]sql.NullString, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				out = append(out, fmt.Sprintf("%s.%s=%s", td.Name, cols[i], v.String))
			}
		}
		rows.Close()
	}
	return out
}

// With pseudonyms on, the engine hands the store pseudonyms in every
// identity field. The executable path of an agent process is the one value
// that still names the account, through its home directory: it must go
// through the caller's renderer before it is stored, so that no column of
// the database osquery reads holds the account name.
func TestNoStateColumnNamesTheAccount(t *testing.T) {
	const name, pseudo = "cnryacct", "u_484eea7a47ad3f1d"
	home := "/home/" + name
	s, _ := newStore(t)
	// What the daemon installs, reduced to its effect on this account.
	s.SetExeRenderer(func(user, userID, exe string) string {
		if user == pseudo && strings.HasPrefix(exe, home+"/") {
			return "~" + strings.TrimPrefix(exe, home)
		}
		return exe
	})
	u := &event.User{Name: pseudo, ID: pseudo}
	at := event.At(t0.Add(-time.Minute))
	mustApply(t, s,
		&event.Event{ID: "a1", TS: at, Kind: event.KindInventory, Type: event.TypeInventoryAsset, User: u,
			Asset: &event.Asset{ID: "a1", Kind: event.AssetAgent, CatalogID: "claude-code", Name: "Claude Code", Owner: pseudo,
				Scope: "user", Path: "~/.claude/settings.json", Telemetry: &event.Telemetry{Hooks: "missing"}}},
		&event.Event{ID: "p1", TS: at, Kind: event.KindPosture, Type: event.TypePostureCheck, User: u,
			Check: &event.Check{ID: "HB-COV-001", Title: "agent without hooks", Status: "fail", Severity: event.SevMedium, Owner: pseudo,
				Subject: "claude-code", Actual: "asset.catalog_id=claude-code; asset.telemetry.hooks=missing"}},
		&event.Event{ID: "d1", TS: at, Kind: event.KindDetection, Type: event.TypeDetectionFinding, User: u,
			Agent: &event.Agent{ID: "claude-code"}, Session: &event.Session{ID: "s1"},
			Detection: &event.Detection{RuleID: "HB-EXEC-001", Title: "t", Severity: event.SevHigh}},
		&event.Event{ID: "s1", TS: at, Kind: event.KindSummary, Type: event.TypeSessionSummary, User: u,
			Agent: &event.Agent{ID: "claude-code"}, Session: &event.Session{ID: "s1"}, Summary: &event.Summary{}},
	)
	if err := s.SetAgentProcesses([]AgentProcess{
		{PID: 4242, StartTime: t0.Add(-time.Hour), AgentID: "claude-code", User: pseudo, UserID: pseudo,
			Exe: home + "/.local/bin/claude", Flags: []string{"--dangerously-skip-permissions"}, SessionID: "s1"},
		{PID: 4243, StartTime: t0.Add(-time.Hour), AgentID: "codex", User: pseudo, UserID: pseudo, Exe: "/usr/local/bin/codex"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCoverage([]event.Coverage{{AgentID: "claude-code", User: pseudo, Hooks: "missing", Processes: 1, State: "blind"}}); err != nil {
		t.Fatal(err)
	}

	cells := everyCell(t, s)
	if len(cells) < 60 {
		t.Fatalf("only %d cells read: the tables were not filled", len(cells))
	}
	for _, c := range cells {
		if strings.Contains(c, name) || strings.Contains(c, "/home/") {
			t.Errorf("the account name or its home directory is stored: %s", c)
		}
	}
	exe := map[string]string{}
	for _, r := range mustQuery(t, s, "agent_processes", "pid", "exe", "user", "flags") {
		exe[r["pid"]] = r["exe"]
		if r["user"] != pseudo {
			t.Errorf("pid %s: user %q", r["pid"], r["user"])
		}
	}
	if exe["4242"] != "~/.local/bin/claude" {
		t.Errorf("exe of the process in the home directory = %q, want ~/.local/bin/claude as in the shipped records", exe["4242"])
	}
	if exe["4243"] != "/usr/local/bin/codex" {
		t.Errorf("a path outside any home was changed: %q", exe["4243"])
	}
}

// The renderer is the caller's code running on a path the monitored user
// chose. Whatever it does, the raw path must not reach the table and the
// process row must not be lost.
func TestExeRendererFailuresStoreNoRawPath(t *testing.T) {
	const raw = "/home/cnryacct/.local/bin/claude"
	for _, tc := range []struct {
		what   string
		render func(user, userID, exe string) string
		want   string
	}{
		{"no renderer: the path as given", nil, raw},
		{"renderer returns nothing", func(_, _, _ string) string { return "" }, ""},
		{"renderer panics", func(_, _, _ string) string { panic("boom") }, ""},
		{"renderer returns a path longer than a cell", func(_, _, _ string) string { return "~/" + strings.Repeat("a", 5000) }, "~/" + strings.Repeat("a", maxPath-2)},
		{"renderer gets the account as the store got it", func(user, userID, _ string) string { return user + "|" + userID }, "u_1|1000"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			s, _ := newStore(t)
			s.SetExeRenderer(tc.render)
			err := s.SetAgentProcesses([]AgentProcess{{PID: 7, StartTime: t0, AgentID: "claude-code", User: "u_1", UserID: "1000", Exe: raw,
				Flags: []string{"--dangerously-skip-permissions"}}})
			if err != nil {
				t.Fatalf("the process set was not written: %v", err)
			}
			rows := mustQuery(t, s, "agent_processes", "pid", "exe", "flags", "running")
			if len(rows) != 1 || rows[0]["pid"] != "7" || rows[0]["running"] != "1" || rows[0]["flags"] != "--dangerously-skip-permissions" {
				t.Fatalf("process row lost or changed: %v", rows)
			}
			if rows[0]["exe"] != tc.want {
				t.Errorf("exe = %.80q, want %.80q", rows[0]["exe"], tc.want)
			}
		})
	}
}
