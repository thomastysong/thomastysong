package hookinstall

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestClaudeRefusedOnlyWhereIgnored: install writes nothing only where
// every installation that reads the file ignores it whole (before 2.1.89),
// and where a machine-wide file is concerned only when one of them is a
// machine-wide installation only the administrator can change. A release
// from 2.1.89 to 2.1.138 starts hawkbell without its arguments, which
// blocks nothing: the file is written and the note says what that release
// does with it.
func TestClaudeRefusedOnlyWhereIgnored(t *testing.T) {
	c := testCatalog(t)
	home := homeFor("linux")
	npm := "/usr/lib/node_modules/@anthropic-ai/claude-code"
	brew := "/home/linuxbrew/.linuxbrew/lib/node_modules/@anthropic-ai/claude-code"
	// Each is run by a command the search found (Launched).
	own := func(v string) Release {
		return Release{Version: v, Home: home, Path: home + "/.npm-global/lib/node_modules/@anthropic-ai/claude-code", Launched: true}
	}
	sys := func(v string) Release { return Release{Version: v, Path: npm, AdminOnly: true, Launched: true} }
	userOwned := func(v string) Release { return Release{Version: v, Path: brew, Launched: true} }
	cases := []struct {
		name    string
		scope   event.Scope
		in      map[string]Installed
		ignore  bool
		refused bool
		says    string // the note must say this
	}{
		{"user: own 2.1.120", event.ScopeUser, found(own("2.1.120")), false, false, claudeNoArgs},
		{"user: own 2.1.88", event.ScopeUser, found(own("2.1.88")), false, true, "ignores this settings file altogether, the user's own settings in it included"},
		{"user: own 2.1.89", event.ScopeUser, found(own("2.1.89")), false, false, claudeNoArgs},
		{"user: machine-wide 2.1.120", event.ScopeUser, found(sys("2.1.120")), false, false, claudeNoArgs},
		{"user: machine-wide 2.1.50 and own 2.1.120", event.ScopeUser, found(sys("2.1.50"), own("2.1.120")), false, false, "ignores this settings file altogether"},
		{"user: own 2.1.50, --ignore-release", event.ScopeUser, found(own("2.1.50")), true, false, "ignores this settings file altogether"},
		{"managed: machine-wide 2.1.120", event.ScopeManaged, found(sys("2.1.120")), false, false, claudeNoArgs},
		{"managed: machine-wide 2.1.50", event.ScopeManaged, found(sys("2.1.50")), false, true, "ignores this settings file altogether"},
		{"managed: machine-wide 2.1.50, --ignore-release", event.ScopeManaged, found(sys("2.1.50")), true, false, "ignores this settings file altogether"},
		{"managed: 2.1.50 in a prefix an account owns", event.ScopeManaged, found(userOwned("2.1.50")), false, false, brew},
		{"managed: 2.1.50 in a home", event.ScopeManaged, found(own("2.1.50")), false, false, "ignores this settings file altogether"},
		{"managed: account-owned and admin-only 2.1.50", event.ScopeManaged, found(userOwned("2.1.50"), sys("2.1.40")), false, true, brew},
		{"managed: admin-only 2.1.50, search incomplete", event.ScopeManaged, map[string]Installed{claudeAgent: {Releases: []Release{sys("2.1.50")}, Incomplete: "deadline"}}, false, false, npm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", tc.scope, claudeAgent)
			o.Installed, o.IgnoreRelease = tc.in, tc.ignore
			p := only(t, mustPlan(t, c, o), claudeAgent)
			if tc.refused {
				if p.Action != ActionUnsupported || len(p.After) != 0 || !strings.Contains(p.Note, "--ignore-release") {
					t.Fatalf("action %s, want a refusal that names the way out (%s)", p.Action, p.Note)
				}
			} else if p.Action != ActionCreate {
				t.Fatalf("action %s, want the file written (%s)", p.Action, p.Note)
			}
			if !strings.Contains(p.Note, tc.says) {
				t.Errorf("note does not say %q:\n%s", tc.says, p.Note)
			}
			for _, stale := range []string{"every hawkbell hook fails", "is refused"} {
				if strings.Contains(p.Note, stale) {
					t.Errorf("note claims %q:\n%s", stale, p.Note)
				}
			}
			if !tc.refused && len(p.Warnings) == 0 {
				t.Errorf("no warning for an installation the hooks do not work with:\n%s", p.Note)
			}
		})
	}
}

// TestReducedEventStaysInView: when an older installation keeps an event
// out of the file, the plan's warnings and the Status detail say so for as
// long as it lasts, with the installation's path and, for a machine-wide
// file, its home; a machine-wide file kept short by homes alone carries
// ReducedByHomeDetail. A file that has every event the installations know
// and nothing older nearby says nothing of the kind.
func TestReducedEventStaysInView(t *testing.T) {
	c := testCatalog(t)
	alice := Release{Version: "2.1.341", Home: "/home/alice", Path: "/home/alice/.local/share/claude/versions/2.1.341"}
	bob := Release{Version: "2.1.300", Home: "/home/bob", Path: "/home/bob/.local/share/claude/versions/2.1.300"}
	sysOld := Release{Version: "2.1.300", Path: "/usr/lib/node_modules/@anthropic-ai/claude-code", AdminOnly: true}
	sysNew := Release{Version: "2.1.341", Path: "/usr/lib/node_modules/@anthropic-ai/claude-code", AdminOnly: true}
	home := homeFor("linux")
	ownOld := Release{Version: "2.1.300", Home: home, Path: home + "/.local/share/claude/versions/2.1.300"}
	cases := []struct {
		name     string
		scope    event.Scope
		in       map[string]Installed
		reduced  bool     // the event is left out and must stay in view
		names    []string // the detail and the warning name these
		homeOnly bool     // ReducedByHomeDetail is in the detail
	}{
		{"managed: one account's older release", event.ScopeManaged, found(alice, bob), true, []string{bob.Path, "/home/bob", "2.1.300"}, true},
		{"managed: a machine-wide older release", event.ScopeManaged, found(alice, sysOld), true, []string{sysOld.Path}, false},
		{"user: the user's own older release", event.ScopeUser, found(sysNew, ownOld), true, []string{ownOld.Path}, false},
		{"managed: every release knows it", event.ScopeManaged, found(alice, sysNew), false, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", tc.scope, claudeAgent)
			o.Installed = tc.in
			p := only(t, mustPlan(t, c, o), claudeAgent)
			if p.Action != ActionCreate || contains(p.After, skillEvent) == tc.reduced {
				t.Fatalf("action %s, %s registered=%v (%s)", p.Action, skillEvent, contains(p.After, skillEvent), p.Note)
			}
			warned := strings.Join(p.Warnings, "\n")
			mustApply(t, []Plan{p})
			s := stateOf(t, c, o, claudeAgent)
			want := StatusManaged
			if tc.scope == event.ScopeUser {
				want = StatusUser
			}
			if s.Status != want {
				t.Errorf("status %s, want %s (%s)", s.Status, want, s.Detail)
			}
			if !tc.reduced {
				if strings.Contains(s.Detail, "is not registered because of") || strings.Contains(warned, skillEvent) {
					t.Errorf("nothing was left out, yet:\ndetail %q\nwarnings %q", s.Detail, warned)
				}
				return
			}
			for _, n := range append([]string{skillEvent}, tc.names...) {
				if !strings.Contains(s.Detail, n) {
					t.Errorf("detail does not name %q: %q", n, s.Detail)
				}
				if !strings.Contains(warned, n) {
					t.Errorf("warnings do not name %q: %q", n, warned)
				}
			}
			if got := strings.Contains(s.Detail, ReducedByHomeDetail); got != tc.homeOnly {
				t.Errorf("%q in the detail: %v, want %v (%q)", ReducedByHomeDetail, got, tc.homeOnly, s.Detail)
			}
			// Installing again changes nothing and keeps the warning.
			p = only(t, mustPlan(t, c, o), claudeAgent)
			if p.Action != ActionUnchanged || len(p.Warnings) == 0 {
				t.Errorf("reinstall: %s, warnings %q", p.Action, p.Warnings)
			}
		})
	}
}

// TestSearchedLayoutsNoted: the plan says where installations were looked
// for, since one installed anywhere else is not seen.
func TestSearchedLayoutsNoted(t *testing.T) {
	c := testCatalog(t)
	o := opts(t, "linux", event.ScopeUser, claudeAgent)
	o.Installed = map[string]Installed{claudeAgent: {Searched: "npm global roots and native version directories"}}
	p := only(t, mustPlan(t, c, o), claudeAgent)
	if !strings.Contains(p.Note, "npm global roots and native version directories") || !strings.Contains(p.Note, "not seen") {
		t.Errorf("note:\n%s", p.Note)
	}
}
