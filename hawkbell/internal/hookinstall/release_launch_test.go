package hookinstall

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestClaudeRefusalNeedsWhatRuns: install refuses a file only when every
// installation found is identified, run by a command found (Launched) and
// old. An installation no command leads to, or a command of unknown
// release seen outside the layouts searched (Elsewhere), keeps the file
// from being refused; the note says why. An Elsewhere command decides no
// event: an event every identified release knows is registered beside
// it.
func TestClaudeRefusalNeedsWhatRuns(t *testing.T) {
	c := testCatalog(t)
	home := homeFor("linux")
	npm := "/usr/lib/node_modules/@anthropic-ai/claude-code"
	runOld := Release{Version: "2.1.42", Path: npm, AdminOnly: true, Launched: true}
	idleOld := Release{Version: "2.1.42", Path: npm, AdminOnly: true}
	ownIdleOld := Release{Version: "2.1.42", Home: home, Path: home + "/.nvm/versions/node/v20.0.0/lib/node_modules/@anthropic-ai/claude-code"}
	aside := Release{Path: "/opt/node22/bin/claude", AdminOnly: true, Launched: true, Elsewhere: true}
	ownAside := Release{Home: home, Path: home + "/.nvm/versions/node/v20.0.0/bin/claude", Launched: true, Elsewhere: true}
	current := Release{Version: "2.1.341", Home: home, Path: home + "/.local/share/claude/versions/2.1.341", Launched: true}
	cases := []struct {
		name    string
		scope   event.Scope
		in      []Release
		refused bool
		skill   bool
		says    []string
		not     []string
	}{
		{"user: old and run", event.ScopeUser, []Release{runOld}, true, false, []string{"2.1.89", npm}, nil},
		{"user: old, nothing runs it", event.ScopeUser, []Release{idleOld}, false, false,
			[]string{"not refused although every Claude Code found is older than 2.1.89", "no command found leads to Claude Code 2.1.42 (" + npm + ")"}, nil},
		{"user: old and run, one in the home nothing runs", event.ScopeUser, []Release{runOld, ownIdleOld}, false, false,
			[]string{"no command found leads to Claude Code 2.1.42 (" + ownIdleOld.Path + ")"}, []string{"leads to Claude Code 2.1.42 (" + npm + ")"}},
		{"user: old and run, a command elsewhere", event.ScopeUser, []Release{runOld, aside}, false, false,
			[]string{"also seen: the Claude Code command at /opt/node22/bin/claude", "nothing is refused"}, []string{"not refused although"}},
		{"user: old and run, a command elsewhere in the home", event.ScopeUser, []Release{runOld, ownAside}, false, false,
			[]string{"also seen: the Claude Code command at " + ownAside.Path}, nil},
		{"user: only a command elsewhere", event.ScopeUser, []Release{aside}, false, false,
			[]string{"no Claude Code installation was found in the layouts searched, only the Claude Code command at /opt/node22/bin/claude"}, nil},
		{"user: a current release and a command elsewhere", event.ScopeUser, []Release{current, aside}, false, true,
			[]string{"is registered as well", "lowest release 2.1.341"}, nil},
		// The same command on the caller's PATH is the caller's: its
		// unknown release counts, and it is not said to lie outside.
		{"user: a command elsewhere that is also on the PATH", event.ScopeUser,
			[]Release{current, aside, {Home: home, Path: aside.Path, Launched: true}}, false, false,
			[]string{"the release of the Claude Code at /opt/node22/bin/claude could not be read"}, []string{"also seen"}},
		{"managed: admin-only old and run", event.ScopeManaged, []Release{runOld}, true, false, nil, nil},
		{"managed: admin-only old, nothing runs it", event.ScopeManaged, []Release{idleOld}, false, false,
			[]string{"no command found leads to"}, nil},
		{"managed: admin-only old and run, a command elsewhere", event.ScopeManaged, []Release{runOld, aside}, false, false,
			[]string{"also seen"}, nil},
		// A home's release alone never refuses a managed file: the note
		// about commands must not suggest it would.
		{"managed: an old release in a home, nothing runs it", event.ScopeManaged, []Release{ownIdleOld}, false, false,
			nil, []string{"not refused although"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", tc.scope, claudeAgent)
			o.Installed = found(tc.in...)
			p := only(t, mustPlan(t, c, o), claudeAgent)
			if tc.refused {
				if p.Action != ActionUnsupported || !p.ReleaseRefused {
					t.Fatalf("action %s, want a refusal (%s)", p.Action, p.Note)
				}
			} else if p.Action != ActionCreate || p.ReleaseRefused {
				t.Fatalf("action %s, want the file written (%s)", p.Action, p.Note)
			}
			if got := contains(p.After, skillEvent); got != tc.skill {
				t.Errorf("%s registered: %v, want %v (%s)", skillEvent, got, tc.skill, p.Note)
			}
			for _, s := range tc.says {
				if !strings.Contains(p.Note, s) {
					t.Errorf("note does not say %q:\n%s", s, p.Note)
				}
			}
			for _, s := range tc.not {
				if strings.Contains(p.Note, s) {
					t.Errorf("note says %q:\n%s", s, p.Note)
				}
			}
		})
	}
}

// TestElsewhereDecidesNoEvent: Status of a file written beside a current
// release and a command elsewhere is what install wrote, with nothing
// left unchecked because of that command; a caller that cannot tell such
// a command (no Elsewhere) gets the conservative view of an unknown
// release, never a file reported as modified.
func TestElsewhereDecidesNoEvent(t *testing.T) {
	c := testCatalog(t)
	home := homeFor("linux")
	current := Release{Version: "2.1.341", Home: home, Path: home + "/.local/share/claude/versions/2.1.341", Launched: true}
	aside := Release{Path: "/opt/node22/bin/claude", Launched: true, Elsewhere: true}
	o := opts(t, "linux", event.ScopeUser, claudeAgent)
	o.Installed = found(current, aside)
	p := only(t, mustPlan(t, c, o), claudeAgent)
	if !contains(p.After, skillEvent) {
		t.Fatalf("%s not registered beside 2.1.341 and a command elsewhere (%s)", skillEvent, p.Note)
	}
	mustApply(t, []Plan{p})
	s := stateOf(t, c, o, claudeAgent)
	if s.Status != StatusUser || strings.Contains(s.Detail, "/opt/node22/bin/claude") {
		t.Errorf("status %s (%s), want user without the command elsewhere", s.Status, s.Detail)
	}
	plain := aside
	plain.Elsewhere = false
	o.Installed = found(current, plain)
	s = stateOf(t, c, o, claudeAgent)
	if s.Status != StatusUser || !strings.Contains(s.Detail, "/opt/node22/bin/claude") {
		t.Errorf("status without Elsewhere %s (%s), want user with the command named as not checked", s.Status, s.Detail)
	}
}
