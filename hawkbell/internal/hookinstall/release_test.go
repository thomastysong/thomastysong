package hookinstall

import (
	"bytes"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

const (
	claudeAgent = "claude-code"
	skillEvent  = "PreSkillShellCommand"
)

// found is Options.Installed for Claude Code.
func found(rs ...Release) map[string]Installed {
	return map[string]Installed{claudeAgent: {Releases: rs}}
}

// hookEvents lists the event keys of a rendered JSON hook file, in order.
func hookEvents(t testing.TB, data []byte) []string {
	t.Helper()
	d, err := parseJSON(data)
	if err != nil {
		t.Fatalf("rendered file does not parse: %v\n%s", err, data)
	}
	_, hooks := d.root.member("hooks")
	if hooks == nil {
		return nil
	}
	var out []string
	for _, m := range hooks.members {
		out = append(out, m.key)
	}
	return out
}

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

func baselineNames(t testing.TB, dialect string) []string {
	t.Helper()
	d, ok := hookio.Get(dialect)
	if !ok {
		t.Fatalf("no dialect %s", dialect)
	}
	var out []string
	for _, he := range d.Events() {
		out = append(out, he.Name)
	}
	return out
}

// TestClaudeRegistrationFollowsRelease: the event only newer Claude Code
// releases know is registered exactly when every installation that reads
// the file is known to be new enough, and never on a guess.
func TestClaudeRegistrationFollowsRelease(t *testing.T) {
	c := testCatalog(t)
	home := homeFor("linux")
	npm := "/usr/lib/node_modules/@anthropic-ai/claude-code"
	cases := []struct {
		name  string
		scope event.Scope
		in    map[string]Installed
		want  bool   // the newer event is registered
		note  string // what the plan note must say
	}{
		{"nobody looked", event.ScopeManaged, nil, false, "was not looked up"},
		{"another agent was looked for", event.ScopeManaged, map[string]Installed{"codex": {Releases: []Release{{Version: "9.9.9"}}}}, false, "was not looked up"},
		{"nothing found", event.ScopeManaged, found(), false, "no Claude Code installation was found"},
		{"first release with the event", event.ScopeManaged, found(Release{Version: "2.1.332", Path: npm}), true, "2.1.332"},
		{"newer release", event.ScopeUser, found(Release{Version: "2.2.0", Path: home + "/.local/share/claude/versions/2.2.0", Home: home}), true, ""},
		{"release with a suffix", event.ScopeManaged, found(Release{Version: "v2.1.340-beta.1", Path: npm}), true, ""},
		{"release just before", event.ScopeManaged, found(Release{Version: "2.1.331", Path: npm}), false, npm},
		{"one of two is older", event.ScopeManaged, found(Release{Version: "2.1.340", Path: npm}, Release{Version: "2.1.200", Path: "/home/a/.local/share/claude/versions/2.1.200", Home: "/home/a"}), false, "/home/a/.local/share/claude/versions/2.1.200"},
		{"one release could not be read", event.ScopeManaged, found(Release{Version: "2.1.340", Path: npm}, Release{Path: "/usr/local/bin/claude"}), false, "/usr/local/bin/claude"},
		{"release is a word", event.ScopeManaged, found(Release{Version: "latest", Path: npm}), false, npm},
		{"release with a letter field", event.ScopeManaged, found(Release{Version: "2.1.x", Path: npm}), false, npm},
		{"release starts with a sign", event.ScopeManaged, found(Release{Version: "-2.1.400", Path: npm}), false, npm},
		{"release with a huge field", event.ScopeManaged, found(Release{Version: "999999999999999999999.1.1", Path: npm}), false, npm},
		{"release is 4 KiB of digits", event.ScopeManaged, found(Release{Version: strings.Repeat("9", 4096), Path: npm}), false, npm},
		{"search incomplete", event.ScopeManaged, map[string]Installed{claudeAgent: {Releases: []Release{{Version: "2.1.340", Path: npm}}, Incomplete: "the home /home/b could not be read"}}, false, "the home /home/b could not be read"},
		{"user scope: another user's old installation does not count", event.ScopeUser, found(Release{Version: "2.1.340", Home: home, Path: home + "/.local/bin/claude"}, Release{Version: "2.1.200", Home: "/home/other", Path: "/home/other/.local/bin/claude"}), true, ""},
		{"user scope: a machine-wide old installation counts", event.ScopeUser, found(Release{Version: "2.1.340", Home: home, Path: home + "/.local/bin/claude"}, Release{Version: "2.1.200", Path: npm}), false, npm},
		{"managed scope: every home counts", event.ScopeManaged, found(Release{Version: "2.1.340", Path: npm}, Release{Version: "2.1.200", Home: "/home/other", Path: "/home/other/.local/bin/claude"}), false, "/home/other/.local/bin/claude"},
	}
	base := baselineNames(t, "claude")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", tc.scope, claudeAgent)
			o.Installed = tc.in
			p := only(t, mustPlan(t, c, o), claudeAgent)
			if p.Action != ActionCreate {
				t.Fatalf("action %s (%s)", p.Action, p.Note)
			}
			got := hookEvents(t, p.After)
			for _, name := range base {
				if indexOf(got, name) < 0 {
					t.Errorf("%s is not registered: %v", name, got)
				}
			}
			i := indexOf(got, skillEvent)
			switch {
			case tc.want && i < 0:
				t.Errorf("%s is not registered although every installation knows it: %v\nnote: %s", skillEvent, got, p.Note)
			case tc.want && (i == 0 || got[i-1] != "PreToolUse"):
				t.Errorf("%s is not placed after PreToolUse: %v", skillEvent, got)
			case !tc.want && i >= 0:
				t.Errorf("%s is registered without proof that every installation knows it: %v", skillEvent, got)
			}
			if wantLen := len(base) + map[bool]int{true: 1}[tc.want]; len(got) != wantLen {
				t.Errorf("%d events registered, want %d: %v", len(got), wantLen, got)
			}
			if !strings.Contains(p.Note, tc.note) {
				t.Errorf("note does not say %q:\n%s", tc.note, p.Note)
			}
			if !tc.want && !strings.Contains(p.Note, skillEvent) {
				t.Errorf("note does not say that %s is left out:\n%s", skillEvent, p.Note)
			}
			// The control characters of a hostile release string must not
			// reach the note.
			if hasControl(p.Note) || len(p.Note) > 8192 {
				t.Errorf("note is not printable or is oversized (%d bytes)", len(p.Note))
			}
			// What install writes reads back as installed, with the same
			// knowledge.
			mustApply(t, []Plan{p})
			want := StatusManaged
			if tc.scope == event.ScopeUser {
				want = StatusUser
			}
			if s := stateOf(t, c, o, claudeAgent); s.Status != want {
				t.Errorf("status after install: %s (%s)", s.Status, s.Detail)
			}
			if again := only(t, mustPlan(t, c, o), claudeAgent); again.Action != ActionUnchanged {
				t.Errorf("second install: %s (%s)", again.Action, again.Note)
			}
		})
	}
}

// TestSkillEventHandler: the newer event gates a shell command, so it is
// registered like PreToolUse: synchronous, and fail-closed where that was
// asked for.
func TestSkillEventHandler(t *testing.T) {
	c := testCatalog(t)
	o := opts(t, "linux", event.ScopeManaged, claudeAgent)
	o.Guard, o.FailClosed = true, true
	o.Installed = found(Release{Version: "2.1.332", Path: "/usr/local/bin/claude"})
	p := only(t, mustPlan(t, c, o), claudeAgent)
	d, err := parseJSON(p.After)
	if err != nil {
		t.Fatal(err)
	}
	var pre, skill *handlerRef
	sc := scanHooks(d, kindGroups)
	for i := range sc.handlers {
		switch sc.handlers[i].event {
		case "PreToolUse":
			pre = &sc.handlers[i]
		case skillEvent:
			skill = &sc.handlers[i]
		}
	}
	if pre == nil || skill == nil {
		t.Fatalf("handlers missing:\n%s", p.After)
	}
	raw := func(h *handlerRef) []byte { return d.src[h.node.start:h.node.end] }
	if !bytes.Equal(raw(pre), raw(skill)) {
		t.Errorf("the skill handler differs from the PreToolUse handler:\n%s\n%s", raw(pre), raw(skill))
	}
	if !contains(raw(skill), `"onFailure": "block"`) || contains(raw(skill), `"async"`) {
		t.Errorf("handler is not synchronous and fail-closed:\n%s", raw(skill))
	}
}

// TestOtherDialectsIgnoreReleases: no other agent's registration depends
// on a release today.
func TestOtherDialectsIgnoreReleases(t *testing.T) {
	c := testCatalog(t)
	for _, agent := range []string{"codex", "copilot-cli", "gemini-cli", "cursor"} {
		for _, scope := range []event.Scope{event.ScopeManaged, event.ScopeUser} {
			o := opts(t, "linux", scope, agent)
			plain := only(t, mustPlan(t, c, o), agent)
			o.Installed = map[string]Installed{agent: {Releases: []Release{{Version: "0.0.1"}, {Version: "99.0.0"}, {}}, Incomplete: "x"}}
			with := only(t, mustPlan(t, c, o), agent)
			if plain.Action != with.Action || !bytes.Equal(plain.After, with.After) || plain.Note != with.Note {
				t.Errorf("%s %s: releases change the plan:\n%s\n%s", agent, scope, plain.Note, with.Note)
			}
		}
	}
	if got := ReleaseAware(c, nil); len(got) != 1 || got[0] != claudeAgent {
		t.Errorf("ReleaseAware(all) = %v", got)
	}
	if got := ReleaseAware(c, []string{"codex", "gemini-cli"}); len(got) != 0 {
		t.Errorf("ReleaseAware(codex, gemini-cli) = %v", got)
	}
	if got := ReleaseAware(c, []string{"claude-desktop", "nope", claudeAgent}); len(got) != 1 || got[0] != claudeAgent {
		t.Errorf("ReleaseAware(former name, unknown, id) = %v", got)
	}
}

// TestClaudeInstallNoteStatesOldestRelease: the note of every Claude Code
// plan names the oldest release the registration works with.
func TestClaudeInstallNoteStatesOldestRelease(t *testing.T) {
	c := testCatalog(t)
	for _, scope := range []event.Scope{event.ScopeManaged, event.ScopeUser} {
		for _, in := range []map[string]Installed{nil, found(), found(Release{Version: "2.1.332"})} {
			o := opts(t, "linux", scope, claudeAgent)
			o.Installed = in
			p := only(t, mustPlan(t, c, o), claudeAgent)
			if !strings.Contains(p.Note, "Claude Code "+claudeOldest+" or later") {
				t.Errorf("%s: the note does not state the oldest supported release:\n%s", scope, p.Note)
			}
		}
	}
}

// TestClaudeTooOld: a release from before the exec form runs a hook's
// command without its arguments, so hawkbell records only a health note
// there, and a release before 2.1.89 ignores the whole file. Install says
// so for every such installation, and writes nothing only where every
// installation ignores the file.
func TestClaudeTooOld(t *testing.T) {
	c := testCatalog(t)
	home := homeFor("linux")
	// Each is run by a command the search found (Launched).
	old := Release{Version: "2.1.42", Home: home, Path: home + "/.npm-global/lib/node_modules/@anthropic-ai/claude-code", Launched: true}
	cur := Release{Version: "2.1.340", Home: home, Path: home + "/.local/share/claude/versions/2.1.340", Launched: true}
	sysOld := Release{Version: "2.1.138", Path: "/usr/lib/node_modules/@anthropic-ai/claude-code", AdminOnly: true, Launched: true}
	sysIgn := Release{Version: "2.1.88", Path: "/usr/lib/node_modules/@anthropic-ai/claude-code", AdminOnly: true, Launched: true}
	cases := []struct {
		name    string
		scope   event.Scope
		in      map[string]Installed
		refused bool
		warn    string // path the note must name as too old; "" for no warning
	}{
		{"user: the only installation is too old", event.ScopeUser, found(old), true, old.Path},
		{"user: machine-wide and own installation too old", event.ScopeUser, found(old, sysOld), false, sysOld.Path},
		{"user: machine-wide and own installation ignore the file", event.ScopeUser, found(old, sysIgn), true, sysIgn.Path},
		{"user: an old installation beside a current one", event.ScopeUser, found(old, cur), false, old.Path},
		{"user: the first release with the exec form", event.ScopeUser, found(Release{Version: "2.1.139", Home: home, Path: home + "/.local/bin/claude", Launched: true}), false, ""},
		{"user: the release before it", event.ScopeUser, found(Release{Version: "2.1.138", Home: home, Path: home + "/.local/bin/claude", Launched: true}), false, home + "/.local/bin/claude"},
		{"user: the release before 2.1.89", event.ScopeUser, found(Release{Version: "2.1.88", Home: home, Path: home + "/.local/bin/claude", Launched: true}), true, home + "/.local/bin/claude"},
		{"user: too old, and one release unknown", event.ScopeUser, found(old, Release{Home: home, Path: home + "/bin/claude"}), false, old.Path},
		{"user: too old, search incomplete", event.ScopeUser, map[string]Installed{claudeAgent: {Releases: []Release{old}, Incomplete: "deadline"}}, false, old.Path},
		{"managed: only a user's installation is too old", event.ScopeManaged, found(old), false, old.Path},
		{"managed: the machine-wide installation is too old", event.ScopeManaged, found(sysOld), false, sysOld.Path},
		{"managed: the machine-wide installation ignores the file", event.ScopeManaged, found(sysIgn), true, sysIgn.Path},
		{"managed: machine-wide too old, a user's is current", event.ScopeManaged, found(sysOld, cur), false, sysOld.Path},
		{"managed: every installation too old", event.ScopeManaged, found(sysOld, old), false, sysOld.Path},
		{"managed: every installation ignores the file", event.ScopeManaged, found(sysIgn, old), true, sysIgn.Path},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", tc.scope, claudeAgent)
			o.Installed = tc.in
			p := only(t, mustPlan(t, c, o), claudeAgent)
			if tc.refused {
				if p.Action != ActionUnsupported || len(p.After) != 0 {
					t.Fatalf("action %s, want a refusal (%s)", p.Action, p.Note)
				}
			} else if p.Action != ActionCreate {
				t.Fatalf("action %s (%s)", p.Action, p.Note)
			}
			limit := claudeOldest
			if tc.refused {
				limit = claudeEventsSince
			}
			if tc.warn != "" && (!strings.Contains(p.Note, tc.warn) || !strings.Contains(p.Note, limit)) {
				t.Errorf("note does not name %s and %s:\n%s", tc.warn, limit, p.Note)
			}
			if tc.warn == "" && strings.Contains(p.Note, "is older than") {
				t.Errorf("unexpected warning:\n%s", p.Note)
			}
			if !tc.refused && contains(p.After, skillEvent) {
				t.Errorf("%s registered beside an installation that is too old or unknown", skillEvent)
			}
		})
	}

	// Entries that are already there are reported, not refused: nothing
	// would be written.
	o := opts(t, "linux", event.ScopeUser, claudeAgent)
	mustApply(t, mustPlan(t, c, o))
	o.Installed = found(old)
	p := only(t, mustPlan(t, c, o), claudeAgent)
	if p.Action != ActionUnchanged || !strings.Contains(p.Note, old.Path) {
		t.Errorf("existing entries with an old installation: %s (%s)", p.Action, p.Note)
	}
	s := stateOf(t, c, o, claudeAgent)
	if s.Status != StatusUser || !strings.HasPrefix(s.Detail, "Claude Code 2.1.42") || !strings.Contains(s.Detail, old.Path) || !strings.Contains(s.Detail, claudeOldest) {
		t.Errorf("status with an installation that is too old: %s %q", s.Status, s.Detail)
	}
	// Uninstall is never held back by a release.
	if u := only(t, mustUnplan(t, c, o), claudeAgent); u.Action != ActionMerge && u.Action != ActionRemove {
		t.Errorf("uninstall: %s (%s)", u.Action, u.Note)
	}
}

// TestStatusFollowsRelease: a file that lacks an event every installation
// knows needs an update, a file that names an event some installation does
// not know is reported with that installation, and without knowledge of
// the installations neither is claimed.
func TestStatusFollowsRelease(t *testing.T) {
	c := testCatalog(t)
	npm := "/usr/lib/node_modules/@anthropic-ai/claude-code"
	newer := found(Release{Version: "2.1.332", Path: npm})
	for _, scope := range []event.Scope{event.ScopeManaged, event.ScopeUser} {
		t.Run(string(scope), func(t *testing.T) {
			installed := StatusManaged
			if scope == event.ScopeUser {
				installed = StatusUser
			}
			o := opts(t, "linux", scope, claudeAgent)
			path := targetPath(t, c, o, claudeAgent)
			mustApply(t, mustPlan(t, c, o))
			baseline := readBytes(t, path)

			// The file as releases before this one wrote it, on a machine
			// whose Claude Code knows the newer event.
			o.Installed = newer
			for _, given := range []bool{true, false} {
				so := o
				if !given {
					so.Binary = ""
				}
				s := stateOf(t, c, so, claudeAgent)
				if s.Status != StatusModified || !strings.HasPrefix(s.Detail, OtherReleaseDetail) ||
					!strings.Contains(s.Detail, skillEvent) || !strings.Contains(s.Detail, "install again") || s.Hash == "" {
					t.Errorf("binary given=%v: baseline file beside 2.1.332: %s %q", given, s.Status, s.Detail)
				}
			}
			p := only(t, mustPlan(t, c, o), claudeAgent)
			if p.Action != ActionMerge || !contains(p.After, skillEvent) {
				t.Fatalf("update: %s (%s)", p.Action, p.Note)
			}
			mustApply(t, []Plan{p})
			full := readBytes(t, path)
			if s := stateOf(t, c, o, claudeAgent); s.Status != installed {
				t.Errorf("after the update: %s %q", s.Status, s.Detail)
			}

			// An older Claude Code appears beside it. One that is also
			// older than the oldest supported release is named first, with
			// what it does with this file.
			for _, tc := range []struct{ version, starts, says string }{
				{"2.1.200", OtherReleaseDetail, "dialog"},
				{"2.1.100", "Claude Code 2.1.100", "ignores the whole"},
				{"2.1.100", "Claude Code 2.1.100", "ignores this settings file altogether"},
				{"2.1.100", "Claude Code 2.1.100", OtherReleaseDetail},
			} {
				oldPath := "/home/a/.npm-global/lib/node_modules/@anthropic-ai/claude-code"
				o.Installed = found(Release{Version: "2.1.340", Path: npm}, Release{Version: tc.version, Path: oldPath, Home: o.Home})
				s := stateOf(t, c, o, claudeAgent)
				if s.Status != StatusModified || !strings.HasPrefix(s.Detail, tc.starts) || !strings.Contains(s.Detail, tc.version) ||
					!strings.Contains(s.Detail, oldPath) || !strings.Contains(s.Detail, tc.says) {
					t.Errorf("file with the event beside %s: want it to start with %q and say %q: %s %q", tc.version, tc.starts, tc.says, s.Status, s.Detail)
				}
				p := only(t, mustPlan(t, c, o), claudeAgent)
				if p.Action != ActionMerge || contains(p.After, skillEvent) {
					t.Errorf("install beside %s: %s, event kept=%v", tc.version, p.Action, contains(p.After, skillEvent))
				}
			}

			// Without knowledge of the installations the file is neither
			// called outdated nor cut back, whichever form it has, and the
			// detail says what was not checked.
			for name, in := range map[string]map[string]Installed{
				"nobody looked":     nil,
				"nothing found":     found(),
				"release unknown":   found(Release{Path: "/usr/local/bin/claude"}),
				"search incomplete": {claudeAgent: {Releases: []Release{{Version: "2.1.340", Path: npm}}, Incomplete: "deadline"}},
			} {
				for form, data := range map[string][]byte{"with the event": full, "without the event": baseline} {
					writeFile(t, path, data, 0o644)
					o.Installed = in
					s := stateOf(t, c, o, claudeAgent)
					if s.Status != installed || !strings.Contains(s.Detail, "not checked") || !strings.Contains(s.Detail, skillEvent) {
						t.Errorf("%s, file %s: %s %q", name, form, s.Status, s.Detail)
					}
					if p := only(t, mustPlan(t, c, o), claudeAgent); p.Action != ActionUnchanged {
						t.Errorf("%s, file %s: install would %s", name, form, p.Action)
					}
				}
			}

			// A changed entry is tampering whatever the release.
			for form, data := range map[string][]byte{"with the event": full, "without the event": baseline} {
				i := bytes.LastIndex(data, []byte(`"hook",`))
				if i < 0 {
					t.Fatal("no args in the rendered file")
				}
				edited := append(append(append([]byte{}, data[:i]...), `"--debug", `...), data[i:]...)
				writeFile(t, path, edited, 0o644)
				for _, in := range []map[string]Installed{nil, newer, found(Release{Version: "2.1.200", Path: npm})} {
					o.Installed = in
					if s := stateOf(t, c, o, claudeAgent); s.Status != StatusModified || strings.HasPrefix(s.Detail, OtherReleaseDetail) {
						t.Errorf("hand-edited file %s: %s %q", form, s.Status, s.Detail)
					}
				}
			}

			// Uninstall removes the newer event's entry with the rest.
			writeFile(t, path, full, 0o644)
			o.Installed = nil
			u := only(t, mustUnplan(t, c, o), claudeAgent)
			if u.Action != ActionRemove {
				t.Errorf("uninstall: %s (%s)", u.Action, u.Note)
			}
		})
	}
}

// TestReleaseNotesAreBounded: a home can hold any number of planted
// installations; the note and the detail name a few and count the rest.
func TestReleaseNotesAreBounded(t *testing.T) {
	c := testCatalog(t)
	var rs []Release
	for i := 0; i < 5000; i++ {
		rs = append(rs, Release{Version: "2.1.1", Path: "/home/a/" + strings.Repeat("x", 200), Home: "/home/a"})
	}
	rs = append(rs, Release{Version: "2.1.340", Path: "/usr/local/bin/claude"})
	o := opts(t, "linux", event.ScopeManaged, claudeAgent)
	o.Installed = found(rs...)
	p := only(t, mustPlan(t, c, o), claudeAgent)
	if p.Action != ActionCreate || len(p.Note) > 8192 {
		t.Fatalf("action %s, note of %d bytes", p.Action, len(p.Note))
	}
	mustApply(t, []Plan{p})
	if s := stateOf(t, c, o, claudeAgent); len(s.Detail) > 8192 {
		t.Errorf("detail of %d bytes", len(s.Detail))
	}
}

// TestOtherHomesUnseen: when the homes of other users were not searched, a
// user's own file is still decided on what was found, and a machine-wide
// file, which every user's agent reads, is not.
func TestOtherHomesUnseen(t *testing.T) {
	c := testCatalog(t)
	for _, scope := range []event.Scope{event.ScopeManaged, event.ScopeUser} {
		o := opts(t, "linux", scope, claudeAgent)
		o.Installed = map[string]Installed{claudeAgent: {
			Releases:   []Release{{Version: "2.1.340", Path: "/usr/lib/node_modules/@anthropic-ai/claude-code"}},
			OtherHomes: "only the caller's home was searched",
		}}
		p := only(t, mustPlan(t, c, o), claudeAgent)
		if got, want := contains(p.After, skillEvent), scope == event.ScopeUser; got != want {
			t.Errorf("%s: %s registered=%v, want %v\n%s", scope, skillEvent, got, want, p.Note)
		}
		if scope != event.ScopeUser && !strings.Contains(p.Note, "only the caller's home was searched") {
			t.Errorf("%s: the note does not say why the event is left out:\n%s", scope, p.Note)
		}
	}
}
