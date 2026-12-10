package hookinstall

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

const (
	geminiSystemRel = "etc/gemini-cli/settings.json"
	geminiUserRel   = "home/dev/.gemini/settings.json"
)

// hooksConfigOf decodes the file with encoding/json, independently of this
// package's parser, and returns its hooksConfig member.
func hooksConfigOf(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, data)
	}
	hc, _ := doc["hooksConfig"].(map[string]any)
	return hc
}

// TestGeminiManagedInstallPinsHooksOn: Gemini CLI lets the system settings
// file outrank the user's and the project's, but only for keys it sets. A
// managed install therefore pins hooksConfig.enabled to true there, or one
// line in a repository's .gemini/settings.json switches the managed hooks
// off. Uninstall takes the pin away again and gives back the bytes it found.
func TestGeminiManagedInstallPinsHooksOn(t *testing.T) {
	c := testCatalog(t)
	t.Run("new file", func(t *testing.T) {
		o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
		p := only(t, mustPlan(t, c, o), "gemini-cli")
		if p.Action != ActionCreate {
			t.Fatalf("action %s (%s)", p.Action, p.Note)
		}
		if hc := hooksConfigOf(t, p.After); hc["enabled"] != true || len(hc) != 1 {
			t.Fatalf("hooksConfig = %v, want only enabled true\n%s", hc, p.After)
		}
		mustApply(t, []Plan{p})
		if s := stateOf(t, c, o, "gemini-cli"); s.Status != StatusManaged {
			t.Errorf("status %s (%s)", s.Status, s.Detail)
		}
		// A second install changes nothing.
		if p2 := only(t, mustPlan(t, c, o), "gemini-cli"); p2.Action != ActionUnchanged {
			t.Errorf("second install: %s (%s)", p2.Action, p2.Note)
		}
		// Uninstall removes the file hawkbell created.
		u := only(t, mustUnplan(t, c, o), "gemini-cli")
		if u.Action != ActionRemove {
			t.Errorf("uninstall: %s (%s)\n%s", u.Action, u.Note, u.After)
		}
	})

	originals := map[string]string{
		"other keys, pretty":      "{\n  \"theme\": \"dark\",\n  \"mcpServers\": {\"x\": {\"command\": \"npx\"}}\n}\n",
		"other keys, tabs":        "{\n\t\"theme\": \"dark\"\n}\n",
		"other keys, compact":     `{"theme":"dark","general":{"vimMode":true}}`,
		"other keys, CRLF":        "{\r\n  \"theme\": \"dark\"\r\n}\r\n",
		"hooksConfig without key": "{\n  \"hooksConfig\": {\n    \"notifications\": false\n  },\n  \"theme\": \"dark\"\n}\n",
		"hooksConfig compact":     `{"hooksConfig":{"notifications":false,"disabled":[]},"theme":"dark"}`,
		"own hooks and telemetry": "{\n  \"hooks\": {\n    \"BeforeTool\": [\n      {\"hooks\": [{\"name\": \"acme\", \"type\": \"command\", \"command\": \"/opt/acme/check\"}]}\n    ]\n  },\n  \"telemetry\": {\"enabled\": false}\n}\n",
	}
	for name, orig := range originals {
		t.Run(name, func(t *testing.T) {
			for _, otel := range []string{"", "http://127.0.0.1:4319"} {
				if otel != "" && strings.Contains(orig, "telemetry") {
					continue
				}
				o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
				o.OTel = otel
				path := filepath.Join(o.Root, filepath.FromSlash(geminiSystemRel))
				writeFile(t, path, []byte(orig), 0o644)
				p := only(t, mustPlan(t, c, o), "gemini-cli")
				if p.Action != ActionMerge {
					t.Fatalf("action %s (%s)", p.Action, p.Note)
				}
				if hc := hooksConfigOf(t, p.After); hc["enabled"] != true {
					t.Fatalf("hooksConfig.enabled not pinned: %v\n%s", hc, p.After)
				}
				mustApply(t, []Plan{p})
				if s := stateOf(t, c, o, "gemini-cli"); s.Status != StatusManaged {
					t.Errorf("status %s (%s)", s.Status, s.Detail)
				}
				if p2 := only(t, mustPlan(t, c, o), "gemini-cli"); p2.Action != ActionUnchanged {
					t.Errorf("second install: %s (%s)", p2.Action, p2.Note)
				}
				u := only(t, mustUnplan(t, c, o), "gemini-cli")
				if u.Action != ActionMerge || !bytes.Equal(u.After, []byte(orig)) {
					t.Errorf("otel=%q: uninstall (%s) does not give the original bytes back\n--- got ---\n%q\n--- want ---\n%q", otel, u.Action, u.After, orig)
				}
			}
		})
	}

	t.Run("an administrator's off switch is left alone", func(t *testing.T) {
		o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
		path := filepath.Join(o.Root, filepath.FromSlash(geminiSystemRel))
		orig := "{\n  \"hooksConfig\": {\n    \"enabled\": false\n  }\n}\n"
		writeFile(t, path, []byte(orig), 0o644)
		p := only(t, mustPlan(t, c, o), "gemini-cli")
		if hc := hooksConfigOf(t, p.After); hc["enabled"] != false {
			t.Fatalf("install overrode hooksConfig.enabled false: %v", hc)
		}
		if !strings.Contains(p.Note, "hooksConfig.enabled is false") {
			t.Errorf("note does not say the hooks stay off: %s", p.Note)
		}
		mustApply(t, []Plan{p})
		if s := stateOf(t, c, o, "gemini-cli"); s.Status != StatusShadowed {
			t.Errorf("status %s (%s)", s.Status, s.Detail)
		}
		if u := only(t, mustUnplan(t, c, o), "gemini-cli"); !bytes.Equal(u.After, []byte(orig)) {
			t.Errorf("uninstall changed the administrator's switch:\n%s", u.After)
		}
	})

	t.Run("hostile shapes are left alone", func(t *testing.T) {
		for _, orig := range []string{
			`{"hooksConfig": "enabled"}`,
			`{"hooksConfig": ["enabled", true]}`,
			`{"hooksConfig": null}`,
			`{"hooksConfig": {"enabled": "false"}}`,
			`{"hooksConfig": {"enabled": 0}}`,
			`{"hooksConfig": {"enabled": null}}`,
		} {
			o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
			path := filepath.Join(o.Root, filepath.FromSlash(geminiSystemRel))
			writeFile(t, path, []byte(orig), 0o644)
			p := only(t, mustPlan(t, c, o), "gemini-cli")
			if p.Action != ActionMerge {
				t.Fatalf("%s: action %s (%s)", orig, p.Action, p.Note)
			}
			if !strings.Contains(p.Note, "hooksConfig") {
				t.Errorf("%s: note does not mention what was left: %s", orig, p.Note)
			}
			mustApply(t, []Plan{p})
			if u := only(t, mustUnplan(t, c, o), "gemini-cli"); !bytes.Equal(u.After, []byte(orig)) {
				t.Errorf("%s: uninstall gives %s", orig, u.After)
			}
		}
	})

	t.Run("only the managed tier of Gemini CLI", func(t *testing.T) {
		o := opts(t, "linux", event.ScopeUser, "gemini-cli")
		p := only(t, mustPlan(t, c, o), "gemini-cli")
		if hc := hooksConfigOf(t, p.After); hc != nil {
			t.Errorf("user scope writes hooksConfig: %v", hc)
		}
		for _, sc := range []event.Scope{event.ScopeManaged, event.ScopeUser} {
			for _, p := range mustPlan(t, c, opts(t, "linux", sc)) {
				if p.AgentID != "gemini-cli" && bytes.Contains(p.After, []byte("hooksConfig")) {
					t.Errorf("%s %s: hooksConfig written", p.AgentID, sc)
				}
			}
		}
	})

	t.Run("a file written before the pin", func(t *testing.T) {
		o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
		p := only(t, mustPlan(t, c, o), "gemini-cli")
		// Exactly the current entries, without hooksConfig.
		src, err := unpinHooksOn(p.After)
		if err != nil || bytes.Contains(src, []byte("hooksConfig")) {
			t.Fatalf("unpin: %v\n%s", err, src)
		}
		writeFile(t, p.Path, src, 0o644)
		s := stateOf(t, c, o, "gemini-cli")
		if s.Status != StatusModified || !strings.Contains(s.Detail, legacyPrefix) || !strings.Contains(s.Detail, "hooksConfig.enabled") {
			t.Errorf("status %s (%s), want modified, named as an earlier release's and naming the key", s.Status, s.Detail)
		}
		if s.Hash == "" {
			t.Error("no hash: an upgrade would not find the file")
		}
		p2 := only(t, mustPlan(t, c, o), "gemini-cli")
		if p2.Action != ActionMerge || !bytes.Equal(p2.After, p.After) {
			t.Errorf("reinstall: %s\n%s", p2.Action, p2.After)
		}
	})

	t.Run("comments are kept under Force", func(t *testing.T) {
		o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
		o.Force = true
		orig := "{\n  // house style\n  \"theme\": \"dark\", // keep\n  \"hooksConfig\": {\n    // nothing yet\n  }\n}\n"
		path := filepath.Join(o.Root, filepath.FromSlash(geminiSystemRel))
		writeFile(t, path, []byte(orig), 0o644)
		p := only(t, mustPlan(t, c, o), "gemini-cli")
		if p.Action != ActionMerge || !bytes.Contains(p.After, []byte(`"enabled": true`)) {
			t.Fatalf("action %s (%s)\n%s", p.Action, p.Note, p.After)
		}
		mustApply(t, []Plan{p})
		if u := only(t, mustUnplan(t, c, o), "gemini-cli"); !bytes.Equal(u.After, []byte(orig)) {
			t.Errorf("uninstall gives\n%s", u.After)
		}
	})
}

// TestGeminiStatusHookSwitches: what Gemini CLI's own switches do to an
// installed hook, per scope. hooksConfig.enabled is a boolean the system
// file wins when it sets it; hooksConfig.disabled is a list of hook names
// merged across every settings file, which no file can take an entry out of.
func TestGeminiStatusHookSwitches(t *testing.T) {
	c := testCatalog(t)
	named := func(names ...string) string {
		b, _ := json.Marshal(map[string]any{"hooksConfig": map[string]any{"disabled": names}})
		return string(b)
	}
	type file struct{ rel, body string }
	cases := []struct {
		name   string
		scope  event.Scope
		before []file // written before install
		after  []file // written after install
		want   string
		detail string
	}{
		{"managed, nothing else", event.ScopeManaged, nil, nil, StatusManaged, ""},
		{"managed, user lists the hook", event.ScopeManaged, nil, []file{{geminiUserRel, named("hawkbell")}}, StatusShadowed, ".gemini/settings.json"},
		{"managed, user lists it among others", event.ScopeManaged, nil, []file{{geminiUserRel, named("lint", "hawkbell", "fmt")}}, StatusShadowed, "hooksConfig.disabled"},
		{"managed, user lists another hook", event.ScopeManaged, nil, []file{{geminiUserRel, named("lint", "Hawkbell", "hawkbell ", "hawk")}}, StatusManaged, ""},
		{"managed, system lists the hook", event.ScopeManaged, []file{{geminiSystemRel, named("hawkbell")}}, nil, StatusShadowed, "this file"},
		// The pin outranks the user's switch for every hook.
		{"managed, user turns every hook off", event.ScopeManaged, nil, []file{{geminiUserRel, `{"hooksConfig": {"enabled": false}}`}}, StatusManaged, ""},
		// Gemini CLI calls includes on whatever the key holds: a string
		// silences every hook whose name occurs in it, an object none.
		{"managed, user list is one string", event.ScopeManaged, nil, []file{{geminiUserRel, `{"hooksConfig": {"disabled": "hawkbell"}}`}}, StatusShadowed, "hooksConfig.disabled"},
		{"managed, user string holds the name", event.ScopeManaged, nil, []file{{geminiUserRel, `{"hooksConfig": {"disabled": "lint,hawkbell,fmt"}}`}}, StatusShadowed, "hooksConfig.disabled"},
		{"managed, user string names another", event.ScopeManaged, nil, []file{{geminiUserRel, `{"hooksConfig": {"disabled": "hawk bell"}}`}}, StatusManaged, ""},
		{"managed, user list is an object", event.ScopeManaged, nil, []file{{geminiUserRel, `{"hooksConfig": {"disabled": {"hawkbell": true}}}`}}, StatusManaged, ""},
		{"managed, user list holds no strings", event.ScopeManaged, nil, []file{{geminiUserRel, `{"hooksConfig": {"disabled": [1, null, {"hawkbell": true}, ["hawkbell"]]}}`}}, StatusManaged, ""},
		{"managed, user file is not JSON", event.ScopeManaged, nil, []file{{geminiUserRel, `{"hooksConfig": {"disabled": ["hawkbell"`}}, StatusManaged, ".gemini/settings.json is not a JSON object"},
		{"user, own file lists the hook", event.ScopeUser, []file{{geminiUserRel, named("hawkbell")}}, nil, StatusShadowed, "this file"},
		{"user, system lists the hook", event.ScopeUser, []file{{geminiSystemRel, named("hawkbell")}}, nil, StatusShadowed, "etc/gemini-cli/settings.json"},
		{"user, system lists another hook", event.ScopeUser, []file{{geminiSystemRel, named("other")}}, nil, StatusUser, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", tc.scope, "gemini-cli")
			put := func(fs []file) {
				for _, f := range fs {
					writeFile(t, filepath.Join(o.Root, filepath.FromSlash(f.rel)), []byte(f.body), 0o644)
				}
			}
			put(tc.before)
			plans := mustPlan(t, c, o)
			mustApply(t, plans)
			put(tc.after)
			s := stateOf(t, c, o, "gemini-cli")
			if s.Status != tc.want {
				t.Errorf("status %s, want %s (%s)", s.Status, tc.want, s.Detail)
			}
			if tc.detail != "" && !strings.Contains(filepath.ToSlash(s.Detail), tc.detail) {
				t.Errorf("detail lacks %q: %s", tc.detail, s.Detail)
			}
			// What cannot be seen from these files is said, every time.
			for _, blind := range []string{"folder trust", "project settings", "GEMINI_CLI_SYSTEM_SETTINGS_PATH"} {
				if !strings.Contains(s.Detail, blind) {
					t.Errorf("detail does not list %q as not checked: %s", blind, s.Detail)
				}
			}
		})
	}

	t.Run("a hook without a name is listed by its command", func(t *testing.T) {
		o := opts(t, "linux", event.ScopeUser, "gemini-cli")
		plans := mustPlan(t, c, o)
		p := only(t, plans, "gemini-cli")
		var doc map[string]any
		if err := json.Unmarshal(p.After, &doc); err != nil {
			t.Fatal(err)
		}
		cmd := ""
		for _, groups := range doc["hooks"].(map[string]any) {
			for _, g := range groups.([]any) {
				for _, h := range g.(map[string]any)["hooks"].([]any) {
					hm := h.(map[string]any)
					delete(hm, "name")
					cmd, _ = hm["command"].(string)
				}
			}
		}
		doc["hooksConfig"] = map[string]any{"disabled": []string{cmd}}
		b, _ := json.Marshal(doc)
		writeFile(t, p.Path, b, 0o644)
		s := stateOf(t, c, o, "gemini-cli")
		if !strings.Contains(s.Detail, "hooksConfig.disabled") {
			t.Errorf("status %s: detail does not report the disabled list: %s", s.Status, s.Detail)
		}
	})

	t.Run("managed without a home says what it could not read", func(t *testing.T) {
		o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
		mustApply(t, mustPlan(t, c, o))
		o.Home = ""
		s := stateOf(t, c, o, "gemini-cli")
		if s.Status != StatusManaged || !strings.Contains(s.Detail, "user settings") {
			t.Errorf("status %s (%s)", s.Status, s.Detail)
		}
	})

	t.Run("a long list cannot hide the entry", func(t *testing.T) {
		// The list is read whole. A file past the JSON reader's own caps
		// is not read at all, and is reported as not checked instead of
		// passing for clean.
		for n, want := range map[int]string{2000: "hooksConfig.disabled in", 200000: "is not a JSON object hawkbell can read"} {
			o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
			mustApply(t, mustPlan(t, c, o))
			names := make([]string, 0, n+1)
			for i := 0; i < n; i++ {
				names = append(names, "x")
			}
			names = append(names, "hawkbell")
			writeFile(t, filepath.Join(o.Root, filepath.FromSlash(geminiUserRel)), []byte(named(names...)), 0o644)
			s := stateOf(t, c, o, "gemini-cli")
			if !strings.Contains(s.Detail, want) || (n == 2000) != (s.Status == StatusShadowed) {
				t.Errorf("%d names: status %s, detail lacks %q: %s", n, s.Status, want, s.Detail)
			}
		}
	})
}

// TestGeminiInstallNotes: the plan tells the operator the two things that
// stop an installed Gemini CLI hook without touching the file.
func TestGeminiInstallNotes(t *testing.T) {
	c := testCatalog(t)
	for _, sc := range []event.Scope{event.ScopeManaged, event.ScopeUser} {
		o := opts(t, "linux", sc, "gemini-cli")
		p := only(t, mustPlan(t, c, o), "gemini-cli")
		for _, want := range []string{"untrusted", "hooksConfig.disabled"} {
			if !strings.Contains(p.Note, want) {
				t.Errorf("%s: note lacks %q: %s", sc, want, p.Note)
			}
		}
	}
	// A list that already names the hook is reported at install time.
	o := opts(t, "linux", event.ScopeManaged, "gemini-cli")
	writeFile(t, filepath.Join(o.Root, filepath.FromSlash(geminiUserRel)), []byte(`{"hooksConfig":{"disabled":["hawkbell"]}}`), 0o644)
	p := only(t, mustPlan(t, c, o), "gemini-cli")
	if !strings.Contains(p.Note, "switched off") || !strings.Contains(filepath.ToSlash(p.Note), ".gemini/settings.json") {
		t.Errorf("note does not say the hook is already switched off: %s", p.Note)
	}
}

// TestCodexUserReinstallNote: Codex binds its trust to each hook's command
// and timeout. Rewriting entries the user had trusted makes Codex skip them
// without a word in non-interactive runs, so the plan must say so; an
// install that changes nothing must not cry wolf.
func TestCodexUserReinstallNote(t *testing.T) {
	c := testCatalog(t)
	const want = "trust them again"
	o := opts(t, "linux", event.ScopeUser, "codex")
	first := only(t, mustPlan(t, c, o), "codex")
	if strings.Contains(first.Note, want) {
		t.Errorf("first install talks about re-trusting: %s", first.Note)
	}
	if !strings.Contains(first.Note, "/hooks") {
		t.Errorf("first install does not mention trust: %s", first.Note)
	}
	mustApply(t, []Plan{first})
	if again := only(t, mustPlan(t, c, o), "codex"); again.Action != ActionUnchanged || strings.Contains(again.Note, want) {
		t.Errorf("unchanged install: %s: %s", again.Action, again.Note)
	}
	for name, mutate := range map[string]func(*Options){
		"timeout": func(o *Options) { o.Timeout = 5 },
		"binary":  func(o *Options) { o.Binary = "/opt/hawkbell/bin/hawkbell" },
	} {
		o2 := o
		mutate(&o2)
		p := only(t, mustPlan(t, c, o2), "codex")
		if p.Action != ActionMerge || !strings.Contains(p.Note, want) {
			t.Errorf("%s changed: %s: note does not ask for re-trust: %s", name, p.Action, p.Note)
		}
	}
	// Adding hawkbell to a hooks.json that held only the user's own hooks
	// changes none of hawkbell's entries: the first-install note is enough.
	o3 := opts(t, "linux", event.ScopeUser, "codex")
	path := targetPath(t, c, o3, "codex")
	writeFile(t, path, []byte(`{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/opt/acme/check"}]}]}}`), 0o644)
	if p := only(t, mustPlan(t, c, o3), "codex"); strings.Contains(p.Note, want) {
		t.Errorf("merge beside foreign hooks talks about re-trusting: %s", p.Note)
	}
	// The managed and system tiers need no trust.
	for _, sc := range []event.Scope{event.ScopeManaged, event.ScopeSystem} {
		om := opts(t, "linux", sc, "codex")
		mustApply(t, mustPlan(t, c, om))
		om.Timeout = 5
		for _, p := range mustPlan(t, c, om) {
			if strings.Contains(p.Note, want) {
				t.Errorf("%s: %s", sc, p.Note)
			}
		}
	}
}
