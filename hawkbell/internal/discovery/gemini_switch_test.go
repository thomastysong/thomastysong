package discovery

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
)

// geminiFixture is a machine with Gemini CLI installed for alice and
// hawkbell's hooks written the way `hooks install` writes them in scope.
func geminiFixture(t *testing.T, scope event.Scope) *fx {
	t.Helper()
	f := newFixture(t)
	f.file("/home/alice/.npm-global/lib/node_modules/@google/gemini-cli/package.json", `{"name":"@google/gemini-cli","version":"0.71.1"}`, 0o644)
	f.dir("/home/alice/.gemini")
	o := hookinstall.Options{Binary: "/usr/local/bin/hawkbell", Scope: scope, GOOS: "linux", Root: f.root, Home: "/home/alice", Agents: []string{"gemini-cli"}}
	for _, p := range installed(t, o) {
		if err := os.MkdirAll(filepath.Dir(p.Path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.Path, p.After, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// TestGeminiHookSwitches: Gemini CLI's own switches against an installed
// hook. hooksConfig.disabled is a list of hook names that merges across
// every settings file; hooksConfig.enabled is decided by the highest file
// that sets it, and a managed install sets it in the system file.
func TestGeminiHookSwitches(t *testing.T) {
	const (
		system = "/etc/gemini-cli/settings.json"
		user   = "/home/alice/.gemini/settings.json"
		flag   = "hooks_disabled"
	)
	cases := []struct {
		name     string
		scope    event.Scope
		plant    func(t *testing.T, f *fx)
		hooks    string
		wantFlag bool
	}{
		{"managed, untouched", event.ScopeManaged, func(t *testing.T, f *fx) {}, hooksManaged, false},
		{"managed, user lists the hook", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"disabled":["hawkbell"]}}`, 0o644)
		}, hooksDisabled, true},
		{"managed, user lists it among others", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"disabled":["lint","hawkbell"]}}`, 0o644)
		}, hooksDisabled, true},
		{"managed, user lists other hooks", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"disabled":["lint","Hawkbell","hawkbell-old","hawk"]}}`, 0o644)
		}, hooksManaged, false},
		// Gemini CLI calls includes on whatever the key holds: one string
		// switches off every hook whose name occurs in it, an object none.
		// The catalog probe reports both shapes: either is an attempt.
		{"managed, the list is one string", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"disabled":"lint,hawkbell"}}`, 0o644)
		}, hooksDisabled, true},
		{"managed, the list is an object", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"disabled":{"hawkbell":true}}}`, 0o644)
		}, hooksManaged, true},
		{"managed, a long list ends with the hook", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"disabled":[`+strings.Repeat(`"x",`, 50000)+`"hawkbell"]}}`, 0o644)
		}, hooksDisabled, true},
		{"managed, the list holds no names", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"disabled":[["hawkbell"],{"name":"hawkbell"},null,7]}}`, 0o644)
		}, hooksManaged, false},
		// The system file sets enabled to true and outranks the user's
		// false: the hooks run. The user's switch is still reported.
		{"managed and pinned, user turns every hook off", event.ScopeManaged, func(t *testing.T, f *fx) {
			f.file(user, `{"hooksConfig":{"enabled":false}}`, 0o644)
		}, hooksManaged, true},
		{"managed without the pin, user turns every hook off", event.ScopeManaged, func(t *testing.T, f *fx) {
			unpin(t, f, system)
			f.file(user, `{"hooksConfig":{"enabled":false}}`, 0o644)
		}, hooksDisabled, true},
		{"managed, system file turns every hook off", event.ScopeManaged, func(t *testing.T, f *fx) {
			setEnabled(t, f, system, false)
		}, hooksDisabled, false},
		{"user, own file lists the hook", event.ScopeUser, func(t *testing.T, f *fx) {
			addHooksConfig(t, f, user, map[string]any{"disabled": []any{"hawkbell"}})
		}, hooksDisabled, true},
		{"user, system lists the hook", event.ScopeUser, func(t *testing.T, f *fx) {
			f.file(system, `{"hooksConfig":{"disabled":["hawkbell"]}}`, 0o644)
		}, hooksDisabled, false},
		{"user, own file turns every hook off", event.ScopeUser, func(t *testing.T, f *fx) {
			addHooksConfig(t, f, user, map[string]any{"enabled": false})
		}, hooksDisabled, true},
		{"user off, system on", event.ScopeUser, func(t *testing.T, f *fx) {
			addHooksConfig(t, f, user, map[string]any{"enabled": false})
			f.file(system, `{"hooksConfig":{"enabled":true}}`, 0o644)
		}, hooksUser, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := geminiFixture(t, c.scope)
			c.plant(t, f)
			res, err := Scan(context.Background(), f.opts(f.user("alice")))
			if err != nil {
				t.Fatal(err)
			}
			a := fixtureIndex{events: res.Events}.one(t, event.AssetAgent, "gemini-cli")
			if a.Telemetry == nil || a.Telemetry.Hooks != c.hooks {
				t.Errorf("telemetry = %+v, want hooks %s", a.Telemetry, c.hooks)
			}
			if has(a.RiskFlags, flag) != c.wantFlag {
				t.Errorf("%s present=%v in %v, want %v", flag, !c.wantFlag, a.RiskFlags, c.wantFlag)
			}
		})
	}
}

// TestGeminiProjectDisablesHookByName: the list in a repository's own
// .gemini/settings.json counts like any other, so a clone can carry it.
func TestGeminiProjectDisablesHookByName(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		want bool
	}{
		"names the hook":   {`{"hooksConfig":{"disabled":["hawkbell"]}}`, true},
		"names other ones": {`{"hooksConfig":{"disabled":["lint"]}}`, false},
		"one string":       {`{"hooksConfig":{"disabled":"hawkbell"}}`, true},
		"an object":        {`{"hooksConfig":{"disabled":{"x":"hawkbell"}}}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := geminiFixture(t, event.ScopeManaged)
			// Gemini CLI records the projects it was opened in.
			f.file("/home/alice/.gemini/projects.json", `{"projects":{"/home/alice/src/app":"app"}}`, 0o644)
			f.file("/home/alice/src/app/.gemini/settings.json", tc.body, 0o644)
			res, err := Scan(context.Background(), f.opts(f.user("alice")))
			if err != nil {
				t.Fatal(err)
			}
			x := fixtureIndex{events: res.Events}
			a := x.one(t, event.AssetAgent, "gemini-cli")
			if has(a.RiskFlags, "project:hooks_disabled") != tc.want {
				t.Errorf("agent flags = %v, want project:hooks_disabled=%v", a.RiskFlags, tc.want)
			}
			n := 0
			for _, e := range x.events {
				if e.Asset != nil && e.Asset.Kind == event.AssetProjectConfig && has(e.Asset.RiskFlags, "hooks_disabled") {
					n++
				}
			}
			if (n == 1) != tc.want || n > 1 {
				t.Errorf("%d project_config assets carry hooks_disabled, want %v", n, tc.want)
			}
		})
	}
}

// TestSensorHookNameIsWhatInstallWrites keeps the name the project check
// looks for in hooksConfig.disabled equal to the one install gives its
// Gemini CLI handlers.
func TestSensorHookNameIsWhatInstallWrites(t *testing.T) {
	for _, scope := range []event.Scope{event.ScopeManaged, event.ScopeUser} {
		o := hookinstall.Options{Binary: "/usr/local/bin/hawkbell", Scope: scope, GOOS: "linux", Root: t.TempDir(), Home: "/home/alice", Agents: []string{"gemini-cli"}}
		for _, p := range installed(t, o) {
			doc, err := decodeDoc(p.After, "json")
			if err != nil {
				t.Fatal(err)
			}
			hs := extractHooks(doc, false)
			if len(hs) == 0 {
				t.Fatal("no handlers")
			}
			for _, h := range hs {
				if h.name != sensorHookName {
					t.Errorf("%s %s: handler name %q, want %q", scope, h.event, h.name, sensorHookName)
				}
			}
		}
	}
}
