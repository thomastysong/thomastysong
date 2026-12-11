package discovery

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall/hookswitch"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// npmGlobal are machine-wide npm installs of the agents with a hook
// dialect and an npm package.
var npmGlobal = map[string][2]string{
	"claude-code": {"/usr/local/lib/node_modules/@anthropic-ai/claude-code/package.json", `{"name":"@anthropic-ai/claude-code","version":"2.0.0"}`},
	"codex":       {"/usr/local/lib/node_modules/@openai/codex/package.json", `{"name":"@openai/codex","version":"0.63.0"}`},
	"gemini-cli":  {"/usr/local/lib/node_modules/@google/gemini-cli/package.json", `{"name":"@google/gemini-cli","version":"0.18.0"}`},
	"copilot-cli": {"/usr/local/lib/node_modules/@github/copilot/package.json", `{"name":"@github/copilot","version":"0.0.350"}`},
}

const (
	ccManagedSettings = "/etc/claude-code/managed-settings.json"
	ccDropIns         = "/etc/claude-code/managed-settings.d/"
	ccUserSettings    = "/home/alice/.claude/settings.json"
)

// writeHooks writes hawkbell's hooks for one agent the way `hooks install`
// writes them in scope.
func writeHooks(t *testing.T, f *fx, agent string, scope event.Scope) {
	t.Helper()
	o := hookinstall.Options{Binary: "/usr/bin/hawkbell", Scope: scope, GOOS: "linux", Root: f.root, Home: "/home/alice", Agents: []string{agent}}
	for _, p := range installed(t, o) {
		if err := os.MkdirAll(filepath.Dir(p.Path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p.Path, p.After, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// setKey sets a top-level key of a fixture's JSON file, creating the file.
func setKey(t *testing.T, f *fx, p, key string, v any) {
	t.Helper()
	if _, err := os.Stat(f.real(p)); err != nil {
		f.file(p, "{}", 0o644)
	}
	editJSON(t, f, p, func(doc map[string]any) { doc[key] = v })
}

// A machine-wide install that no account has run yet (no state directory
// in any home) is a system-scope row. It has no user's settings to read,
// but the managed tier says whether hawkbell's hooks are in place: without
// that status Fleet's managed-hooks policy failed on such a host with the
// hooks installed (found by the live Fleet run of deploy/fleet/verify.sh).
// The user-row cases hold Claude Code's managed disableAllHooks, which
// turns every hook off, managed ones included, as hooks status reads it.
func TestSystemInstallHasManagedHookStatus(t *testing.T) {
	type tc struct {
		name    string
		agent   string
		userRow bool // alice has the agent's state directory
		managed bool // hawkbell's managed hooks are installed
		plant   func(t *testing.T, f *fx)
		want    string
		// status is what hooks status says of the managed tier for the
		// same files, checked when set (as root: hookinstall wants its
		// managed files owned by root). A file it does not read is listed
		// as not checked there, with the status still managed: notRead is
		// what its Detail must then say.
		status, notRead string
		flag            string // a risk flag the row must carry
	}
	cases := []tc{
		{name: "gemini-cli, system settings turn every hook off", agent: "gemini-cli", managed: true, want: hooksDisabled,
			plant: func(t *testing.T, f *fx) { setEnabled(t, f, "/etc/gemini-cli/settings.json", false) }},
		{name: "gemini-cli, the managed hook names another agent", agent: "gemini-cli", managed: true, want: hooksModified,
			plant: func(t *testing.T, f *fx) { retarget(t, f, "/etc/gemini-cli/settings.json", "gemini-cli", "codex") }},
		{name: "codex, requirements.toml writable by anyone", agent: "codex", managed: true, want: hooksModified,
			plant: func(t *testing.T, f *fx) {
				if err := os.Chmod(f.real("/etc/codex/requirements.toml"), 0o666); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "codex, the managed hook names another agent", agent: "codex", managed: true, want: hooksModified,
			plant: func(t *testing.T, f *fx) { retarget(t, f, "/etc/codex/requirements.toml", "codex", "gemini-cli") }},
		{name: "claude-code, managed-settings.json turns every hook off", agent: "claude-code", managed: true, want: hooksDisabled, status: hookinstall.StatusShadowed,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccManagedSettings, "disableAllHooks", true) }},
		{name: "claude-code, hawkbell's own drop-in turns every hook off", agent: "claude-code", managed: true, want: hooksDisabled, status: hookinstall.StatusShadowed,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccDropIns+"50-hawkbell.json", "disableAllHooks", true) }},
		{name: "claude-code, off in managed-settings.json, on in a drop-in", agent: "claude-code", managed: true, want: hooksManaged, status: hookinstall.StatusManaged,
			plant: func(t *testing.T, f *fx) {
				setKey(t, f, ccManagedSettings, "disableAllHooks", true)
				setKey(t, f, ccDropIns+"10-on.json", "disableAllHooks", false)
			}},
		{name: "claude-code, off in a drop-in, on in managed-settings.json", agent: "claude-code", managed: true, want: hooksDisabled, status: hookinstall.StatusShadowed,
			plant: func(t *testing.T, f *fx) {
				setKey(t, f, ccDropIns+"10-off.json", "disableAllHooks", true)
				setKey(t, f, ccManagedSettings, "disableAllHooks", false)
			}},
		{name: "claude-code, off in a hidden drop-in", agent: "claude-code", managed: true, want: hooksManaged, status: hookinstall.StatusManaged,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccDropIns+".90-off.json", "disableAllHooks", true) }},
		{name: "claude-code, a quoted value", agent: "claude-code", managed: true, want: hooksManaged,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccManagedSettings, "disableAllHooks", "true") }},
		{name: "claude-code, managed off and no hooks", agent: "claude-code", want: hooksDisabled,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccManagedSettings, "disableAllHooks", true) }},
		{name: "claude-code user row, managed off", agent: "claude-code", userRow: true, managed: true, want: hooksDisabled,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccManagedSettings, "disableAllHooks", true) }},
		{name: "claude-code user row, managed off, user hooks", agent: "claude-code", userRow: true, want: hooksDisabled,
			plant: func(t *testing.T, f *fx) {
				writeHooks(t, f, "claude-code", event.ScopeUser)
				setKey(t, f, ccManagedSettings, "disableAllHooks", true)
			}},
		{name: "claude-code user row, the user's switch leaves managed hooks on", agent: "claude-code", userRow: true, managed: true, want: hooksManaged,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccUserSettings, "disableAllHooks", true) }},
		{name: "claude-code user row, the user's switch turns user hooks off", agent: "claude-code", userRow: true, want: hooksDisabled,
			plant: func(t *testing.T, f *fx) {
				writeHooks(t, f, "claude-code", event.ScopeUser)
				setKey(t, f, ccUserSettings, "disableAllHooks", true)
			}},
		{name: "claude-code user row, managed on voids the user's switch", agent: "claude-code", userRow: true, want: hooksUser,
			plant: func(t *testing.T, f *fx) {
				writeHooks(t, f, "claude-code", event.ScopeUser)
				setKey(t, f, ccUserSettings, "disableAllHooks", true)
				setKey(t, f, ccManagedSettings, "disableAllHooks", false)
			}},
		// A managed file that takes part in the switch but that the scan
		// does not read, or that a non-administrator can change: hooks
		// status does not pass the managed hooks (insecure_permissions or
		// not checked), and neither does the scan.
		{name: "claude-code, a linked drop-in", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusInsecure,
			plant: func(t *testing.T, f *fx) {
				f.file("/opt/x/off.json", `{"disableAllHooks": false}`, 0o644)
				f.symlink(ccDropIns+"10-link.json", f.real("/opt/x/off.json"))
			}},
		{name: "claude-code, a drop-in anyone can write", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusInsecure,
			plant: func(t *testing.T, f *fx) { f.file(ccDropIns+"10-x.json", `{}`, 0o666) }},
		{name: "claude-code, managed-settings.json anyone can write", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusInsecure,
			plant: func(t *testing.T, f *fx) { f.file(ccManagedSettings, `{}`, 0o666) }},
		{name: "claude-code, a drop-in that does not parse", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusManaged, notRead: "10-x.json is not a JSON object",
			plant: func(t *testing.T, f *fx) { f.file(ccDropIns+"10-x.json", `{"disableAllHooks": true`, 0o644) }},
		{name: "claude-code, more drop-ins than hooks status reads", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusManaged, notRead: "managed-settings.d holds more than 64 drop-ins",
			plant: func(t *testing.T, f *fx) {
				for i := 0; i < 100; i++ {
					f.file(ccDropIns+fmt.Sprintf("%03d-x.json", i), `{}`, 0o644)
				}
				setKey(t, f, ccDropIns+"999-off.json", "disableAllHooks", true)
			}},
		{name: "claude-code, more entries in managed-settings.d than hooks status lists", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusManaged, notRead: "managed-settings.d holds more than 64 drop-ins",
			plant: func(t *testing.T, f *fx) {
				for i := 0; i < hookswitch.MaxEntries; i++ {
					f.file(ccDropIns+fmt.Sprintf("%03d.txt", i), "", 0o644)
				}
			}},
		// The scan refuses to list a directory of more than 5000 entries;
		// what the drop-ins say is then unknown. Which 512 entries hooks
		// status lists is up to the directory order, so its answer is not
		// compared.
		{name: "claude-code, managed-settings.d too large for the scan to list", agent: "claude-code", managed: true, want: hooksModified,
			plant: func(t *testing.T, f *fx) {
				for i := 0; i < 5000; i++ {
					f.file(ccDropIns+fmt.Sprintf("%04d.txt", i), "", 0o644)
				}
				setKey(t, f, ccDropIns+"999-off.json", "disableAllHooks", true)
			}},
		// A directory a non-administrator can change: they can add a file
		// that sets the switch, or replace managed-settings.d. Hooks status
		// checks every directory up to /etc.
		{name: "claude-code, /etc/claude-code anyone can write", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusInsecure, flag: flagManagedWorldWritable,
			plant: func(t *testing.T, f *fx) {
				if err := os.Chmod(f.real("/etc/claude-code"), 0o777); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "claude-code, hawkbell's hook in managed-settings.json, managed-settings.d anyone can write", agent: "claude-code", want: hooksModified,
			plant: func(t *testing.T, f *fx) {
				writeHooks(t, f, "claude-code", event.ScopeManaged)
				if err := os.Rename(f.real(ccDropIns+"50-hawkbell.json"), f.real(ccManagedSettings)); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(f.real(ccDropIns), 0o777); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "claude-code, hawkbell's hook in managed-settings.json", agent: "claude-code", want: hooksManaged,
			plant: func(t *testing.T, f *fx) {
				writeHooks(t, f, "claude-code", event.ScopeManaged)
				if err := os.Rename(f.real(ccDropIns+"50-hawkbell.json"), f.real(ccManagedSettings)); err != nil {
					t.Fatal(err)
				}
			}},
		{name: "claude-code, a managed-settings.json larger than hooks status reads", agent: "claude-code", managed: true, want: hooksModified, status: hookinstall.StatusManaged, notRead: "managed-settings.json is larger than 4 MiB",
			plant: func(t *testing.T, f *fx) {
				f.file(ccManagedSettings, `{"disableAllHooks": true, "pad": "`+strings.Repeat("x", hookswitch.MaxFileSize)+`"}`, 0o644)
			}},
		{name: "claude-code, the switch decided by a file the scan cannot vouch for, no managed hooks", agent: "claude-code", want: hooksDisabled,
			plant: func(t *testing.T, f *fx) { f.file(ccDropIns+"10-off.json", `{"disableAllHooks": true}`, 0o666) }},
		{name: "claude-code user row, a linked drop-in leaves user hooks", agent: "claude-code", userRow: true, want: hooksUser,
			plant: func(t *testing.T, f *fx) {
				writeHooks(t, f, "claude-code", event.ScopeUser)
				f.symlink(ccDropIns+"10-link.json", "/nonexistent.json")
			}},
		// Claude Code merges only names ending in ".json", in that letter
		// case, that do not start with a dot.
		{name: "claude-code, off in an upper-case drop-in", agent: "claude-code", managed: true, want: hooksManaged, status: hookinstall.StatusManaged,
			plant: func(t *testing.T, f *fx) { setKey(t, f, ccDropIns+"99-off.JSON", "disableAllHooks", true) }},
		{name: "claude-code, hawkbell's hook in a hidden drop-in", agent: "claude-code", want: hooksMissing, status: hookinstall.StatusMissing,
			plant: func(t *testing.T, f *fx) { hideDropIn(t, f, ".50-hawkbell.json") }},
		{name: "claude-code, hawkbell's hook in a drop-in that is not json", agent: "claude-code", want: hooksMissing, status: hookinstall.StatusMissing,
			plant: func(t *testing.T, f *fx) { hideDropIn(t, f, "50-hawkbell.JSON") }},
	}
	for _, agent := range []string{"claude-code", "codex", "gemini-cli", "copilot-cli"} {
		cases = append(cases,
			tc{name: agent + ", managed hooks installed", agent: agent, managed: true, want: hooksManaged},
			tc{name: agent + ", no hooks", agent: agent, want: hooksMissing})
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			for _, pkg := range npmGlobal {
				f.file(pkg[0], pkg[1], 0o644)
			}
			f.dir("/home/alice")
			if c.userRow {
				f.dir("/home/alice/.claude")
			}
			if c.managed {
				writeHooks(t, f, c.agent, event.ScopeManaged)
			}
			if c.plant != nil {
				c.plant(t, f)
			}
			res, err := Scan(context.Background(), f.opts(f.user("alice")))
			if err != nil {
				t.Fatal(err)
			}
			a := fixtureIndex{events: res.Events}.one(t, event.AssetAgent, c.agent)
			switch {
			case c.userRow && (a.Scope != event.ScopeUser || a.Owner != "alice"):
				t.Fatalf("scope %s owner %q, want alice's row", a.Scope, a.Owner)
			case !c.userRow && a.Scope != event.ScopeSystem:
				t.Fatalf("scope %s, want a system-scope row", a.Scope)
			}
			if a.Telemetry == nil || a.Telemetry.Hooks != c.want {
				t.Errorf("telemetry %+v, want hooks %s", a.Telemetry, c.want)
			}
			if c.flag != "" && !has(a.RiskFlags, c.flag) {
				t.Errorf("risk flags %v, want %s", a.RiskFlags, c.flag)
			}
			// A switch in a managed file is not the user's doing and adds
			// no flag, as for Gemini CLI's system settings.
			if !c.userRow && has(a.RiskFlags, "hooks_disabled") {
				t.Errorf("risk flags %v: hooks_disabled on a system-scope row", a.RiskFlags)
			}
			if c.status != "" && os.Geteuid() == 0 {
				st, err := hookinstall.Status(testCatalog(t), hookinstall.Options{Scope: event.ScopeManaged, GOOS: "linux", Root: f.root, Agents: []string{c.agent}})
				if err != nil || len(st) != 1 || st[0].Status != c.status {
					t.Errorf("hooks status %+v (%v), want %s", st, err, c.status)
				}
				if c.status == hookinstall.StatusManaged && c.want == hooksModified && (c.notRead == "" || !strings.Contains(st[0].Detail, c.notRead)) {
					t.Errorf("hooks status passes a file it did not read without saying %q: %s", c.notRead, st[0].Detail)
				}
			}
		})
	}
}

// hideDropIn installs hawkbell's managed Claude Code hooks and moves the
// drop-in to a name Claude Code does not merge.
func hideDropIn(t *testing.T, f *fx, name string) {
	t.Helper()
	writeHooks(t, f, "claude-code", event.ScopeManaged)
	if err := os.Rename(f.real(ccDropIns+"50-hawkbell.json"), f.real(ccDropIns+name)); err != nil {
		t.Fatal(err)
	}
}

// TestClaudeManagedDropInOwner: a drop-in owned by an account other than
// root decides the switch for every user; hooks status reports it as
// insecure_permissions, and the scan does not pass the managed hooks.
func TestClaudeManagedDropInOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to hand the file to another uid")
	}
	for _, body := range []string{`{}`, `{"disableAllHooks": true}`} {
		f := newFixture(t)
		f.file(npmGlobal["claude-code"][0], npmGlobal["claude-code"][1], 0o644)
		f.dir("/home/alice")
		writeHooks(t, f, "claude-code", event.ScopeManaged)
		f.file(ccDropIns+"10-x.json", body, 0o644)
		if err := os.Lchown(f.real(ccDropIns+"10-x.json"), 1001, 1001); err != nil {
			t.Fatal(err)
		}
		res, err := Scan(context.Background(), f.opts(f.user("alice")))
		if err != nil {
			t.Fatal(err)
		}
		a := fixtureIndex{events: res.Events}.one(t, event.AssetAgent, "claude-code")
		if a.Telemetry == nil || a.Telemetry.Hooks != hooksModified {
			t.Errorf("%s owned by uid 1001: telemetry %+v, want hooks %s", body, a.Telemetry, hooksModified)
		}
	}
}

// retarget rewrites the agent id in hawkbell's hook commands of a fixture
// file, so the managed hook runs hawkbell for another agent.
func retarget(t *testing.T, f *fx, p, from, to string) {
	t.Helper()
	data, err := os.ReadFile(f.real(p))
	if err != nil {
		t.Fatal(err)
	}
	old := " hook --agent " + from
	if !strings.Contains(string(data), old) {
		t.Fatalf("%s holds no %q", p, old)
	}
	f.file(p, strings.ReplaceAll(string(data), old, " hook --agent "+to), 0o644)
}

// TestClaudeManagedSwitchMacOS: the macOS managed files take part like the
// Linux ones, and an MDM policy, which makes Claude Code ignore the file
// tier, is reported first, as hooks status does. Names are matched with
// their letter case although the file system folds it: Claude Code
// compares the extension as listed.
func TestClaudeManagedSwitchMacOS(t *testing.T) {
	const dir = "/Library/Application Support/ClaudeCode/"
	const hook = `{"hooks":{"PreToolUse":[{"hooks":[{"type":"command","command":"/usr/local/bin/hawkbell","args":["hook","--agent","claude-code"]}]}]}}`
	for _, c := range []struct {
		name string
		body string
		drop map[string]string // managed-settings.d, hawkbell's drop-in included
		mdm  bool
		want string
	}{
		{"no switch", `{}`, nil, false, hooksManaged},
		{"managed-settings.json turns every hook off", `{"disableAllHooks":true}`, nil, false, hooksDisabled},
		{"an MDM policy outranks the files", `{"disableAllHooks":true}`, nil, true, hooksModified},
		{"off in an upper-case drop-in", `{}`, map[string]string{"99-off.JSON": `{"disableAllHooks":true}`}, false, hooksManaged},
		{"hawkbell's hook in an upper-case drop-in", `{}`, map[string]string{"50-hawkbell.JSON": hook}, false, hooksMissing},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.dir("/home/alice/.claude")
			drop := c.drop
			if drop == nil {
				drop = map[string]string{}
			}
			if _, ok := drop["50-hawkbell.JSON"]; !ok {
				drop["50-hawkbell.json"] = hook
			}
			for name, body := range drop {
				f.file(dir+"managed-settings.d/"+name, body, 0o644)
			}
			f.file(dir+"managed-settings.json", c.body, 0o644)
			s, cancel, err := newScanner(context.Background(), f.opts(f.user("alice")))
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			defer s.g.close()
			s.goos = "darwin"
			s.scanManagedFacts()
			if c.mdm {
				// What the catalog's MDM probe records on macOS.
				mf := s.managed["claude-code"]
				if mf == nil {
					mf = &managedFacts{insecure: map[string]bool{}}
					s.managed["claude-code"] = mf
				}
				mf.flags = append(mf.flags, flagManagedPolicyPresent)
			}
			i := s.byID["claude-code"]
			if got := s.hookStatus(&s.products[i], s.userCtx(f.user("alice")), false); got != c.want {
				t.Errorf("hooks = %s, want %s", got, c.want)
			}
		})
	}
}

// TestClaudeManagedSwitchReadOnce: Claude Code's managed switch is read
// once per scan and shared by every user row. Read again per row, the
// listing of managed-settings.d drew on the scan's directory-entry budget
// until it failed, and every later row read as modified.
func TestClaudeManagedSwitchReadOnce(t *testing.T) {
	f := newFixture(t)
	writeHooks(t, f, "claude-code", event.ScopeManaged)
	f.file(ccDropIns+"10-x.json", `{}`, 0o644)
	var users []platform.UserHome
	for _, name := range []string{"alice", "bob", "carol"} {
		users = append(users, f.user(name))
		f.dir("/home/" + name + "/.claude")
	}
	s, cancel, err := newScanner(context.Background(), f.opts(users...))
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	defer s.g.close()
	p := &s.products[s.byID["claude-code"]]
	for i, u := range users {
		if i == 1 {
			// The rows before have used up the budget.
			s.g.entries = 0
		}
		if got := s.hookStatus(p, s.userCtx(u), false); got != hooksManaged {
			t.Errorf("%s: hooks = %s, want %s", u.Name, got, hooksManaged)
		}
	}
	s.led.mu.Lock()
	truncated := s.led.l.Truncated
	s.led.mu.Unlock()
	if !truncated {
		t.Error("the directory-entry budget was never exhausted")
	}
}
