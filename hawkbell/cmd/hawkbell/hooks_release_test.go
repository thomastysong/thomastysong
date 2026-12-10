package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// The tests of this package must not depend on which agents the machine
// they run on has installed: without a --root fixture the search for
// installed releases is reported as not done.
func init() {
	search := installationsOf
	installationsOf = func(ctx context.Context, o discovery.Options, id string) ([]discovery.Installation, string, error) {
		if o.HostRoot == "" {
			return nil, "not searched in tests", nil
		}
		return search(ctx, o, id)
	}
}

const claudePkgRel = "node_modules/@anthropic-ai/claude-code"

func plantClaude(t *testing.T, dir, version string) {
	t.Helper()
	writeTestFile(t, filepath.Join(dir, "package.json"), `{"name": "@anthropic-ai/claude-code", "version": "`+version+`"}`, 0o644)
}

// TestHooksInstallFollowsInstalledRelease runs the commands against a
// file-system prefix that holds Claude Code installations: the hook event
// for the shell commands of skills is registered exactly when every
// installation that reads the file knows it, status asks for an update
// when that changes, --only-installed makes it, and nothing is written for
// releases the hooks cannot work with.
func TestHooksInstallFollowsInstalledRelease(t *testing.T) {
	const skill = "PreSkillShellCommand"
	root := t.TempDir()
	home := "/home/a"
	if err := os.MkdirAll(filepath.Join(root, "home", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(root, "home", "a", ".claude", "settings.json")
	sysPkg := filepath.Join(root, "usr", "lib", claudePkgRel)
	userPkg := filepath.Join(root, "home", "a", ".npm-global", "lib", claudePkgRel)
	ta := newTestApp(t)
	args := []string{"--scope", "user", "--root", root, "--home", home, "--agents", "claude-code"}
	install := append([]string{"hooks", "install", "--binary", "/usr/bin/hawkbell"}, args...)
	status := func() hookState {
		t.Helper()
		var states []hookState
		decodeJSON(t, ta.mustRun(t, exitOK, append([]string{"hooks", "status", "--json"}, args...)...), &states)
		if len(states) != 1 {
			t.Fatalf("states: %+v", states)
		}
		return states[0]
	}
	has := func() bool {
		t.Helper()
		b, err := os.ReadFile(settings)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), skill)
	}

	// No installation found: the events every supported release knows.
	out := ta.mustRun(t, exitOK, install...)
	if has() {
		t.Fatalf("%s registered without a known release:\n%s", skill, out)
	}
	if !strings.Contains(out, "2.1.139") || !strings.Contains(out, skill) || !strings.Contains(out, "not registered") {
		t.Errorf("the notes do not name the oldest supported release and the event left out:\n%s", out)
	}
	if s := status(); s.Status != "user" || !strings.Contains(s.Detail, skill) {
		t.Errorf("status without a known release: %+v", s)
	}

	// Claude Code 2.1.332 appears machine-wide: status asks for an update,
	// install makes it.
	plantClaude(t, sysPkg, "2.1.332")
	if s := status(); s.Status != "modified" || !strings.HasPrefix(s.Detail, hookinstall.OtherReleaseDetail) || !strings.Contains(s.Detail, "install again") {
		t.Errorf("status beside 2.1.332: %+v", s)
	}
	out = ta.mustRun(t, exitOK, append(append([]string{}, install...), "--only-installed")...)
	if !has() || !strings.Contains(out, "rewritten") {
		t.Fatalf("--only-installed beside 2.1.332 (registered=%v):\n%s", has(), out)
	}
	if s := status(); s.Status != "user" {
		t.Errorf("status after the update: %+v", s)
	}
	out = ta.mustRun(t, exitOK, append(append([]string{}, install...), "--only-installed")...)
	if !strings.Contains(out, "already what install writes") {
		t.Errorf("second --only-installed:\n%s", out)
	}

	// An older release in the user's home: the file now names an event that
	// installation does not know.
	plantClaude(t, userPkg, "2.1.200")
	if s := status(); s.Status != "modified" || !strings.Contains(s.Detail, "2.1.200") || !strings.Contains(s.Detail, "dialog") {
		t.Errorf("status beside 2.1.200: %+v", s)
	}
	out = ta.mustRun(t, exitOK, append(append([]string{}, install...), "--only-installed")...)
	if has() || !strings.Contains(out, "rewritten") {
		t.Fatalf("--only-installed beside 2.1.200 (registered=%v):\n%s", has(), out)
	}
	if s := status(); s.Status != "user" {
		t.Errorf("status after the event was taken out: %+v", s)
	}

	// The same older release in another home does not concern this user's
	// file.
	if err := os.RemoveAll(filepath.Join(root, "home", "a", ".npm-global")); err != nil {
		t.Fatal(err)
	}
	plantClaude(t, filepath.Join(root, "home", "b", ".npm-global", "lib", claudePkgRel), "2.1.200")
	ta.mustRun(t, exitOK, install...)
	if !has() {
		t.Error("an older release in another home kept the event out of this user's file")
	}

	// Only releases that would ignore the file, run by the command npm
	// made for them: installed entries are reported, a file that has none
	// is not written.
	ta.mustRun(t, exitOK, append([]string{"hooks", "uninstall"}, args...)...)
	plantClaude(t, sysPkg, "2.1.42")
	if err := os.MkdirAll(filepath.Join(root, "usr", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../lib/"+claudePkgRel+"/cli.js", filepath.Join(root, "usr", "bin", "claude")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	before, _ := os.ReadFile(settings)
	out = ta.mustRun(t, exitOK, install...)
	after, _ := os.ReadFile(settings)
	if string(before) != string(after) || !strings.Contains(out, "unsupported") || !strings.Contains(out, "2.1.42") || !strings.Contains(out, "2.1.89") {
		t.Errorf("install beside 2.1.42 only (file changed=%v):\n%s", string(before) != string(after), out)
	}
}

// TestHooksStatusManagedLooksAtTheHome: a user's own Gemini CLI settings
// can switch the hooks of the system settings off. `hooks status --scope
// managed` reports that for the home it is asked about, and the audit of
// every account reports it when any account has it, naming the account.
func TestHooksStatusManagedLooksAtTheHome(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("managed hook files are root-owned")
	}
	root := t.TempDir()
	ta := newTestApp(t)
	ta.mustRun(t, exitOK, "hooks", "install", "--scope", "managed", "--root", root, "--binary", "/usr/bin/hawkbell", "--agents", "gemini-cli")
	for _, h := range []string{"alice", "bob", "carol"} {
		if err := os.MkdirAll(filepath.Join(root, "home", h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(root, "home", "bob", ".gemini", "settings.json"), `{"hooksConfig": {"disabled": ["hawkbell"]}}`, 0o644)
	writeTestFile(t, filepath.Join(root, "home", "carol", ".gemini", "settings.json"), `{"theme": "dark"}`, 0o644)

	managed := func(home string) hookState {
		t.Helper()
		args := []string{"hooks", "status", "--scope", "managed", "--root", root, "--agents", "gemini-cli", "--json"}
		if home != "" {
			args = append(args, "--home", home)
		}
		var states []hookState
		decodeJSON(t, ta.mustRun(t, exitOK, args...), &states)
		if len(states) != 1 || states[0].Scope != "managed" {
			t.Fatalf("states: %+v", states)
		}
		return states[0]
	}
	if s := managed("/home/bob"); s.Status != "shadowed" || !strings.Contains(s.Detail, "hooksConfig.disabled") {
		t.Errorf("bob switched the hooks off: %+v", s)
	}
	for _, h := range []string{"/home/alice", "/home/carol"} {
		if s := managed(h); s.Status != "managed" || strings.Contains(s.Detail, "no home directory given") {
			t.Errorf("%s: %+v", h, s)
		}
	}
	// Without --home the caller's own home is looked at: $HOME, which
	// --root puts under the prefix like every other path. The caller here
	// switched the hooks off in their own settings.
	callerHome := t.TempDir()
	ta.env["HOME"] = callerHome
	writeTestFile(t, filepath.Join(root, callerHome, ".gemini", "settings.json"), `{"hooksConfig": {"disabled": ["hawkbell"]}}`, 0o644)
	if s := managed(""); s.Status != "shadowed" || !strings.Contains(s.Detail, "hooksConfig.disabled") {
		t.Errorf("no --home: the caller's home was not looked at: %+v", s)
	}

	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	user := func(n string) platform.UserHome { return platform.UserHome{Name: n, UID: "0", Home: "/home/" + n} }
	audit := func(homes ...platform.UserHome) hookinstall.State {
		t.Helper()
		st, err := managedStatesFor(cat, []string{"gemini-cli"}, root, homes, nil)
		if err != nil || len(st) != 1 {
			t.Fatalf("managedStatesFor: %v %+v", err, st)
		}
		return st[0]
	}
	if s := audit(user("alice"), user("bob"), user("carol")); s.Status != hookinstall.StatusShadowed ||
		!strings.HasPrefix(s.Detail, "for bob (1 of 3 accounts looked at): ") || !strings.Contains(s.Detail, "hooksConfig.disabled") {
		t.Errorf("one account of three switched the hooks off: %s %q", s.Status, s.Detail)
	}
	if s := audit(user("alice"), user("carol")); s.Status != hookinstall.StatusManaged ||
		strings.Contains(s.Detail, "no home directory given") || !strings.Contains(s.Detail, "2 accounts") {
		t.Errorf("no account switched the hooks off: %s %q", s.Status, s.Detail)
	}
	if s := audit(); s.Status != hookinstall.StatusManaged || !strings.Contains(s.Detail, "no home directory given") {
		t.Errorf("no account to look at: %s %q", s.Status, s.Detail)
	}
	// Many accounts with the same setting are counted, not all named.
	var many []platform.UserHome
	for i := 0; i < 40; i++ {
		many = append(many, platform.UserHome{Name: "bob", UID: "0", Home: "/home/bob"})
	}
	if s := audit(many...); !strings.Contains(s.Detail, "and 37 more (40 of 40 accounts looked at)") || len(s.Detail) > 4096 {
		t.Errorf("40 accounts: %q", s.Detail)
	}
}

func TestHookStateRank(t *testing.T) {
	order := []string{hookinstall.StatusManaged, hookinstall.StatusModified, hookinstall.StatusInsecure, hookinstall.StatusShadowed}
	for i := 1; i < len(order); i++ {
		if hookStateRank(order[i-1]) >= hookStateRank(order[i]) {
			t.Errorf("%s does not rank below %s", order[i-1], order[i])
		}
	}
	if hookStateRank(hookinstall.StatusUser) != hookStateRank(hookinstall.StatusManaged) {
		t.Error("user and managed rank differently")
	}
}
