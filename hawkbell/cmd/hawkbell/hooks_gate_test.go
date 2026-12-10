package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

const skillEvent = "PreSkillShellCommand"

// TestHooksInstallReleaseGate: a user's Claude Code settings file is left
// unwritten only when every release found would ignore it (before
// 2.1.89), --ignore-release writes it all the same, the refusal is marked
// for scripts, and Claude Code installed with a Node.js version manager,
// under /opt or under an npm prefix counts like any other installation.
func TestHooksInstallReleaseGate(t *testing.T) {
	const npmGlobal = "usr/lib/" + claudePkgRel
	// npm's command for the machine-wide package: with it, the package is
	// known to be what runs.
	const npmCommand = "../lib/" + claudePkgRel + "/cli.js"
	cases := []struct {
		name    string
		plant   map[string]string // directory under the prefix: release
		links   map[string]string // link under the prefix: target
		npmrc   string            // the user's ~/.npmrc
		extra   []string
		refused bool
		skill   bool
	}{
		{name: "release before the exec form", plant: map[string]string{npmGlobal: "2.1.120"}},
		{name: "release that ignores the file", plant: map[string]string{npmGlobal: "2.1.50"},
			links: map[string]string{"usr/bin/claude": npmCommand}, refused: true},
		{name: "release that ignores the file, no command runs it", plant: map[string]string{npmGlobal: "2.1.50"}},
		{name: "release that ignores the file, --ignore-release", plant: map[string]string{npmGlobal: "2.1.50"},
			links: map[string]string{"usr/bin/claude": npmCommand}, extra: []string{"--ignore-release"}},
		{name: "old release found, current one under mise", plant: map[string]string{
			npmGlobal: "2.1.50", "home/a/.local/share/mise/installs/node/22.1.0/lib/" + claudePkgRel: "2.1.340"}},
		{name: "old release found, current one under /opt", plant: map[string]string{
			npmGlobal: "2.1.50", "opt/node22/lib/" + claudePkgRel: "2.1.340"}},
		{name: "current release, older one under asdf", plant: map[string]string{
			npmGlobal: "2.1.340", "home/a/.asdf/installs/nodejs/20.11.0/lib/" + claudePkgRel: "2.1.250"}},
		{name: "current release, older one under nodenv", plant: map[string]string{
			npmGlobal: "2.1.340", "home/a/.nodenv/versions/20.11.0/lib/" + claudePkgRel: "2.1.250"}},
		{name: "current release, older one under the npmrc prefix", plant: map[string]string{
			npmGlobal: "2.1.340", "srv/a-npm/lib/" + claudePkgRel: "2.1.250"}, npmrc: "prefix=/srv/a-npm\n"},
		{name: "current release only", plant: map[string]string{npmGlobal: "2.1.340"}, skill: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "home", "a"), 0o755); err != nil {
				t.Fatal(err)
			}
			for dir, v := range c.plant {
				plantClaude(t, filepath.Join(root, filepath.FromSlash(dir)), v)
			}
			for at, target := range c.links {
				p := filepath.Join(root, filepath.FromSlash(at))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, p); err != nil {
					t.Skipf("symlink: %v", err)
				}
			}
			if c.npmrc != "" {
				writeTestFile(t, filepath.Join(root, "home", "a", ".npmrc"), c.npmrc, 0o600)
			}
			settings := filepath.Join(root, "home", "a", ".claude", "settings.json")
			ta := newTestApp(t)
			args := append([]string{"hooks", "install", "--binary", "/usr/bin/hawkbell", "--scope", "user", "--root", root,
				"--home", "/home/a", "--agents", "claude-code", "--json"}, c.extra...)
			var res planResult
			decodeJSON(t, ta.mustRun(t, exitOK, args...), &res)
			if len(res.Plans) != 1 {
				t.Fatalf("plans: %+v", res.Plans)
			}
			p := res.Plans[0]
			b, err := os.ReadFile(settings)
			stderr := ta.errb.String()
			if c.refused {
				if err == nil || p.Action != "unsupported" || p.Refused != refusedRelease {
					t.Fatalf("not refused: %+v (file read: %v)", p, err)
				}
				if !strings.Contains(stderr, "nothing written") || !strings.Contains(stderr, "--ignore-release") || !strings.Contains(p.Note, "2.1.89") {
					t.Errorf("the refusal is not said on stderr with its reason and way out:\n%s\nnote: %s", stderr, p.Note)
				}
				return
			}
			if err != nil || p.Refused != "" || p.Action == "unsupported" {
				t.Fatalf("not written: %+v (%v)\nstderr: %s", p, err, stderr)
			}
			if strings.Contains(stderr, "nothing written") {
				t.Errorf("a refusal reported for a written file:\n%s", stderr)
			}
			if got := strings.Contains(string(b), skillEvent); got != c.skill {
				t.Errorf("%s registered: %v, want %v\nnote: %s", skillEvent, got, c.skill, p.Note)
			}
			if strings.Contains(p.Note, "every hawkbell hook fails") {
				t.Errorf("the note still says the hooks fail:\n%s", p.Note)
			}
			if strings.Contains(c.name, "exec form") && !strings.Contains(p.Note, "hook_started_without_arguments") {
				t.Errorf("the note does not say what a release before the exec form records:\n%s", p.Note)
			}
			if !strings.Contains(p.Note, "mise") || !strings.Contains(p.Note, "installed elsewhere is not seen") {
				t.Errorf("the note does not say where installations were looked for:\n%s", p.Note)
			}
		})
	}
}

// TestHooksOnlyInstalledPrintsReleaseNotes: when --only-installed rewrites
// a file and leaves an event out because of an older installation, it
// says so and names the installation, in text and in JSON.
func TestHooksOnlyInstalledPrintsReleaseNotes(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "home", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	plantClaude(t, filepath.Join(root, "usr", "lib", claudePkgRel), "2.1.341")
	ta := newTestApp(t)
	args := []string{"hooks", "install", "--binary", "/usr/bin/hawkbell", "--scope", "user", "--root", root, "--home", "/home/a", "--agents", "claude-code"}
	ta.mustRun(t, exitOK, args...)
	settings := filepath.Join(root, "home", "a", ".claude", "settings.json")
	if b, _ := os.ReadFile(settings); !strings.Contains(string(b), skillEvent) {
		t.Fatalf("%s not registered beside 2.1.341:\n%s", skillEvent, b)
	}
	plantClaude(t, filepath.Join(root, "home", "a", ".asdf", "installs", "nodejs", "20.11.0", "lib", claudePkgRel), "2.1.300")

	var res planResult
	decodeJSON(t, ta.mustRun(t, exitOK, append(append([]string{}, args...), "--only-installed", "--dry-run", "--json")...), &res)
	if len(res.Reinstall) != 1 || res.Reinstall[0].Outcome != reinstallRewritten || len(res.Reinstall[0].Warnings) == 0 {
		t.Fatalf("reinstall rows: %+v", res.Reinstall)
	}
	out := ta.mustRun(t, exitOK, append(append([]string{}, args...), "--only-installed")...)
	if b, _ := os.ReadFile(settings); strings.Contains(string(b), skillEvent) {
		t.Fatalf("%s still registered beside 2.1.300", skillEvent)
	}
	if !strings.Contains(out, "rewritten") || !strings.Contains(out, "    note: ") || !strings.Contains(out, skillEvent) ||
		!strings.Contains(out, "2.1.300") || !strings.Contains(out, "/home/a/.asdf/installs/nodejs/20.11.0") {
		t.Errorf("--only-installed does not say which installation kept the event out:\n%s", out)
	}
	// Run again: nothing to rewrite, and the reason is still shown.
	out = ta.mustRun(t, exitOK, append(append([]string{}, args...), "--only-installed")...)
	if !strings.Contains(out, "already what install writes") || !strings.Contains(out, "2.1.300") {
		t.Errorf("second --only-installed:\n%s", out)
	}
}

// TestHooksManagedReducedByAHome: a release in one account's home keeps an
// event out of the managed file; after --only-installed the output and
// hooks status name that home, and status says the machine-wide file was
// reduced by a home.
func TestHooksManagedReducedByAHome(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("managed hook files are root-owned")
	}
	root := t.TempDir()
	writeTestFile(t, filepath.Join(root, "etc", "passwd"),
		"root:x:0:0:root:/root:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n", 0o644)
	uids := map[string]int{"alice": 1000, "bob": 1001}
	native := func(user, version string) {
		t.Helper()
		writeTestFile(t, filepath.Join(root, "home", user, ".local", "share", "claude", "versions", version), "ELF", 0o755)
		link := filepath.Join(root, "home", user, ".local", "bin", "claude")
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(link)
		if err := os.Symlink("/home/"+user+"/.local/share/claude/versions/"+version, link); err != nil {
			t.Fatal(err)
		}
		// A home's files are its account's: the search reads nothing else
		// there.
		err := filepath.Walk(filepath.Join(root, "home", user), func(p string, _ os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			return os.Lchown(p, uids[user], uids[user])
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	native("alice", "2.1.341")
	if err := os.MkdirAll(filepath.Join(root, "home", "bob"), 0o755); err != nil {
		t.Fatal(err)
	}
	ta := newTestApp(t)
	args := []string{"--scope", "managed", "--root", root, "--agents", "claude-code"}
	install := append([]string{"hooks", "install", "--binary", "/usr/bin/hawkbell"}, args...)
	ta.mustRun(t, exitOK, install...)
	managed := filepath.Join(root, "etc", "claude-code", "managed-settings.d", "50-hawkbell.json")
	if b, _ := os.ReadFile(managed); !strings.Contains(string(b), skillEvent) {
		t.Fatalf("%s not registered beside alice's 2.1.341:\n%s", skillEvent, b)
	}

	native("bob", "2.1.300")
	out := ta.mustRun(t, exitOK, append(append([]string{}, install...), "--only-installed")...)
	if b, _ := os.ReadFile(managed); strings.Contains(string(b), skillEvent) {
		t.Fatalf("%s still registered beside bob's 2.1.300", skillEvent)
	}
	if !strings.Contains(out, "rewritten") || !strings.Contains(out, "/home/bob") || !strings.Contains(out, "2.1.300") || !strings.Contains(out, skillEvent) {
		t.Errorf("--only-installed does not name the home that kept the event out:\n%s", out)
	}
	var states []hookState
	decodeJSON(t, ta.mustRun(t, exitOK, append([]string{"hooks", "status", "--json"}, args...)...), &states)
	if len(states) != 1 || states[0].Status != "managed" || !strings.HasPrefix(states[0].Detail, hookinstall.ReducedByHomeDetail) ||
		!strings.Contains(states[0].Detail, "/home/bob") || !strings.Contains(states[0].Detail, skillEvent) {
		t.Errorf("status does not say the file was reduced by bob's home: %+v", states)
	}
}

// TestHooksStatusAllUsersUnderRoot: with --root, --all-users audits the
// accounts of the prefix (its /etc/passwd and the homes under /home), not
// those of the machine the command runs on, and --scope or --home are
// refused with it rather than ignored.
func TestHooksStatusAllUsersUnderRoot(t *testing.T) {
	root := t.TempDir()
	for _, h := range []string{"alice", "bob", "dev"} {
		if err := os.MkdirAll(filepath.Join(root, "home", h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(root, "etc", "passwd"),
		"alice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n", 0o644)
	ta := newTestApp(t)
	for _, extra := range [][]string{{"--scope", "managed"}, {"--home", "/home/bob"}} {
		args := append([]string{"hooks", "status", "--all-users", "--root", root}, extra...)
		if code := ta.run(args...); code != exitUsage {
			t.Errorf("%v: exit %d, want %d (usage)", extra, code, exitUsage)
		}
	}
	userRows := func() []string {
		t.Helper()
		var states []hookState
		decodeJSON(t, ta.mustRun(t, exitOK, "hooks", "status", "--all-users", "--root", root, "--agents", "gemini-cli", "--json"), &states)
		var users []string
		for _, s := range states {
			if s.Scope != "user" {
				continue
			}
			users = append(users, s.User)
			if !strings.HasPrefix(s.Path, filepath.Join(root, "home")+string(filepath.Separator)) {
				t.Errorf("a user-tier file outside the prefix's homes: %+v", s)
			}
		}
		return users
	}
	if got, want := userRows(), []string{"alice", "bob", "dev"}; !reflect.DeepEqual(got, want) {
		t.Errorf("accounts audited: %v, want %v", got, want)
	}

	if os.Geteuid() != 0 {
		return
	}
	// The managed tier as each of the prefix's accounts sees it.
	ta.mustRun(t, exitOK, "hooks", "install", "--scope", "managed", "--root", root, "--binary", "/usr/bin/hawkbell", "--agents", "gemini-cli")
	writeTestFile(t, filepath.Join(root, "home", "bob", ".gemini", "settings.json"), `{"hooksConfig": {"disabled": ["hawkbell"]}}`, 0o644)
	var states []hookState
	decodeJSON(t, ta.mustRun(t, exitOK, "hooks", "status", "--all-users", "--root", root, "--agents", "gemini-cli", "--json"), &states)
	for _, s := range states {
		if s.Scope == "managed" && (s.Status != "shadowed" || !strings.Contains(s.Detail, "for bob (1 of 3 accounts looked at)")) {
			t.Errorf("managed tier under --root --all-users: %+v", s)
		}
	}
}

// TestStatusHome: without --home a managed-tier audit looks at the
// caller's own home ($HOME) with the caller's relocation variables; with
// --home at that home, made absolute, and without the caller's variables.
func TestStatusHome(t *testing.T) {
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	ta := newTestApp(t)
	home := t.TempDir()
	ta.env["HOME"] = home
	ta.env["CLAUDE_CONFIG_DIR"] = filepath.Join(home, "claude-elsewhere")
	var o hookinstall.Options
	if err := ta.app.statusHome(&hookFlags{}, cat, &o); err != nil || o.Home != home {
		t.Fatalf("statusHome without --home: Home=%q err=%v, want %q", o.Home, err, home)
	}
	if o.Env["CLAUDE_CONFIG_DIR"] != ta.env["CLAUDE_CONFIG_DIR"] {
		t.Errorf("the caller's relocation variables are not used for the caller's home: %v", o.Env)
	}

	other := t.TempDir()
	o = hookinstall.Options{}
	if err := ta.app.statusHome(&hookFlags{home: other}, cat, &o); err != nil || o.Home != other || o.Env != nil {
		t.Errorf("statusHome --home %s: Home=%q Env=%v err=%v", other, o.Home, o.Env, err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	o = hookinstall.Options{}
	if err := ta.app.statusHome(&hookFlags{home: "rel/home"}, cat, &o); err != nil || o.Home != filepath.Join(wd, "rel", "home") {
		t.Errorf("statusHome --home rel/home: Home=%q err=%v, want it made absolute", o.Home, err)
	}
}

// TestManagedStatesForReadsEachHome runs without privilege: whether or not
// the managed file can be trusted, the audit reads each account's home and
// says how many it looked at.
func TestManagedStatesForReadsEachHome(t *testing.T) {
	root := t.TempDir()
	ta := newTestApp(t)
	ta.run("hooks", "install", "--scope", "managed", "--root", root, "--binary", "/usr/bin/hawkbell", "--agents", "gemini-cli")
	for _, h := range []string{"alice", "bob"} {
		if err := os.MkdirAll(filepath.Join(root, "home", h), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(root, "home", "alice", ".gemini", "settings.json"), `{"theme": "dark"}`, 0o644)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	user := func(n string) platform.UserHome { return platform.UserHome{Name: n, Home: "/home/" + n} }
	st, err := managedStatesFor(cat, []string{"gemini-cli"}, root, []platform.UserHome{user("alice"), user("bob")}, nil)
	if err != nil || len(st) != 1 {
		t.Fatalf("managedStatesFor: %v %+v", err, st)
	}
	if strings.Contains(st[0].Detail, "no home directory given") || !strings.Contains(st[0].Detail, "2 accounts") {
		t.Errorf("the accounts' homes were not looked at: %s %q", st[0].Status, st[0].Detail)
	}
}

// TestHookReleasesSearchesCallerPath: the release search for the caller's
// own user file also looks in the caller's PATH, and only then; what it
// finds keeps whether the place is the administrator's alone, and the plan
// says where it looked.
func TestHookReleasesSearchesCallerPath(t *testing.T) {
	saved := installationsOf
	t.Cleanup(func() { installationsOf = saved })
	var got [][]string
	installationsOf = func(_ context.Context, o discovery.Options, id string) ([]discovery.Installation, string, error) {
		if id != "claude-code" {
			return nil, "", nil
		}
		got = append(got, o.SearchPath)
		return []discovery.Installation{{Path: "/usr/lib/node_modules/@anthropic-ai/claude-code", Version: "2.1.340", AdminOnly: true}}, "", nil
	}
	ta := newTestApp(t)
	home := t.TempDir()
	ta.env["HOME"] = home
	ta.env["PATH"] = "/opt/a/bin" + string(filepath.ListSeparator) + "/usr/bin"
	install := []string{"hooks", "install", "--dry-run", "--agents", "claude-code"}

	got = nil
	out := ta.mustRun(t, exitOK, append(append([]string{}, install...), "--scope", "user")...)
	if want := []string{"/opt/a/bin", "/usr/bin"}; len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("caller's own home: searched PATH %v, want %v", got, want)
	}
	if !strings.Contains(out, "PATH") {
		t.Errorf("the plan does not say the PATH was searched:\n%s", out)
	}
	for _, extra := range [][]string{{"--scope", "user", "--home", home}, {"--scope", "user", "--root", t.TempDir(), "--home", "/home/a"}} {
		got = nil
		ta.mustRun(t, exitOK, append(append([]string{}, install...), extra...)...)
		if len(got) != 1 || got[0] != nil {
			t.Errorf("%v: searched PATH %v, want none", extra, got)
		}
	}

	in := hookReleases(context.Background(), mustCatalog(t), []string{"claude-code"}, "", "")["claude-code"]
	if len(in.Releases) != 1 || !in.Releases[0].AdminOnly || in.Searched == "" || strings.Contains(in.Searched, "PATH") {
		t.Errorf("hookReleases: %+v", in)
	}
}

func mustCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	return cat
}
