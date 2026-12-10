package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHooksInstallOrphanedPackage: install refuses a user's Claude Code
// settings file only when every installation found is identified, run by
// a command found (its launcher leads to it) and old. An npm package that
// its prefix's own command does not run counts for nothing; a command of
// unknown release seen beside it keeps install from refusing but does not
// keep an event out that every identified release knows.
func TestHooksInstallOrphanedPackage(t *testing.T) {
	const (
		optPkg = "opt/node22/lib/" + claudePkgRel
		usrPkg = "usr/lib/" + claudePkgRel
	)
	link := func(t *testing.T, root, at, target string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(at))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, p); err != nil {
			t.Skipf("symlink: %v", err)
		}
	}
	// The layout of a host where an old npm package was left behind and
	// its prefix's command now leads to a native build elsewhere.
	orphan := func(t *testing.T, root string) {
		plantClaude(t, filepath.Join(root, filepath.FromSlash(optPkg)), "2.1.42")
		writeTestFile(t, filepath.Join(root, "opt", "claude-code", "bin", "claude"), "ELF", 0o755)
		link(t, root, "opt/node22/bin/claude", "/opt/claude-code/bin/claude")
	}
	// A genuine old installation: npm's command leads into the package.
	oldNpm := func(t *testing.T, root string) {
		plantClaude(t, filepath.Join(root, filepath.FromSlash(usrPkg)), "2.1.42")
		link(t, root, "usr/bin/claude", "../lib/"+claudePkgRel+"/cli.js")
	}
	// A native release in the user's home, as its installer lays it out.
	native := func(t *testing.T, root string) {
		writeTestFile(t, filepath.Join(root, "home", "a", ".local", "share", "claude", "versions", "2.1.341"), "ELF", 0o755)
		link(t, root, "home/a/.local/bin/claude", "../share/claude/versions/2.1.341")
	}
	cases := []struct {
		name    string
		plant   []func(*testing.T, string)
		refused bool
		skill   bool   // PreSkillShellCommand registered
		says    string // the note names this
		not     string // the note must not name this
	}{
		{name: "orphaned package, its command leads to an unknown build", plant: []func(*testing.T, string){orphan},
			says: "/opt/node22/bin/claude", not: "2.1.42"},
		{name: "orphaned package beside a native release in the home", plant: []func(*testing.T, string){orphan, native},
			skill: true, says: "2.1.341", not: "2.1.42"},
		{name: "old package that no command runs", plant: []func(*testing.T, string){func(t *testing.T, root string) {
			plantClaude(t, filepath.Join(root, filepath.FromSlash(usrPkg)), "2.1.42")
		}}, says: "2.1.42"},
		{name: "old package that its own command runs", plant: []func(*testing.T, string){oldNpm}, refused: true, says: "2.1.42"},
		{name: "old package that its own command runs, beside an orphan", plant: []func(*testing.T, string){oldNpm, orphan},
			says: "/opt/node22/bin/claude"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "home", "a"), 0o755); err != nil {
				t.Fatal(err)
			}
			for _, plant := range c.plant {
				plant(t, root)
			}
			settings := filepath.Join(root, "home", "a", ".claude", "settings.json")
			ta := newTestApp(t)
			ta.env["PATH"] = "/usr/bin:/bin"
			var res planResult
			decodeJSON(t, ta.mustRun(t, exitOK, "hooks", "install", "--binary", "/usr/bin/hawkbell", "--scope", "user", "--root", root,
				"--home", "/home/a", "--agents", "claude-code", "--json"), &res)
			if len(res.Plans) != 1 {
				t.Fatalf("plans: %+v", res.Plans)
			}
			p := res.Plans[0]
			b, err := os.ReadFile(settings)
			if c.refused {
				if err == nil || p.Action != "unsupported" || p.Refused != refusedRelease {
					t.Fatalf("not refused: %+v (file read: %v)", p, err)
				}
			} else {
				if err != nil || p.Refused != "" || p.Action != "create" {
					t.Fatalf("not written: %+v (%v)\nstderr: %s", p, err, ta.errb.String())
				}
				if got := strings.Contains(string(b), skillEvent); got != c.skill {
					t.Errorf("%s registered: %v, want %v\nnote: %s", skillEvent, got, c.skill, p.Note)
				}
			}
			if !strings.Contains(p.Note, c.says) {
				t.Errorf("the note does not name %q:\n%s", c.says, p.Note)
			}
			if c.not != "" && strings.Contains(p.Note, c.not) {
				t.Errorf("the note names %q, which counts for nothing:\n%s", c.not, p.Note)
			}
		})
	}
}
