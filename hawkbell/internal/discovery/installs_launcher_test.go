package discovery

import (
	"strings"
	"testing"
)

// wantRun is wantInstalls that also compares Launched and Elsewhere.
func wantRun(t *testing.T, got []Installation, want ...Installation) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d installations, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		g := got[i]
		g.AdminOnly = want[i].AdminOnly
		if g != want[i] {
			t.Errorf("installation %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestInstallationsOrphanedPackage: an npm package whose own command (the
// link npm made in <prefix>/bin) leads somewhere else is not what that
// command runs, so it is not listed and its release counts for nothing.
// The command is followed instead: to a layout that tells the release, or
// else it is a place of unknown release outside the layouts searched
// (Elsewhere).
func TestInstallationsOrphanedPackage(t *testing.T) {
	pkg := "/lib/node_modules/" + ccPkg
	// One account with an empty home, so that only machine-wide places are
	// found.
	machine := func(f *fx) Options {
		f.dir("/home/alice")
		return f.opts(f.user("alice"))
	}
	t.Run("command leads to a native binary of unknown release", func(t *testing.T) {
		f := newFixture(t)
		f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/opt/node22"+pkg+"/cli.js", "// stand-in", 0o755)
		f.file("/opt/claude-code/bin/claude", "ELF", 0o755)
		f.symlink("/opt/node22/bin/claude", "/opt/claude-code/bin/claude")
		got, incomplete := installsOf(t, machine(f))
		if incomplete != "" {
			t.Errorf("incomplete = %q", incomplete)
		}
		wantRun(t, got, Installation{Path: "/opt/node22/bin/claude", Launched: true, Elsewhere: true})
	})
	t.Run("command leads to a native release directory", func(t *testing.T) {
		f := newFixture(t)
		f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/opt/claude/versions/2.1.341", "ELF", 0o755)
		f.symlink("/opt/node22/bin/claude", "../../claude/versions/2.1.341")
		got, _ := installsOf(t, machine(f))
		wantRun(t, got, Installation{Path: "/opt/claude/versions/2.1.341", Version: "2.1.341", Launched: true})
	})
	t.Run("command leads to another npm package", func(t *testing.T) {
		f := newFixture(t)
		f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/srv/node24"+pkg+"/package.json", ccManifest("2.1.340"), 0o644)
		f.symlink("/opt/node22/bin/claude", "/srv/node24"+pkg+"/cli.js")
		got, _ := installsOf(t, machine(f))
		wantRun(t, got, Installation{Path: "/srv/node24" + pkg, Version: "2.1.340", Launched: true})
	})
	t.Run("another command runs the package", func(t *testing.T) {
		f := newFixture(t)
		f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/opt/claude-code/bin/claude", "ELF", 0o755)
		f.symlink("/opt/node22/bin/claude", "/opt/claude-code/bin/claude")
		f.symlink("/usr/local/bin/claude", "/opt/node22"+pkg+"/cli.js")
		got, _ := installsOf(t, machine(f))
		wantRun(t, got,
			Installation{Path: "/opt/node22/bin/claude", Launched: true, Elsewhere: true},
			Installation{Path: "/opt/node22" + pkg, Version: "2.1.42", Launched: true})
	})
	t.Run("command is in a bin directory the search reads", func(t *testing.T) {
		// /usr/local/bin is searched: its command is not Elsewhere, and
		// it is what runs, whatever the package beside it says.
		f := newFixture(t)
		f.file("/usr/local"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/opt/claude-code/bin/claude", "ELF", 0o755)
		f.symlink("/usr/local/bin/claude", "/opt/claude-code/bin/claude")
		got, _ := installsOf(t, machine(f))
		wantRun(t, got, Installation{Path: "/usr/local/bin/claude", Launched: true})
	})
	t.Run("the command is on the account's PATH", func(t *testing.T) {
		// What the account starts by name is the account's, with an
		// unknown release that counts; the machine-wide sighting stays
		// Elsewhere.
		f := newFixture(t)
		f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/opt/claude-code/bin/claude", "ELF", 0o755)
		f.symlink("/opt/node22/bin/claude", "/opt/claude-code/bin/claude")
		o := machine(f)
		o.SearchPath = []string{"/opt/node22/bin"}
		got, _ := installsOf(t, o)
		wantRun(t, got,
			Installation{Path: "/opt/node22/bin/claude", Launched: true, Elsewhere: true},
			Installation{Home: "/home/alice", Path: "/opt/node22/bin/claude", Launched: true})
	})
	t.Run("in a home, the command leads out of the prefix", func(t *testing.T) {
		f := newFixture(t)
		f.dir("/home/alice")
		nvm := "/home/alice/.nvm/versions/node/v20.0.0"
		f.file(nvm+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.symlink(nvm+"/bin/claude", "/opt/claude-code/bin/claude")
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got, Installation{Home: "/home/alice", Path: nvm + "/bin/claude", Launched: true, Elsewhere: true})
	})
	t.Run("in a home, the command leads to the native install", func(t *testing.T) {
		f := newFixture(t)
		f.dir("/home/alice")
		nvm := "/home/alice/.nvm/versions/node/v20.0.0"
		f.file(nvm+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/home/alice/.local/share/claude/versions/2.1.341", "ELF", 0o755)
		f.symlink(nvm+"/bin/claude", "/home/alice/.local/share/claude/versions/2.1.341")
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got, Installation{Home: "/home/alice", Path: "/home/alice/.local/share/claude/versions/2.1.341", Version: "2.1.341", Launched: true})
	})
	t.Run("an account's npmrc prefix, whose bin directory is searched", func(t *testing.T) {
		// The command is in a place the search reads, so it is not
		// Elsewhere: its unknown release counts like any other.
		f := newFixture(t)
		f.dir("/home/alice")
		f.file("/home/alice/.npmrc", "prefix=/srv/alice-npm\n", 0o600)
		f.file("/srv/alice-npm"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file("/srv/alice-npm/lib/node_modules/claude-next/package.json", `{"name":"claude-next"}`, 0o644)
		f.symlink("/srv/alice-npm/bin/claude", "../lib/node_modules/claude-next/cli.js")
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got, Installation{Home: "/home/alice", Path: "/srv/alice-npm/bin/claude", Launched: true})
	})
}

// TestInstallationsPackageCommands: a package is listed with its release
// whether its command was found or not, as run only when a command leads
// into it; only where its own command leads elsewhere is it dropped. A
// command that is a plain file, a directory or missing tells nothing.
func TestInstallationsPackageCommands(t *testing.T) {
	pkg := "/lib/node_modules/" + ccPkg
	listed := func(run bool) []Installation {
		return []Installation{{Path: "/opt/node22" + pkg, Version: "2.1.42", Launched: run}}
	}
	cases := []struct {
		name string
		prep func(f *fx)
		want []Installation
	}{
		{"command leads into the package", func(f *fx) {
			f.symlink("/opt/node22/bin/claude", "../lib/node_modules/"+ccPkg+"/cli.js")
		}, listed(true)},
		{"command spells the package another way", func(f *fx) {
			f.symlink("/opt/node22/bin/claude", "/opt/node22/lib/node_modules/./"+ccPkg+"/cli.js")
		}, listed(true)},
		{"no command", func(*fx) {}, listed(false)},
		{"command is a plain file", func(f *fx) {
			f.file("/opt/node22/bin/claude", "#!/bin/sh\n", 0o755)
		}, listed(false)},
		{"command is a directory", func(f *fx) {
			f.dir("/opt/node22/bin/claude")
		}, listed(false)},
		{"command is a dangling link into the package", func(f *fx) {
			f.symlink("/opt/node22/bin/claude", "../lib/node_modules/"+ccPkg+"/missing.js")
		}, listed(true)},
		{"command leads to a sibling with a similar name", func(f *fx) {
			f.file("/opt/node22/lib/node_modules/"+ccPkg+"-old/cli.js", "//", 0o755)
			f.symlink("/opt/node22/bin/claude", "../lib/node_modules/"+ccPkg+"-old/cli.js")
		}, []Installation{{Path: "/opt/node22/bin/claude", Launched: true, Elsewhere: true}}},
		{"command climbs out with dot-dot", func(f *fx) {
			f.symlink("/opt/node22/bin/claude", "../lib/node_modules/"+ccPkg+"/../../../../../../etc/claude")
		}, []Installation{{Path: "/opt/node22/bin/claude", Launched: true, Elsewhere: true}}},
		{"command is a long link", func(f *fx) {
			f.symlink("/opt/node22/bin/claude", "/"+strings.Repeat("x/", 1500)+"claude")
		}, []Installation{{Path: "/opt/node22/bin/claude", Launched: true, Elsewhere: true}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
			f.file("/opt/node22"+pkg+"/cli.js", "// stand-in", 0o755)
			tc.prep(f)
			f.dir("/home/alice")
			got, incomplete := installsOf(t, f.opts(f.user("alice")))
			if incomplete != "" {
				t.Errorf("incomplete = %q", incomplete)
			}
			wantRun(t, got, tc.want...)
		})
	}
}

// TestInstallationsLaunched: the places other layouts record count as run
// when a command found leads to them or into them, and not otherwise.
func TestInstallationsLaunched(t *testing.T) {
	t.Run("native install and its command", func(t *testing.T) {
		f := newFixture(t)
		f.file("/home/alice/.local/share/claude/versions/2.1.341", "ELF", 0o755)
		f.file("/home/alice/.local/share/claude/versions/2.1.300", "ELF", 0o755)
		f.symlink("/home/alice/.local/bin/claude", "../share/claude/versions/2.1.341")
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got, Installation{Home: "/home/alice", Path: "/home/alice/.local/share/claude/versions/2.1.341", Version: "2.1.341", Launched: true})
	})
	t.Run("native install without its command", func(t *testing.T) {
		f := newFixture(t)
		f.file("/home/alice/.local/share/claude/versions/2.1.42", "ELF", 0o755)
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got, Installation{Home: "/home/alice", Path: "/home/alice/.local/share/claude/versions/2.1.42", Version: "2.1.42"})
	})
	t.Run("Homebrew cask and its command", func(t *testing.T) {
		f := newFixture(t)
		f.dir("/home/alice")
		f.file("/opt/homebrew/Caskroom/claude-code/2.1.42/claude", "ELF", 0o755)
		f.symlink("/opt/homebrew/bin/claude", "../Caskroom/claude-code/2.1.42/claude")
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got,
			Installation{Path: "/opt/homebrew/Caskroom/claude-code/2.1.42", Version: "2.1.42", Launched: true},
			Installation{Path: "/opt/homebrew/Caskroom/claude-code/2.1.42/claude", Version: "2.1.42", Launched: true})
	})
	t.Run("local npm install and its command", func(t *testing.T) {
		f := newFixture(t)
		f.file("/home/alice/.claude/local/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.symlink("/home/alice/.claude/local/node_modules/.bin/claude", "../"+ccPkg+"/cli.js")
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got, Installation{Home: "/home/alice", Path: "/home/alice/.claude/local", Version: "2.1.42", Launched: true})
	})
	t.Run("local npm install without its command", func(t *testing.T) {
		f := newFixture(t)
		f.file("/home/alice/.claude/local/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.42"), 0o644)
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got, Installation{Home: "/home/alice", Path: "/home/alice/.claude/local", Version: "2.1.42"})
	})
	t.Run("an account's link does not make a machine-wide package run", func(t *testing.T) {
		f := newFixture(t)
		f.file("/usr/lib/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.symlink("/home/alice/.local/bin/claude", "/usr/lib/node_modules/"+ccPkg+"/cli.js")
		got, _ := installsOf(t, f.opts(f.user("alice")))
		wantRun(t, got,
			Installation{Path: "/usr/lib/node_modules/" + ccPkg, Version: "2.1.42"},
			Installation{Home: "/home/alice", Path: "/home/alice/.local/bin/claude", Launched: true})
	})
}
