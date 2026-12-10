package discovery

import (
	"strings"
	"testing"
)

// TestScanMarksAPackageNoCommandRuns: an npm package of an agent whose own
// command (the link npm made in <prefix>/bin) leads to another
// installation stays in the inventory with its version, which is a fact
// about the disk, but is marked: launched=false and a note that it is not
// the version the agent's command runs. A package something runs, or whose
// command tells nothing, is not marked.
func TestScanMarksAPackageNoCommandRuns(t *testing.T) {
	pkg := "/lib/node_modules/" + ccPkg
	orphanAt := func(f *fx, prefix string) {
		f.file(prefix+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		f.file(prefix+pkg+"/cli.js", "// stand-in", 0o755)
		f.file("/opt/claude-code/bin/claude", "ELF", 0o755)
		f.symlink(prefix+"/bin/claude", "/opt/claude-code/bin/claude")
	}
	cases := []struct {
		name     string
		plant    func(f *fx)
		version  string
		unlaunch bool
	}{
		{"the package's command leads to a native binary", func(f *fx) {
			orphanAt(f, "/opt/node22")
		}, "2.1.42", true},
		{"the same, the account has state of its own", func(f *fx) {
			orphanAt(f, "/opt/node22")
			f.dir("/home/alice/.claude")
		}, "2.1.42", true},
		{"a package in a home whose command leads out", func(f *fx) {
			orphanAt(f, "/home/alice/.nvm/versions/node/v20.0.0")
		}, "2.1.42", true},
		{"beside a native install the account runs", func(f *fx) {
			orphanAt(f, "/opt/node22")
			f.file("/home/alice/.local/share/claude/versions/2.1.341", "ELF", 0o755)
			f.symlink("/home/alice/.local/bin/claude", "/home/alice/.local/share/claude/versions/2.1.341")
		}, "2.1.42", true},
		// Not marked.
		{"the package's command leads into it", func(f *fx) {
			f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
			f.symlink("/opt/node22/bin/claude", "../lib/node_modules/"+ccPkg+"/cli.js")
		}, "2.1.42", false},
		{"no command at all", func(f *fx) {
			f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
		}, "2.1.42", false},
		{"the command is a plain file", func(f *fx) {
			f.file("/opt/node22"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
			f.file("/opt/node22/bin/claude", "#!/bin/sh\n", 0o755)
		}, "2.1.42", false},
		{"a command in a searched bin directory runs the package", func(f *fx) {
			orphanAt(f, "/opt/node22")
			f.symlink("/usr/local/bin/claude", "/opt/node22"+pkg+"/cli.js")
		}, "2.1.42", false},
		{"a command in the account's bin directory runs the package", func(f *fx) {
			orphanAt(f, "/opt/node22")
			f.symlink("/home/alice/.local/bin/claude", "/opt/node22"+pkg+"/cli.js")
		}, "2.1.42", false},
		{"another package of the same release is run", func(f *fx) {
			orphanAt(f, "/opt/node22")
			f.file("/usr/local"+pkg+"/package.json", ccManifest("2.1.42"), 0o644)
			f.symlink("/usr/local/bin/claude", "../lib/node_modules/"+ccPkg+"/cli.js")
		}, "2.1.42", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.dir("/home/alice")
			c.plant(f)
			a := claudeAsset(t, f, f.opts(f.user("alice")))
			if a.Version != c.version {
				t.Errorf("version = %q, want %q", a.Version, c.version)
			}
			switch {
			case c.unlaunch && (a.Launched == nil || *a.Launched):
				t.Errorf("launched = %v, want false", a.Launched)
			case !c.unlaunch && a.Launched != nil:
				t.Errorf("launched = %v, want absent", *a.Launched)
			}
			note := a.Detail[detailLaunch]
			if c.unlaunch != (note != "") {
				t.Errorf("detail %s = %q", detailLaunch, note)
			}
			if c.unlaunch && !strings.Contains(note, "not the version the claude command runs") {
				t.Errorf("note %q does not say what the command runs", note)
			}
		})
	}
}

// TestUnlaunchedChangesTheObservation: the digest the inventory compares
// scans with changes when a package stops (or starts) being run, and stays
// as it was for every asset that is not marked.
func TestUnlaunchedChangesTheObservation(t *testing.T) {
	f := newFixture(t)
	f.dir("/home/alice")
	f.file("/opt/node22/lib/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.42"), 0o644)
	plain := claudeAsset(t, f, f.opts(f.user("alice")))
	if plain.Launched != nil {
		t.Fatalf("launched = %v", *plain.Launched)
	}
	f.file("/opt/claude-code/bin/claude", "ELF", 0o755)
	f.symlink("/opt/node22/bin/claude", "/opt/claude-code/bin/claude")
	marked := claudeAsset(t, f, f.opts(f.user("alice")))
	if marked.Launched == nil || marked.SHA256 == plain.SHA256 {
		t.Errorf("marked %v, digest %s (before %s)", marked.Launched, marked.SHA256, plain.SHA256)
	}
	unmarked := *marked
	unmarked.Launched, unmarked.SHA256 = nil, ""
	if observationDigest(&unmarked) != plain.SHA256 {
		t.Errorf("an unmarked asset's digest changed")
	}
}
