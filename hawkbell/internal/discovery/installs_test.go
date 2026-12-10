package discovery

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

const (
	ccID  = "claude-code"
	ccPkg = "@anthropic-ai/claude-code"
)

func ccManifest(version string) string {
	return fmt.Sprintf(`{"name": %q, "version": %q}`, ccPkg, version)
}

func installsOf(t *testing.T, o Options) ([]Installation, string) {
	t.Helper()
	got, incomplete, err := Installations(context.Background(), o, ccID)
	if err != nil {
		t.Fatalf("Installations: %v", err)
	}
	return got, incomplete
}

func wantInstalls(t *testing.T, got []Installation, want ...Installation) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d installations, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		// AdminOnly depends on who owns the fixture; the tests about it
		// (TestInstallationsAdminOnly) check it themselves, as the ones
		// about commands (installs_launcher_test.go) check Launched and
		// Elsewhere.
		g := got[i]
		g.AdminOnly = want[i].AdminOnly
		g.Launched, g.Elsewhere = want[i].Launched, want[i].Elsewhere
		if g != want[i] {
			t.Errorf("installation %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

// TestInstallationsFindsEachRelease: every place Claude Code is installed at
// is listed once, with the home it lies in and the release the place
// states, and a place that states none is listed without one.
func TestInstallationsFindsEachRelease(t *testing.T) {
	f := newFixture(t)
	f.dir("/home/alice")
	f.dir("/home/bob")
	o := f.opts(f.user("alice"), f.user("bob"))

	got, incomplete := installsOf(t, o)
	wantInstalls(t, got)
	if incomplete != "" {
		t.Errorf("empty machine: incomplete = %q", incomplete)
	}

	// A state directory alone is not an installation.
	f.file("/home/alice/.claude/settings.json", `{}`, 0o600)
	got, _ = installsOf(t, o)
	wantInstalls(t, got)

	// A machine-wide npm package, reached through the bin link too.
	sysPkg := "/usr/lib/node_modules/" + ccPkg
	f.file(sysPkg+"/package.json", ccManifest("2.1.332"), 0o644)
	f.file(sysPkg+"/cli.js", "// stand-in", 0o755)
	f.symlink("/usr/bin/claude", "../lib/node_modules/"+ccPkg+"/cli.js")
	// The native layout in a home: two releases on disk, the link on the
	// older one.
	f.file("/home/alice/.local/share/claude/versions/2.1.340", "ELF", 0o755)
	f.file("/home/alice/.local/share/claude/versions/2.1.300", "ELF", 0o755)
	f.symlink("/home/alice/.local/bin/claude", "/home/alice/.local/share/claude/versions/2.1.300")
	// A plain binary and the former local install in the other home.
	f.file("/home/bob/bin/claude", "ELF", 0o755)
	f.file("/home/bob/.claude/local/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.150"), 0o644)
	// Another product is not Claude Code.
	f.file("/usr/lib/node_modules/@openai/codex/package.json", `{"name": "@openai/codex", "version": "0.1.0"}`, 0o644)

	got, incomplete = installsOf(t, o)
	wantInstalls(t, got,
		Installation{Path: sysPkg, Version: "2.1.332"},
		Installation{Home: "/home/alice", Path: "/home/alice/.local/share/claude/versions/2.1.300", Version: "2.1.300"},
		Installation{Home: "/home/alice", Path: "/home/alice/.local/share/claude/versions/2.1.340", Version: "2.1.340"},
		Installation{Home: "/home/bob", Path: "/home/bob/.claude/local", Version: "2.1.150"},
		Installation{Home: "/home/bob", Path: "/home/bob/bin/claude"},
	)
	if incomplete != "" {
		t.Errorf("incomplete = %q", incomplete)
	}

	// Only the homes asked for are searched.
	got, _ = installsOf(t, f.opts(f.user("bob")))
	wantInstalls(t, got,
		Installation{Path: sysPkg, Version: "2.1.332"},
		Installation{Home: "/home/bob", Path: "/home/bob/.claude/local", Version: "2.1.150"},
		Installation{Home: "/home/bob", Path: "/home/bob/bin/claude"},
	)

	// The inventory scan still reports one best release per owner.
	res, err := Scan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, a := range (fixtureIndex{events: res.Events}).find(event.AssetAgent, ccID) {
		if a.Owner != "alice" {
			continue
		}
		seen++
		if a.Version != "2.1.340" && a.Version != "2.1.332" {
			t.Errorf("alice's Claude Code in the inventory: version %q", a.Version)
		}
	}
	if seen != 1 {
		t.Errorf("alice's Claude Code appears %d times in the inventory", seen)
	}
}

// TestInstallationsHostileHome: what a home holds can make a release
// unknown or the search incomplete, never make it claim a release that the
// place does not state, read outside the home, or run long.
func TestInstallationsHostileHome(t *testing.T) {
	versionOf := func(t *testing.T, plant func(f *fx)) (string, string) {
		t.Helper()
		f := newFixture(t)
		f.dir("/home/alice")
		plant(f)
		got, incomplete := installsOf(t, f.opts(f.user("alice")))
		if len(got) != 1 {
			t.Fatalf("got %+v", got)
		}
		return got[0].Version, incomplete
	}
	userPkg := "/home/alice/.npm-global/lib/node_modules/" + ccPkg

	t.Run("manifest of another package", func(t *testing.T) {
		v, _ := versionOf(t, func(f *fx) {
			f.file(userPkg+"/package.json", `{"name": "left-pad", "version": "9.9.9"}`, 0o644)
		})
		if v != "" {
			t.Errorf("version %q from a manifest that names another package", v)
		}
	})
	for name, version := range map[string]string{
		"control characters": "2.1.332\x1b[2J",
		"too long":           strings.Repeat("9", 200) + ".1.1",
		"no digits":          "latest",
		"not a string":       "",
	} {
		t.Run("version with "+name, func(t *testing.T) {
			v, _ := versionOf(t, func(f *fx) {
				body := ccManifest(version)
				if name == "not a string" {
					body = `{"name": "` + ccPkg + `", "version": {"major": 99}}`
				}
				f.file(userPkg+"/package.json", body, 0o644)
			})
			if v != "" {
				t.Errorf("version %q accepted", v)
			}
		})
	}
	t.Run("manifest is a link out of the home", func(t *testing.T) {
		v, _ := versionOf(t, func(f *fx) {
			f.file("/etc/planted.json", ccManifest("99.0.0"), 0o644)
			f.dir(userPkg)
			f.symlink(userPkg+"/package.json", "/etc/planted.json")
		})
		if v != "" {
			t.Errorf("version %q read through a link out of the home", v)
		}
	})
	t.Run("bin link out of the home", func(t *testing.T) {
		v, _ := versionOf(t, func(f *fx) {
			f.file("/opt/elsewhere/versions/99.0.0", "ELF", 0o755)
			f.symlink("/home/alice/.local/bin/claude", "/opt/elsewhere/versions/99.0.0")
		})
		if v != "" {
			t.Errorf("version %q taken from a link target outside the home", v)
		}
	})
	t.Run("huge manifest", func(t *testing.T) {
		v, _ := versionOf(t, func(f *fx) {
			f.file(userPkg+"/package.json", `{"name": "`+ccPkg+`", "pad": "`+strings.Repeat("x", 21<<20)+`", "version": "99.0.0"}`, 0o644)
		})
		if v != "" {
			t.Errorf("version %q read from a manifest over the size cap", v)
		}
	})

	t.Run("more places than are kept", func(t *testing.T) {
		f := newFixture(t)
		f.dir("/home/alice")
		for i := 0; i < 60; i++ {
			f.file(fmt.Sprintf("/home/alice/.nvm/versions/node/v%d.0.0/lib/node_modules/%s/package.json", i, ccPkg), ccManifest(fmt.Sprintf("2.1.%d", 300+i)), 0o644)
		}
		got, incomplete := installsOf(t, f.opts(f.user("alice")))
		if len(got) == 0 || len(got) > maxSites {
			t.Errorf("%d installations listed, cap %d", len(got), maxSites)
		}
		if incomplete == "" {
			t.Errorf("60 places, %d listed, and the search is called complete", len(got))
		}
	})
	t.Run("more versions than are listed", func(t *testing.T) {
		f := newFixture(t)
		f.dir("/home/alice")
		for i := 0; i < 3000; i++ {
			f.file(fmt.Sprintf("/home/alice/.local/share/claude/versions/2.1.%d", i), "", 0o755)
		}
		start := time.Now()
		_, incomplete := installsOf(t, f.opts(f.user("alice")))
		if incomplete == "" {
			t.Error("3000 version entries and the search is called complete")
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("search took %s", d)
		}
	})
	t.Run("home that is not there", func(t *testing.T) {
		f := newFixture(t)
		got, incomplete := installsOf(t, f.opts(f.user("ghost")))
		if len(got) != 0 || incomplete == "" {
			t.Errorf("got %+v, incomplete %q", got, incomplete)
		}
	})
	t.Run("home that cannot be read", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root reads every directory")
		}
		f := newFixture(t)
		f.file(userPkg+"/package.json", ccManifest("2.1.332"), 0o644)
		if err := os.Chmod(f.real("/home/alice"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(f.real("/home/alice"), 0o755) })
		_, incomplete := installsOf(t, f.opts(f.user("alice")))
		if incomplete == "" {
			t.Error("an unreadable home and the search is called complete")
		}
	})
	t.Run("no time", func(t *testing.T) {
		f := newFixture(t)
		f.file(userPkg+"/package.json", ccManifest("2.1.332"), 0o644)
		o := f.opts(f.user("alice"))
		o.Deadline = time.Nanosecond
		_, incomplete := installsOf(t, o)
		if incomplete == "" {
			t.Error("a search past its deadline is called complete")
		}
	})
}

func TestInstallationsArguments(t *testing.T) {
	f := newFixture(t)
	if _, _, err := Installations(context.Background(), f.opts(), "no-such-product\x1b[2J"); err == nil || strings.Contains(err.Error(), "\x1b") {
		t.Errorf("unknown product: %v", err)
	}
	if _, _, err := Installations(context.Background(), Options{}, ccID); err == nil {
		t.Error("no catalog: no error")
	}
}
