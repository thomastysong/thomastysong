//go:build linux || darwin

package gitremote

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// What is done with links depends on who asks: the account's own process
// follows them as git does, a privileged one opens none.
func TestLookupLinks(t *testing.T) {
	owner := me(t)
	base := root(t)
	real := filepath.Join(base, "real")
	write(t, filepath.Join(real, ".git", "config"), originConfig("https://example.com/alice/diary.git"))
	if err := os.MkdirAll(filepath.Join(real, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := func(target, name string) string {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
		return name
	}

	// The directory itself is reached through a link.
	viaDir := link(real, filepath.Join(base, "links", "notes"))
	// ".git" is a link to another repository's git directory.
	dotgitLink := filepath.Join(base, "dotgit-link")
	link(filepath.Join(real, ".git"), filepath.Join(dotgitLink, ".git"))
	// The config file is a link (Android's repo tool lays checkouts out so).
	cfgLink := filepath.Join(base, "cfg-link")
	link(filepath.Join(real, ".git", "config"), filepath.Join(cfgLink, ".git", "config"))
	// A ".git" file names a link to a git directory.
	ptrLink := filepath.Join(base, "ptr-link")
	gdLink := link(filepath.Join(real, ".git"), filepath.Join(base, "gd-link"))
	write(t, filepath.Join(ptrLink, ".git"), "gitdir: "+gdLink+"\n")
	// "commondir" names a link.
	cdLink := filepath.Join(base, "cd-link")
	write(t, filepath.Join(cdLink, ".git", "commondir"), gdLink+"\n")

	for _, c := range []struct {
		name, dir      string
		follow, noLink bool // found when links are followed; found when none is opened
		root           string
	}{
		{"directory behind a link", viaDir, true, true, real},
		{"subdirectory behind a link", filepath.Join(viaDir, "sub"), true, true, real},
		{".git is a link", dotgitLink, true, false, dotgitLink},
		{"config is a link", cfgLink, true, false, cfgLink},
		{"gitdir names a link", ptrLink, true, false, ptrLink},
		{"commondir names a link", cdLink, true, false, cdLink},
	} {
		got, ok := Lookup(c.dir, Options{Owner: owner, Follow: true})
		if ok != c.follow || (ok && (got.Root != c.root || len(got.Remotes) != 1)) {
			t.Errorf("%s, following links: got %+v ok=%v, want ok=%v root %q", c.name, got, ok, c.follow, c.root)
		}
		got, ok = Lookup(c.dir, Options{Owner: owner})
		if ok != c.noLink {
			t.Errorf("%s, opening no link: got %+v ok=%v, want ok=%v", c.name, got, ok, c.noLink)
		}
		if ok && c.name != "directory behind a link" && c.name != "subdirectory behind a link" {
			t.Errorf("%s: a link was opened: %+v", c.name, got)
		}
	}
	// Opening no link, a directory behind a link is walked by its name:
	// the kernel resolves the link, the repository is the one below it.
	if got, ok := Lookup(viaDir, Options{Owner: owner}); !ok || got.Root != viaDir {
		t.Errorf("directory behind a link, opening no link: got %+v ok=%v", got, ok)
	}
}

// A FIFO where a file is expected must not hold the caller, whoever asks.
func TestLookupFIFO(t *testing.T) {
	owner := me(t)
	base := root(t)
	for _, name := range []string{"config", "commondir"} {
		d := filepath.Join(base, "fifo-"+name)
		write(t, filepath.Join(d, ".git", "HEAD"), "ref: refs/heads/main\n")
		if name != "config" {
			write(t, filepath.Join(d, ".git", "config"), originConfig("https://example.com/a/b.git"))
		}
		if err := syscall.Mkfifo(filepath.Join(d, ".git", name), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, follow := range []bool{true, false} {
			done := make(chan bool, 1)
			go func() {
				_, ok := Lookup(d, Options{Owner: owner, Follow: follow})
				done <- ok
			}()
			select {
			case ok := <-done:
				// A FIFO as "commondir" is passed over and the directory's
				// own config is read; a FIFO as "config" leaves no config.
				if want := name == "commondir"; ok != want {
					t.Errorf("FIFO as %s (follow=%v): ok=%v, want %v", name, follow, ok, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("FIFO as %s (follow=%v): the lookup is blocked", name, follow)
			}
		}
	}
	// ".git" itself is a FIFO.
	d := filepath.Join(base, "fifo-dotgit")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(d, ".git"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, follow := range []bool{true, false} {
		if got, ok := Lookup(d, Options{Owner: owner, Follow: follow}); ok {
			t.Errorf(".git is a FIFO (follow=%v): %+v", follow, got)
		}
	}
}

// A repository of another account is not used: not one planted above the
// directory, and not one a ".git" file points at.
func TestLookupOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to another account")
	}
	const other = 4242
	base := root(t)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	give := func(path string) {
		t.Helper()
		err := filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			return os.Lchown(p, other, other)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// A repository root planted above the account's directory.
	planted := filepath.Join(base, "shared")
	write(t, filepath.Join(planted, ".git", "config"), originConfig("https://example.com/alice/planted.git"))
	mine := filepath.Join(planted, "mine")
	if err := os.MkdirAll(mine, 0o700); err != nil {
		t.Fatal(err)
	}
	give(filepath.Join(planted, ".git"))
	// root's own repository, and the account's ".git" file naming it.
	roots := filepath.Join(base, "roots")
	write(t, filepath.Join(roots, ".git", "config"), originConfig("https://example.com/root/secret.git"))
	pointer := filepath.Join(base, "pointer")
	write(t, filepath.Join(pointer, ".git"), "gitdir: "+filepath.Join(roots, ".git")+"\n")
	give(pointer)
	// The account's own repository, for comparison.
	own := filepath.Join(base, "own")
	write(t, filepath.Join(own, ".git", "config"), originConfig("https://example.com/alice/own.git"))
	give(own)
	// The account's git directory with root's config hard to tell apart by
	// name: a config file of another owner inside it.
	mixed := filepath.Join(base, "mixed")
	write(t, filepath.Join(mixed, ".git", "config"), originConfig("https://example.com/root/mixed.git"))
	give(mixed)
	if err := os.Lchown(filepath.Join(mixed, ".git", "config"), 0, 0); err != nil {
		t.Fatal(err)
	}

	for _, follow := range []bool{true, false} {
		asOther := Options{Owner: "4242", Follow: follow}
		asRoot := Options{Owner: "0", Follow: follow}
		if got, ok := Lookup(mine, asRoot); ok {
			t.Errorf("follow=%v: a repository planted by another account was used: %+v", follow, got)
		}
		if got, ok := Lookup(pointer, asOther); ok {
			t.Errorf("follow=%v: a .git file led to another account's repository: %+v", follow, got)
		}
		if got, ok := Lookup(mixed, asOther); ok {
			t.Errorf("follow=%v: a config file of another owner was read: %+v", follow, got)
		}
		if got, ok := Lookup(own, asOther); !ok || len(got.Remotes) != 1 {
			t.Errorf("follow=%v: the account's own repository was not found: %+v ok=%v", follow, got, ok)
		}
		if got, ok := Lookup(own, asRoot); ok {
			t.Errorf("follow=%v: asked as another owner, the repository was used: %+v", follow, got)
		}
	}
}
