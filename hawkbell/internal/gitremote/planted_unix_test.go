//go:build linux || darwin

package gitremote

import (
	"os"
	"path/filepath"
	"testing"
)

// Another account cannot make the account's own repository stand for a
// shared directory it can write to. It plants, in the shared directory
// above the account's working directory, a symbolic link or a hard link to
// the account's own ".git": everything the link leads to is the account's,
// but the directory that holds ".git" is not, so the repository is not the
// account's there (git refuses the same layout as of dubious ownership).
func TestLookupPlantedByAnotherAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to other accounts; TestLookupTopOwner covers the rule without it")
	}
	const victim, attacker = 4242, 4343
	base := root(t)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	chown := func(uid int, paths ...string) {
		t.Helper()
		for _, p := range paths {
			if err := os.Lchown(p, uid, uid); err != nil {
				t.Fatal(err)
			}
		}
	}
	give := func(uid int, path string) {
		t.Helper()
		err := filepath.Walk(path, func(p string, _ os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			return os.Lchown(p, uid, uid)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	mkdir := func(path string, mode os.FileMode) string {
		t.Helper()
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}

	// The victim's repository with the excluded remote, and a linked
	// worktree of it whose ".git" is a file with an absolute "gitdir:".
	home := mkdir(filepath.Join(base, "home"), 0o755)
	diary := filepath.Join(home, "diary")
	write(t, filepath.Join(diary, ".git", "config"), originConfig("https://example.com/alice/diary.git"))
	wtGit := filepath.Join(diary, ".git", "worktrees", "wt")
	write(t, filepath.Join(wtGit, "commondir"), "../..\n")
	wt := filepath.Join(home, "wt")
	write(t, filepath.Join(wt, ".git"), "gitdir: "+wtGit+"\n")
	give(victim, home)

	// A sticky world-writable directory such as /tmp, owned by root, and a
	// group directory the attacker owns.
	sticky := mkdir(filepath.Join(base, "tmp"), 0o1777)
	group := mkdir(filepath.Join(base, "team"), 0o777)
	chown(attacker, group)

	type layout struct {
		name   string
		work   string // the victim's working directory
		follow bool   // also asked with links followed only
	}
	var hostile []layout
	plantIn := func(name, shared string, plant func(dotgit string)) {
		t.Helper()
		plant(filepath.Join(shared, ".git"))
		work := mkdir(filepath.Join(shared, "build-"+name), 0o700)
		chown(victim, work)
		hostile = append(hostile, layout{name: name, work: work})
	}
	symlink := func(target string) func(string) {
		return func(dotgit string) {
			if err := os.Symlink(target, dotgit); err != nil {
				t.Fatal(err)
			}
			chown(attacker, dotgit)
		}
	}
	hardlink := func(target string) func(string) {
		return func(dotgit string) {
			// Made by root here; the kernel lets another account make it
			// where fs.protected_hardlinks is 0 (the kernel default).
			if err := os.Link(target, dotgit); err != nil {
				t.Fatal(err)
			}
		}
	}
	plantIn("sticky-symlink", mkdir(filepath.Join(sticky, "a"), 0o1777), symlink(filepath.Join(diary, ".git")))
	plantIn("sticky-hardlink", mkdir(filepath.Join(sticky, "b"), 0o1777), hardlink(filepath.Join(wt, ".git")))
	plantIn("group-symlink", mkdir(filepath.Join(group, "a"), 0o777), symlink(filepath.Join(diary, ".git")))
	plantIn("group-hardlink", mkdir(filepath.Join(group, "b"), 0o777), hardlink(filepath.Join(wt, ".git")))
	for _, d := range []string{filepath.Join(group, "a"), filepath.Join(group, "b")} {
		chown(attacker, d)
	}

	for _, c := range hostile {
		for _, follow := range []bool{true, false} {
			if got, ok := Lookup(c.work, Options{Owner: "4242", Follow: follow}); ok {
				t.Errorf("%s (follow=%v): a .git another account planted above the directory was used: %+v", c.name, follow, got)
			}
		}
	}

	// The benign neighbours: the victim's own link to its own repository in
	// its own directory, its linked worktree, and its repository itself.
	ownLink := mkdir(filepath.Join(home, "linked"), 0o755)
	if err := os.Symlink(filepath.Join(diary, ".git"), filepath.Join(ownLink, ".git")); err != nil {
		t.Fatal(err)
	}
	give(victim, ownLink)
	for _, c := range []struct {
		name, dir      string
		follow, noLink bool
	}{
		{"own .git link", ownLink, true, false},
		{"own linked worktree", wt, true, true},
		{"own repository", diary, true, true},
	} {
		if got, ok := Lookup(c.dir, Options{Owner: "4242", Follow: true}); ok != c.follow || (ok && len(got.Remotes) != 1) {
			t.Errorf("%s, following links: got %+v ok=%v, want ok=%v", c.name, got, ok, c.follow)
		}
		if got, ok := Lookup(c.dir, Options{Owner: "4242"}); ok != c.noLink {
			t.Errorf("%s, opening no link: got %+v ok=%v, want ok=%v", c.name, got, ok, c.noLink)
		}
	}
}
