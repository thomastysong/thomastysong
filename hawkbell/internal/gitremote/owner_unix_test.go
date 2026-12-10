//go:build linux || darwin

package gitremote

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// otherUID is an account id that is not the test's.
func otherUID(t *testing.T) string {
	t.Helper()
	n, err := strconv.Atoi(me(t))
	if err != nil {
		t.Skip("the account id is not a number here")
	}
	return strconv.Itoa(n + 1)
}

// The owner rule without privilege: a repository the test's account made
// is the account's, and is not used when the lookup is for another one.
func TestLookupOwnerUnprivileged(t *testing.T) {
	mine, other := me(t), otherUID(t)
	base := root(t)
	own := filepath.Join(base, "own")
	write(t, filepath.Join(own, ".git", "config"), originConfig("https://example.com/alice/own.git"))
	sub := filepath.Join(own, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, follow := range []bool{true, false} {
		if got, ok := Lookup(sub, Options{Owner: mine, Follow: follow}); !ok || len(got.Remotes) != 1 {
			t.Errorf("follow=%v: the account's own repository was not found: %+v ok=%v", follow, got, ok)
		}
		if got, ok := Lookup(sub, Options{Owner: other, Follow: follow}); ok {
			t.Errorf("follow=%v: looked up for another account, the repository was used: %+v", follow, got)
		}
	}
}

// foreign makes the names in paths, and everything below them, look owned
// by another account, for the rest of the test.
func foreign(t *testing.T, other string, paths ...string) {
	t.Helper()
	prev := ownerOf
	t.Cleanup(func() { ownerOf = prev })
	ownerOf = func(f *os.File, fi os.FileInfo, path string) (string, bool) {
		for _, p := range paths {
			if path == p || strings.HasPrefix(path, p+string(filepath.Separator)) {
				return other, true
			}
		}
		return prev(f, fi, path)
	}
}

// The rule that the directory holding ".git" is the account's, without
// privilege: the directory another account owns is made to look so.
// What a planted link leads to is the account's own repository, so only
// that rule refuses it.
func TestLookupTopOwner(t *testing.T) {
	mine, other := me(t), otherUID(t)
	base := root(t)
	home := filepath.Join(base, "home")
	diary := filepath.Join(home, "diary")
	write(t, filepath.Join(diary, ".git", "config"), originConfig("https://example.com/alice/diary.git"))
	wtGit := filepath.Join(diary, ".git", "worktrees", "wt")
	write(t, filepath.Join(wtGit, "commondir"), "../..\n")
	wt := filepath.Join(home, "wt")
	write(t, filepath.Join(wt, ".git"), "gitdir: "+wtGit+"\n")

	shared := filepath.Join(base, "shared")
	mkdir := func(p string) string {
		t.Helper()
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	symShared := mkdir(filepath.Join(shared, "sym"))
	if err := os.Symlink(filepath.Join(diary, ".git"), filepath.Join(symShared, ".git")); err != nil {
		t.Fatal(err)
	}
	hardShared := mkdir(filepath.Join(shared, "hard"))
	if err := os.Link(filepath.Join(wt, ".git"), filepath.Join(hardShared, ".git")); err != nil {
		t.Fatal(err)
	}
	// A planted directory of the account's own, as git's own layout makes
	// it: everything the account's, the directory holding it not.
	dirShared := mkdir(filepath.Join(shared, "dir"))
	write(t, filepath.Join(dirShared, ".git", "config"), originConfig("https://example.com/alice/diary.git"))
	symWork := mkdir(filepath.Join(symShared, "build"))
	hardWork := mkdir(filepath.Join(hardShared, "build"))
	dirWork := mkdir(filepath.Join(dirShared, "build"))
	// The shared directories are another account's; what is in them, the
	// planted names included, looks like the account's own.
	sharedOnly := func(f *os.File, fi os.FileInfo, path string) (string, bool) {
		for _, d := range []string{symShared, hardShared, dirShared} {
			if path == d {
				return other, true
			}
		}
		return fileOwner(f, fi, path)
	}
	prev := ownerOf
	ownerOf = sharedOnly
	defer func() { ownerOf = prev }()

	for _, c := range []struct {
		name, dir      string
		follow, noLink bool
	}{
		{"symbolic link planted above", symWork, false, false},
		{"hard link to a linked worktree's .git file planted above", hardWork, false, false},
		{".git directory planted above", dirWork, false, false},
		{"own repository", diary, true, true},
		{"own linked worktree", wt, true, true},
	} {
		if got, ok := Lookup(c.dir, Options{Owner: mine, Follow: true}); ok != c.follow {
			t.Errorf("%s, following links: got %+v ok=%v, want ok=%v", c.name, got, ok, c.follow)
		}
		if got, ok := Lookup(c.dir, Options{Owner: mine}); ok != c.noLink {
			t.Errorf("%s, opening no link: got %+v ok=%v, want ok=%v", c.name, got, ok, c.noLink)
		}
	}
	// Without the rule the hard link and the symbolic link would be the
	// account's repository: the premise of the test.
	ownerOf = fileOwner
	if _, ok := Lookup(hardWork, Options{Owner: mine}); !ok {
		t.Error("premise: the hard link is not taken for the account's repository when the directory is its own")
	}
	if _, ok := Lookup(symWork, Options{Owner: mine, Follow: true}); !ok {
		t.Error("premise: the symbolic link is not taken for the account's repository when the directory is its own")
	}
}

// With Follow, a ".git" link is followed only when the account made it,
// even in a directory of the account's (one others can write to).
func TestLookupLinkOwner(t *testing.T) {
	mine, other := me(t), otherUID(t)
	base := root(t)
	diary := filepath.Join(base, "diary")
	write(t, filepath.Join(diary, ".git", "config"), originConfig("https://example.com/alice/diary.git"))
	work := filepath.Join(base, "work")
	if err := os.MkdirAll(work, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(work, ".git")
	if err := os.Symlink(filepath.Join(diary, ".git"), link); err != nil {
		t.Fatal(err)
	}
	if _, ok := Lookup(work, Options{Owner: mine, Follow: true}); !ok {
		t.Fatal("premise: the account's own link is not followed")
	}
	prev := ownerOf
	defer func() { ownerOf = prev }()
	ownerOf = func(f *os.File, fi os.FileInfo, path string) (string, bool) {
		if path == link && fi.Mode()&os.ModeSymlink != 0 {
			return other, true
		}
		return prev(f, fi, path)
	}
	if got, ok := Lookup(work, Options{Owner: mine, Follow: true}); ok {
		t.Errorf("a .git link of another account was followed: %+v", got)
	}
}

// The file opened is what is checked: a config that looks like the
// account's by name but whose open file is another's is not read.
func TestLookupOwnerOfTheOpenFile(t *testing.T) {
	mine, other := me(t), otherUID(t)
	base := root(t)
	repo := filepath.Join(base, "repo")
	cfg := filepath.Join(repo, ".git", "config")
	write(t, cfg, originConfig("https://example.com/alice/diary.git"))
	prev := ownerOf
	defer func() { ownerOf = prev }()
	ownerOf = func(f *os.File, fi os.FileInfo, path string) (string, bool) {
		if f != nil && path == cfg {
			return other, true
		}
		return prev(f, fi, path)
	}
	for _, follow := range []bool{true, false} {
		if got, ok := Lookup(repo, Options{Owner: mine, Follow: follow}); ok {
			t.Errorf("follow=%v: a config whose open file is another account's was read: %+v", follow, got)
		}
	}
}

// The open itself does not wait for a FIFO's writer.
func TestOpenFollowFIFO(t *testing.T) {
	base := root(t)
	fifo := filepath.Join(base, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := openFollow(fifo)
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a FIFO was opened as a file")
		}
	case <-time.After(30 * time.Second):
		if f, err := os.OpenFile(fifo, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			f.Close()
		}
		t.Fatal("the open waits for a writer")
	}
	// A link to a regular file is followed.
	file := filepath.Join(base, "file")
	write(t, file, "x")
	if err := os.Symlink(file, filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	f, err := openFollow(filepath.Join(base, "link"))
	if err != nil {
		t.Fatalf("a link to a file was not followed: %v", err)
	}
	f.Close()
}
