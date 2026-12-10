//go:build linux || darwin

package hookcmd

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
)

// otherAccount is an account id that is not the one the test runs as.
func otherAccount(t *testing.T, env Env) string {
	t.Helper()
	n, err := strconv.Atoi(env.UID)
	if err != nil {
		t.Skip("the account id is not a number here")
	}
	return strconv.Itoa(n + 1)
}

// The hook reads a repository's remotes only for the account it runs as,
// pinned without privilege: the repository is the test account's own, and
// asking for another account finds none.
func TestExcluderRemotesOwner(t *testing.T) {
	dir := filepath.Join(realTemp(t), "repo")
	writeFile(t, filepath.Join(dir, ".git", "config"), gitConfig("https://github.com/alice/mine.git"))
	env := exclEnv(nil)
	for owner, want := range map[string]bool{env.UID: true, otherAccount(t, env): false} {
		x := &excluder{owner: owner, real: map[string]string{}, repo: map[string][]string{}}
		if got := len(x.remotes(dir)) > 0; got != want {
			t.Errorf("owner %s: remotes found = %v, want %v", owner, got, want)
		}
	}
}

// The account the hook asks for is the one it runs as.
func TestNewExcluderOwnerIsTheAccount(t *testing.T) {
	dir := filepath.Join(realTemp(t), "repo")
	writeFile(t, filepath.Join(dir, ".git", "config"), gitConfig("https://github.com/alice/mine.git"))
	env := exclEnv(nil)
	pol := &privacy.Policy{Exclude: privacy.Exclusions{Repos: []string{"github.com/alice/*"}}}
	for uid, want := range map[string]bool{env.UID: true, otherAccount(t, env): false} {
		e := env
		e.UID = uid
		w := &work{env: e, policy: pol}
		if got := len(w.newExcluder(nil).remotes(dir)) > 0; got != want {
			t.Errorf("hook as uid %s: remotes found = %v, want %v", uid, got, want)
		}
	}
}

// Another account plants, in a directory it owns above the session's
// working directory, a link to the account's own excluded repository:
// a symbolic link to its .git directory or a hard link to the .git file
// of its linked worktree. The session is not excluded by that (git calls
// the layout dubious too); the account's own link still excludes it.
func TestExcludedRepositoryPlantedLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to another account; internal/gitremote pins the rule without it")
	}
	const attacker = 4242
	base := realTemp(t)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}
	s := newSandbox(t, cfgObserve+"  exclude:\n    repos: [\"github.com/alice/*\"]\n")
	diary := filepath.Join(base, "home", "diary")
	writeFile(t, filepath.Join(diary, ".git", "config"), gitConfig("https://github.com/alice/diary.git"))
	wtGit := filepath.Join(diary, ".git", "worktrees", "wt")
	writeFile(t, filepath.Join(wtGit, "commondir"), "../..\n")
	wt := filepath.Join(base, "home", "wt")
	writeFile(t, filepath.Join(wt, ".git"), "gitdir: "+wtGit+"\n")

	planted := func(name string, plant func(dotgit string) error) string {
		t.Helper()
		shared := filepath.Join(base, "shared-"+name)
		work := filepath.Join(shared, "build")
		mkdirs(t, work)
		if err := os.Chmod(shared, 0o777); err != nil {
			t.Fatal(err)
		}
		if err := plant(filepath.Join(shared, ".git")); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{shared, filepath.Join(shared, ".git")} {
			if err := os.Lchown(p, attacker, attacker); err != nil {
				t.Fatal(err)
			}
		}
		return work
	}
	symWork := planted("symlink", func(dotgit string) error { return os.Symlink(filepath.Join(diary, ".git"), dotgit) })
	// A hard link keeps the inode's owner: the planted name stays the
	// account's own file. Only its directory is the other account's.
	hardWork := planted("hardlink", func(dotgit string) error { return os.Link(filepath.Join(wt, ".git"), dotgit) })
	if err := os.Lchown(filepath.Join(wt, ".git"), os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(base, "home", "own-link")
	mkdirs(t, own)
	if err := os.Symlink(filepath.Join(diary, ".git"), filepath.Join(own, ".git")); err != nil {
		t.Fatal(err)
	}

	for i, c := range []struct {
		name, cwd string
		want      int
	}{
		{"symbolic link planted by another account", symWork, 1},
		{"hard link planted by another account", hardWork, 1},
		{"the account's own link", own, 0},
		{"the account's linked worktree", wt, 0},
	} {
		if got := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-planted-"+strconv.Itoa(i), c.cwd, "echo hello")); got != c.want {
			t.Errorf("%s: %d records, want %d", c.name, got, c.want)
		}
	}
}
