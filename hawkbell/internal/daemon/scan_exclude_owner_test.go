package daemon

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The daemon reads a repository only for the account of the record,
// pinned without privilege: the repository is the test account's, and a
// record of another account in it does not take its exclusion.
func TestExcludedRepositoryOwnerUnprivileged(t *testing.T) {
	f, d, _, diary, _ := excludedFixture(t)
	defer d.pipe.Close()
	n, err := strconv.Atoi(f.user.UID)
	if err != nil {
		t.Skip("the account id is not a number here")
	}
	ev := recordIn(event.SourceTranscript, f.user.UID, "p-own", diary)
	d.scans.noteSessions([]*event.Event{ev})
	if ev.Repo == nil {
		t.Fatal("premise: the account's own excluded repository was not marked")
	}
	ev = recordIn(event.SourceTranscript, strconv.Itoa(n+1), "p-other", diary)
	d.scans.noteSessions([]*event.Event{ev})
	if ev.Repo != nil {
		t.Errorf("a repository owned by another account was used: %+v", ev.Repo)
	}
}

// On Windows the service runs as LocalSystem: a directory a record names
// on another host is not looked at (the machine would authenticate to that
// host), neither for the exclusion nor for a project scan, and that is
// counted. The Windows rule is applied here to what this system can spell.
func TestExcludedRepositoryOtherHost(t *testing.T) {
	f, d, _, diary, _ := excludedFixture(t)
	defer d.pipe.Close()
	prev := localPath
	defer func() { localPath = prev }()
	localPath = func(p string) bool { return !strings.HasPrefix(p, "//") && !strings.HasPrefix(p, `\\`) }

	remote := recordIn(event.SourceTranscript, f.user.UID, "s-unc", "//127.0.0.1/share/diary")
	// Working on a share now, started in the excluded repository.
	started := recordIn(event.SourceTranscript, f.user.UID, "s-unc2", "//127.0.0.1/share/x")
	started.Labels = map[string]string{"project_dir": diary}
	local := recordIn(event.SourceTranscript, f.user.UID, "s-local", diary)
	d.scans.noteSessions([]*event.Event{remote, started, local})
	if remote.Repo != nil {
		t.Errorf("a directory on another host was looked up: %+v", remote.Repo)
	}
	if started.Repo == nil || local.Repo == nil {
		t.Errorf("a local directory of the excluded repository was not marked: %+v %+v", started.Repo, local.Repo)
	}
	if n := d.board.get("exclude.repo_refused"); n != 2 {
		t.Errorf("exclude.repo_refused = %d, want 2", n)
	}
	if ownProjectDir("//127.0.0.1/share/diary", f.user.UID) {
		t.Error("a project directory on another host was looked at")
	}
	if runtime.GOOS != "windows" && !ownProjectDir(diary, f.user.UID) {
		t.Error("premise: the account's own project directory was refused")
	}
}

// A config longer than what is read may hold an excluded remote further
// down: the record is not excluded for it, and that is counted.
func TestExcludedRepositoryTruncatedConfig(t *testing.T) {
	f, d, _, _, _ := excludedFixture(t)
	defer d.pipe.Close()
	big := filepath.Join(f.user.Home, "src", "big")
	mustMkdir(t, filepath.Join(big, ".git"), 0o755)
	mustWrite(t, filepath.Join(big, ".git", "config"),
		strings.Repeat("; padding padding padding padding padding padding padding\n", 12000)+"[remote \"origin\"]\n\turl = https://github.com/alice/big.git\n", 0o644)
	ev := recordIn(event.SourceTranscript, f.user.UID, "s-big", big)
	d.scans.noteSessions([]*event.Event{ev})
	if ev.Repo != nil {
		t.Errorf("a remote past the part that is read was seen: %+v", ev.Repo)
	}
	if n := d.board.get("exclude.repo_truncated"); n != 1 {
		t.Errorf("exclude.repo_truncated = %d, want 1", n)
	}
}

// A hard link another account plants above the session's directory, to
// the account's own linked worktree's .git file: no symbolic link is
// involved and the file is the account's, but the directory holding it is
// not, so the daemon does not take the account's repository for it.
func TestExcludedRepositoryPlantedHardLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give a directory to another account; internal/gitremote pins the rule without it")
	}
	f, d, _, diary, _ := excludedFixture(t)
	defer d.pipe.Close()
	wtGit := filepath.Join(diary, ".git", "worktrees", "wt")
	mustWrite(t, filepath.Join(wtGit, "commondir"), "../..\n", 0o644)
	wt := filepath.Join(f.user.Home, "src", "wt")
	mustWrite(t, filepath.Join(wt, ".git"), "gitdir: "+wtGit+"\n", 0o644)
	shared := filepath.Join(f.root, "shared")
	work := filepath.Join(shared, "build")
	mustMkdir(t, work, 0o755)
	if err := os.Link(filepath.Join(wt, ".git"), filepath.Join(shared, ".git")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(shared, 4242, 4242); err != nil {
		t.Fatal(err)
	}
	planted := recordIn(event.SourceTranscript, f.user.UID, "s-planted", work)
	own := recordIn(event.SourceTranscript, f.user.UID, "s-wt", wt)
	d.scans.noteSessions([]*event.Event{planted, own})
	if planted.Repo != nil {
		t.Errorf("a .git another account planted above the directory was used: %+v", planted.Repo)
	}
	if own.Repo == nil {
		t.Error("the account's own linked worktree was not recognized")
	}
}
