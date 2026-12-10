package daemon

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// gitRepo makes dir a git working tree whose origin is remote.
func gitRepo(t *testing.T, dir, remote string) {
	t.Helper()
	mustMkdir(t, filepath.Join(dir, ".git", "refs"), 0o755)
	mustWrite(t, filepath.Join(dir, ".git", "HEAD"), "ref: refs/heads/main\n", 0o644)
	mustWrite(t, filepath.Join(dir, ".git", "config"),
		"[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = "+remote+"\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n", 0o644)
}

func recordIn(src event.Source, uid, session, cwd string) *event.Event {
	ev := event.New(event.KindActivity, event.TypeToolPre, src)
	ev.Agent = &event.Agent{ID: "claude-code"}
	ev.User = &event.User{Name: "alice", ID: uid}
	ev.Session = &event.Session{ID: session, CWD: cwd}
	return ev
}

// excludedFixture is a daemon whose operator excluded one remote pattern,
// with one repository that matches it and one that does not. Project scans
// are off: recognizing an excluded repository must not depend on them.
func excludedFixture(t *testing.T) (f *fixture, d *daemon, out *captureSink, diary, work string) {
	t.Helper()
	f = newFixture(t)
	f.cfg.Privacy.Exclude.Repos = []string{"github.com/alice/*"}
	off := false
	f.cfg.Sources.Scan.Projects = &off
	diary = filepath.Join(f.user.Home, "src", "diary")
	work = filepath.Join(f.user.Home, "src", "work")
	gitRepo(t, diary, "https://github.com/alice/diary.git")
	gitRepo(t, work, "git@github.com:acme/app.git")
	mustMkdir(t, filepath.Join(diary, "notes", "2026"), 0o755)
	d, out = f.unitDaemon()
	return f, d, out, diary, work
}

// privacy.exclude.repos has to hold for the records the daemon collects
// itself. Transcript, process and hook records name a directory and no
// remote, so before they reach the pipeline the daemon finds the
// repository the directory belongs to and puts the matching remote on the
// record, which is the field the exclusion matches on.
func TestExcludedRepositoryIsRecognized(t *testing.T) {
	f, d, _, diary, work := excludedFixture(t)
	defer d.pipe.Close()
	uid := f.user.UID
	sub := filepath.Join(diary, "notes", "2026")

	tr := recordIn(event.SourceTranscript, uid, "s-tr", sub)
	hook := recordIn(event.SourceHook, uid, "s-hook", diary)
	// Started in the repository, working somewhere else now.
	moved := recordIn(event.SourceHook, uid, "s-moved", filepath.Join(f.user.Home, "elsewhere"))
	moved.Labels = map[string]string{"project_dir": diary}
	// An adapter record keeps what it already says about its repository.
	adapter := recordIn(event.SourceAdapter, uid, "s-ad", diary)
	adapter.Repo = &event.Repo{Branch: "main"}
	// A declaration found inside the repository's tree.
	asset := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
	asset.User = &event.User{Name: "alice", ID: uid}
	asset.Asset = &event.Asset{ID: "a1", Scope: event.ScopeProject, Path: filepath.Join(diary, ".mcp.json")}

	other := recordIn(event.SourceTranscript, uid, "s-work", work)
	outside := recordIn(event.SourceTranscript, uid, "s-out", filepath.Join(f.user.Home, "elsewhere"))
	noAccount := recordIn(event.SourceTranscript, "", "s-anon", diary)
	health := event.New(event.KindHealth, event.TypeHealthError, event.SourceSensor)
	health.User = &event.User{Name: "alice", ID: uid}
	health.Session = &event.Session{CWD: diary}
	// A record that names its own remote is judged on that.
	named := recordIn(event.SourceOTel, uid, "s-otel", diary)
	named.Repo = &event.Repo{Remote: "https://github.com/acme/app.git"}

	d.scans.noteSessions([]*event.Event{tr, hook, moved, adapter, asset, other, outside, noAccount, health, named, nil})

	for name, ev := range map[string]*event.Event{"transcript": tr, "hook": hook, "started inside": moved, "adapter": adapter, "project asset": asset} {
		if ev.Repo == nil || ev.Repo.Remote != "https://github.com/alice/diary.git" || ev.Repo.Root != diary {
			t.Errorf("%s record in the excluded repository: repo = %+v", name, ev.Repo)
		}
		if !d.policy.Excluded(ev) {
			t.Errorf("%s record in the excluded repository is not excluded", name)
		}
	}
	if adapter.Repo == nil || adapter.Repo.Branch != "main" {
		t.Errorf("the adapter record lost its branch: %+v", adapter.Repo)
	}
	for name, ev := range map[string]*event.Event{"another repository": other, "no repository": outside, "no account": noAccount, "health": health} {
		if ev.Repo != nil {
			t.Errorf("%s: a repository was put on the record: %+v", name, ev.Repo)
		}
		if d.policy.Excluded(ev) {
			t.Errorf("%s: excluded", name)
		}
	}
	if named.Repo.Remote != "https://github.com/acme/app.git" || named.Repo.Root != "" {
		t.Errorf("a record's own remote was replaced: %+v", named.Repo)
	}
	if n := d.board.get("exclude.repo_matched"); n != 5 {
		t.Errorf("exclude.repo_matched = %d, want 5", n)
	}

	// A remote URL can carry a password. It is not copied onto the record,
	// dropped or not.
	vault := filepath.Join(f.user.Home, "src", "vault")
	gitRepo(t, vault, "https://alice:"+strings.Repeat("p", 16)+"@github.com/alice/vault.git")
	secret := recordIn(event.SourceTranscript, uid, "s-vault", vault)
	d.scans.noteSessions([]*event.Event{secret})
	if secret.Repo == nil || secret.Repo.Remote != "https://github.com/alice/vault.git" || !d.policy.Excluded(secret) {
		t.Errorf("remote with a password: repo = %+v", secret.Repo)
	}
}

// Through the pipeline: nothing of a session in an excluded repository is
// written, its later records included, and the session next to it is.
func TestExcludedRepositorySessionShipsNothing(t *testing.T) {
	f, d, out, diary, work := excludedFixture(t)
	uid := f.user.UID
	cmd := func(ev *event.Event, id, command string) *event.Event {
		ev.Tool = &event.Tool{Name: "Bash", Kind: event.ToolShell, UseID: id}
		ev.Target = &event.Target{Command: command}
		ev.Content = &event.Content{ToolInput: map[string]any{"command": command}}
		return ev
	}
	d.ingest(
		cmd(recordIn(event.SourceTranscript, uid, "s-diary", diary), "toolu_d1", "echo in-the-diary"),
		// The same session after a cd out of the repository.
		cmd(recordIn(event.SourceTranscript, uid, "s-diary", f.user.Home), "toolu_d2", "echo after-cd"),
		cmd(recordIn(event.SourceTranscript, uid, "s-work", work), "toolu_w1", "echo at-work"),
	)
	d.pipe.Close()
	ids := out.useIDs()
	if ids["toolu_d1"] || ids["toolu_d2"] {
		t.Errorf("records of the session in the excluded repository were written: %v", ids)
	}
	if !ids["toolu_w1"] {
		t.Errorf("the session in another repository was not written: %v", ids)
	}
	for _, e := range out.all() {
		if e.Session != nil && e.Session.ID == "s-diary" {
			t.Errorf("a %s/%s record of the excluded session was written", e.Kind, e.Type)
		}
		if e.Repo != nil && e.Repo.Remote != "" {
			t.Errorf("a remote read from a repository was written on a %s record: %+v", e.Type, e.Repo)
		}
	}
}

// What the daemon reads to find a repository is written by the account it
// watches. It is root, so it opens no link and nothing of another owner,
// and in host_root mode, where a record's path does not name a directory in
// the sensor's own view, it reads nothing at all.
func TestExcludedRepositoryHostileLayouts(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixture trees use symlinks")
	}
	f, d, _, diary, _ := excludedFixture(t)
	defer d.pipe.Close()
	uid := f.user.UID
	home := f.user.Home

	// ".git" is a link to a real repository's git directory.
	linked := filepath.Join(home, "src", "linked")
	mustMkdir(t, linked, 0o755)
	if err := os.Symlink(filepath.Join(diary, ".git"), filepath.Join(linked, ".git")); err != nil {
		t.Fatal(err)
	}
	// The config file is a link.
	cfgLink := filepath.Join(home, "src", "cfglink")
	mustMkdir(t, filepath.Join(cfgLink, ".git"), 0o755)
	if err := os.Symlink(filepath.Join(diary, ".git", "config"), filepath.Join(cfgLink, ".git", "config")); err != nil {
		t.Fatal(err)
	}
	// A config file far over the size that is read, with the remote at its end.
	big := filepath.Join(home, "src", "big")
	mustMkdir(t, filepath.Join(big, ".git"), 0o755)
	mustWrite(t, filepath.Join(big, ".git", "config"),
		strings.Repeat("; padding padding padding padding padding padding padding\n", 12000)+"[remote \"origin\"]\n\turl = https://github.com/alice/big.git\n", 0o644)

	evs := []*event.Event{
		recordIn(event.SourceTranscript, uid, "s1", linked),
		recordIn(event.SourceTranscript, uid, "s2", cfgLink),
		recordIn(event.SourceTranscript, uid, "s3", big),
		recordIn(event.SourceTranscript, uid, "s4", "relative/diary"),
		recordIn(event.SourceTranscript, uid, "s5", diary+"/../diary/"+strings.Repeat("x/", 3000)),
	}
	d.scans.noteSessions(evs)
	for i, ev := range evs {
		if ev.Repo != nil {
			t.Errorf("record %d (%s): a repository was read: %+v", i+1, ev.Session.ID, ev.Repo)
		}
	}

	// host_root mode.
	d.cfg.HostRoot = filepath.Join(f.root, "host")
	ev := recordIn(event.SourceTranscript, uid, "s6", diary)
	d.scans.noteSessions([]*event.Event{ev})
	if ev.Repo != nil {
		t.Errorf("host_root mode: a path of the host was read in the sensor's view: %+v", ev.Repo)
	}
	d.cfg.HostRoot = ""

	// A repository of another account in a directory the session names.
	if os.Getuid() != 0 {
		t.Log("not root: the other-owner case is not run")
		return
	}
	foreign := filepath.Join(home, "src", "foreign")
	gitRepo(t, foreign, "https://github.com/alice/foreign.git")
	for _, p := range []string{filepath.Join(foreign, ".git"), filepath.Join(foreign, ".git", "config")} {
		if err := os.Chown(p, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}
	ev = recordIn(event.SourceTranscript, uid, "s7", foreign)
	d.scans.noteSessions([]*event.Event{ev})
	if ev.Repo != nil {
		t.Errorf("a repository owned by another account was used: %+v", ev.Repo)
	}
}

// Process records carry the directory as the process names it. It is read
// only when it names the same directory in the sensor's view, and an agent
// process that started in an excluded repository stays excluded with
// everything it runs, wherever its children go, until it ends.
func TestExcludedRepositoryProcessRecords(t *testing.T) {
	f, d, _, diary, work := excludedFixture(t)
	defer d.pipe.Close()
	s := d.scans
	uid := f.user.UID
	p := newFakeMountProc(t)
	p.add("self", "mnt:[4026532300]", "")
	p.add("300", "mnt:[4026532300]", "")    // an agent in the sensor's namespace
	p.add("301", "mnt:[4026532400]", work)  // an agent in a container; its cwd is another directory here
	p.add("302", "mnt:[4026532300]", "")    // another agent in the sensor's namespace
	p.add("303", "mnt:[4026532401]", diary) // own namespace, the same directory here
	s.mnt = newMountView(p.proc)

	proc := func(typ string, agentPID, pid int, cwd string) *event.Event {
		ev := event.New(event.KindActivity, typ, event.SourceProcess)
		ev.Agent = &event.Agent{ID: "claude-code", PID: agentPID}
		ev.User = &event.User{Name: "alice", ID: uid}
		ev.Process = &event.Process{PID: pid, Name: "x"}
		if cwd != "" {
			ev.Session = &event.Session{CWD: cwd}
		}
		return ev
	}
	marked := func(ev *event.Event) bool { return ev.Repo != nil && ev.Repo.Remote != "" && d.policy.Excluded(ev) }

	start := proc(event.TypeAgentProcessStart, 300, 300, diary)
	child := proc(event.TypeProcessExec, 300, 9001, filepath.Join(f.user.Home, "elsewhere")) // the child is gone, its directory is outside
	stop := proc(event.TypeAgentProcessStop, 300, 300, "")
	s.noteSessions([]*event.Event{start, child, stop})
	if !marked(start) || !marked(child) || !marked(stop) {
		t.Errorf("agent started in the excluded repository: start %v, child %v, stop %v", marked(start), marked(child), marked(stop))
	}
	// The pid is used again by an agent somewhere else: nothing is carried over.
	again := proc(event.TypeAgentProcessStart, 300, 300, work)
	child2 := proc(event.TypeProcessExec, 300, 9002, work)
	s.noteSessions([]*event.Event{again, child2})
	if again.Repo != nil || child2.Repo != nil {
		t.Errorf("a later agent with the same pid inherited the exclusion: %+v %+v", again.Repo, child2.Repo)
	}
	// After the stop record the agent is forgotten.
	late := proc(event.TypeProcessExec, 300, 9003, work)
	s.noteSessions([]*event.Event{late})
	if late.Repo != nil {
		t.Errorf("an agent that ended is still remembered: %+v", late.Repo)
	}

	// A container's agent names a path that is another directory here.
	foreign := proc(event.TypeAgentProcessStart, 301, 301, diary)
	s.noteSessions([]*event.Event{foreign})
	if foreign.Repo != nil {
		t.Errorf("a path from another mount namespace was read here: %+v", foreign.Repo)
	}
	if n := d.board.get("exclude.repo_foreign_ns"); n != 1 {
		t.Errorf("exclude.repo_foreign_ns = %d, want 1", n)
	}
	// Its own namespace, but the path is the same directory here.
	same := proc(event.TypeAgentProcessStart, 303, 303, diary)
	s.noteSessions([]*event.Event{same})
	if !marked(same) {
		t.Error("an agent whose directory is the same directory here was not recognized")
	}
	// A child that is gone, of an agent that shares the sensor's view and
	// did not start in the repository: only that record.
	gone := proc(event.TypeProcessExec, 302, 9004, diary)
	next := proc(event.TypeProcessExec, 302, 9005, work)
	s.noteSessions([]*event.Event{gone, next})
	if !marked(gone) || next.Repo != nil {
		t.Errorf("child in the excluded repository: %v; its sibling elsewhere: %+v", marked(gone), next.Repo)
	}
}

// A project scan reads files of the project. It is not queued for a
// directory in an excluded repository, whoever reported the directory.
func TestExcludedRepositoryIsNotScanned(t *testing.T) {
	f, d, _, diary, work := excludedFixture(t)
	defer d.pipe.Close()
	on := true
	f.cfg.Sources.Scan.Projects = &on
	s := d.scans
	p := newFakeMountProc(t)
	p.add("self", "mnt:[4026532300]", "")
	p.add("300", "mnt:[4026532300]", "")
	s.mnt = newMountView(p.proc)
	user := event.User{Name: f.user.Name, ID: f.user.UID}
	s.noteAgents([]agentCWD{
		{agent: "claude-code", cwd: filepath.Join(diary, "notes"), user: user, pid: 300},
		{agent: "claude-code", cwd: work, user: user, pid: 300},
	})
	s.noteSessions([]*event.Event{recordIn(event.SourceTranscript, f.user.UID, "s", diary)})
	got := map[string]bool{}
	for len(s.projQ) > 0 {
		got[(<-s.projQ).dir] = true
	}
	if len(got) != 1 || !got[work] {
		t.Errorf("queued project scans %v, want only %s", got, work)
	}
	if n := d.board.get("scan.project_excluded"); n != 2 {
		t.Errorf("scan.project_excluded = %d, want 2", n)
	}
}
