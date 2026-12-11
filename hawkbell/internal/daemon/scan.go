package daemon

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/gitremote"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
)

// scanner schedules discovery: a full scan at start and every
// scan.full_every, differential scans every scan.interval, and a project
// scan for every new session working directory. It also refreshes the hook
// registration view the pipeline's Hooked reads. And it tells the pipeline
// which records belong to an excluded repository (markExcludedRepos).
type scanner struct {
	d     *daemon
	projQ chan projectReq
	mnt   *mountView       // whose working directories mean the same here (mountview.go)
	repos *gitremote.Cache // the repository a directory belongs to, for privacy.exclude.repos

	// changeKey is the identity key, which keys the change digests the
	// state database keeps for user-authored assets
	// (discovery.Options.ChangeKey). Nil when it could not be loaded:
	// discovery then keys them for this run only, and each such asset
	// reads as changed once after a restart, and once more after the
	// first restart with the key back.
	changeKey []byte

	repoMu     sync.Mutex
	repoAgents map[string]repoMark // uid + agent pid -> the excluded repository that agent process started in
	otherHost  atomic.Uint64       // record directories not looked up: they name another host

	mu       sync.Mutex
	recent   map[string]time.Time // uid + cwd -> when queued
	perUser  map[string]*hourCount
	scanning bool
	projIDs  map[string]bool // assets project scans reported while a full scan ran
}

type projectReq struct {
	dir, uid string
}

type hourCount struct {
	start time.Time
	n     int
}

const (
	projectQueue       = 64
	projectAgain       = 6 * time.Hour // the same directory is scanned again only after this
	projectPerUserHour = 60
	projectDeadline    = 15 * time.Second
	projectPause       = 200 * time.Millisecond
	maxRecentProjects  = 4096
	hooksEvery         = 10 * time.Minute

	repoAnswerTTL  = time.Minute     // a directory's repository is read again after this
	repoAnswerWait = 2 * time.Second // the longest a collector waits for a file system to answer
	maxRepoAgents  = 1024            // agent processes remembered as started in an excluded repository
	maxRepoDirs    = 4               // directories of one record that are looked up
)

func newScanner(d *daemon) *scanner {
	return &scanner{
		d:       d,
		projQ:   make(chan projectReq, projectQueue),
		mnt:     newMountView("/proc"),
		repos:   gitremote.NewCache(repoAnswerTTL, repoAnswerWait),
		recent:  map[string]time.Time{},
		perUser: map[string]*hourCount{},
		projIDs: map[string]bool{},
	}
}

func (s *scanner) enabled() bool { return config.On(s.d.cfg.Sources.Scan.Enabled, true) }

func (s *scanner) projectsEnabled() bool {
	return s.enabled() && config.On(s.d.cfg.Sources.Scan.Projects, true) && s.d.cfg.HostRoot == ""
}

// noteSessions looks at the records the collectors hand over, before the
// pipeline takes them: it marks those of an excluded repository
// (markExcludedRepos, whether or not project scans are on) and queues a
// project scan for working directories of sessions not seen recently. It
// runs on the collectors' goroutines.
func (s *scanner) noteSessions(evs []*event.Event) {
	s.markExcludedRepos(evs)
	if !s.projectsEnabled() {
		return
	}
	for _, ev := range evs {
		if ev == nil || ev.Kind != event.KindActivity || ev.Session == nil || ev.Session.CWD == "" || ev.User == nil || ev.User.ID == "" {
			continue
		}
		if ev.Source == event.SourceProcess || ev.Source == event.SourceOsquery {
			// A child process's working directory is wherever a build or a
			// shell went, not the session's project; agent roots are
			// handled by noteAgents.
			continue
		}
		probe := &event.Event{
			Kind:    event.KindActivity,
			User:    &event.User{Name: ev.User.Name, ID: ev.User.ID},
			Session: &event.Session{ID: ev.Session.ID, CWD: ev.Session.CWD},
		}
		if ev.Repo != nil {
			r := *ev.Repo
			probe.Repo = &r
		}
		if ev.Agent != nil {
			probe.Agent = &event.Agent{ID: ev.Agent.ID}
		}
		// No process to check the mount namespace of: these records come
		// from spools and logs under this sensor's own file system (in
		// node mode, from accounts of the sensor's own image), whose paths
		// name directories in its view.
		s.queueProject(probe, 0)
	}
}

// queueProject applies the privacy exclusions (an excluded session's
// project is never read), the per-directory and per-account rate limits,
// and queues the scan without blocking. pid is the process whose working
// directory this is, when the process monitor saw it: a process that does
// not share the sensor's file system view (another container, seen through
// the host's pid namespace) is never scanned, because its path names
// something else here (mountview.go).
func (s *scanner) queueProject(probe *event.Event, pid int) {
	cwd, uid := probe.Session.CWD, probe.User.ID
	if !filepath.IsAbs(cwd) || filepath.Clean(cwd) != cwd || len(cwd) > 4096 {
		return
	}
	now := s.d.env.now()
	key := uid + "\x00" + cwd
	// A refusal is remembered per process, so the same path from a process
	// that does share the view is still scanned.
	foreignKey := key + "\x00pid:" + strconv.Itoa(pid)
	s.mu.Lock()
	if t, ok := s.recent[key]; ok && now.Sub(t) < projectAgain {
		s.mu.Unlock()
		return
	}
	if t, ok := s.recent[foreignKey]; ok && pid > 0 && now.Sub(t) < projectAgain {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	if pid > 0 && !s.mnt.same(pid, cwd) {
		s.d.board.add("scan.project_foreign_ns", 1)
		s.mark(foreignKey, now)
		return
	}
	if s.reposExcluded() && (probe.Repo == nil || probe.Repo.Remote == "") {
		// The directory's repository, as for a record (markExcludedRepos):
		// a project in an excluded repository is not read.
		if m, ok := s.excludedRepoAt(cwd, uid); ok {
			setRepo(probe, m)
		}
	}
	if s.d.policy.Excluded(probe) {
		s.d.board.add("scan.project_excluded", 1)
		s.mark(key, now)
		return
	}
	s.mu.Lock()
	hc := s.perUser[uid]
	if hc == nil || now.Sub(hc.start) >= time.Hour {
		hc = &hourCount{start: now}
		s.perUser[uid] = hc
	}
	if hc.n >= projectPerUserHour {
		s.mu.Unlock()
		s.d.board.add("scan.project_rate_limited", 1)
		return
	}
	hc.n++
	s.mu.Unlock()
	select {
	case s.projQ <- projectReq{dir: cwd, uid: uid}:
		s.mark(key, now)
	default:
		s.d.board.add("scan.project_dropped", 1)
	}
}

// Repository exclusions (privacy.exclude.repos) for the records the daemon
// collects.
//
// The exclusion matches a record's repo.remote, and only OTLP records carry
// one: a transcript, a hook record and a process record name a directory.
// So before the pipeline takes a record, the daemon finds the repository
// that directory belongs to by reading the repository's own files (package
// gitremote: no git is run, no symbolic link is opened, only files owned by
// the record's account are read) and, when a remote of it is excluded, puts
// that remote and the repository's root on the record. The pipeline's
// exclusion step then drops the record and remembers its session, as for
// any other exclusion. A record that is not excluded is left as it came:
// what is read from a repository is never put on a record that is written.
//
// What is looked up: the session's working directory and the directory it
// started in, and the path of a project-scoped asset or check. For a
// process record the directory is the one the process named, which is read
// only when it is the same directory in the sensor's own view
// (mountview.go). Not looked up, and so not excluded by repository: in
// host_root mode (a record's path names a directory of the host, not of the
// sensor); a process in another mount namespace; a directory the sensor's
// own view hides (with the packaged unit: the accounts' /tmp); a repository
// on a file system that does not answer within repoAnswerWait, or whose
// config the account changes faster than its read budget allows (both
// counted in exclude.repo_unanswered); on Windows a directory, or a
// ".git" or "commondir" file's target, on another host (a UNC path: the
// service runs as LocalSystem, and looking at it would make the machine
// authenticate to that host; counted in exclude.repo_refused). A remote
// past the part of a config that is read is not seen (counted in
// exclude.repo_truncated when nothing else in it is excluded).
//
// An agent process that started in an excluded repository is remembered by
// pid until its stop record, and every process record attributed to it is
// excluded with it: its commands run wherever they run, and they are still
// that session's. The stop record itself names no directory.

// repoMark is the excluded repository a record belongs to.
type repoMark struct{ root, remote string }

// reposExcluded reports whether repositories are excluded and the paths in
// records name directories in the sensor's own view.
func (s *scanner) reposExcluded() bool {
	return s.d.policy != nil && len(s.d.policy.Exclude.Repos) > 0 && s.d.cfg.HostRoot == ""
}

// markExcludedRepos puts the excluded repository on the records that
// belong to one.
func (s *scanner) markExcludedRepos(evs []*event.Event) {
	if !s.reposExcluded() {
		return
	}
	for _, ev := range evs {
		s.markExcludedRepo(ev)
	}
	if n := s.repos.Timeouts() + s.repos.Refused(); n > 0 {
		s.d.board.set("exclude.repo_unanswered", n)
	}
	if n := s.otherHost.Load() + s.repos.OtherHost(); n > 0 {
		s.d.board.set("exclude.repo_refused", n)
	}
}

func (s *scanner) markExcludedRepo(ev *event.Event) {
	defer func() {
		// The collectors call this for every record: a bug here costs the
		// answer for one record, not the collector.
		if recover() != nil {
			s.d.board.add("exclude.repo_errors", 1)
		}
	}()
	if ev == nil || ev.Kind == event.KindHealth || ev.User == nil || ev.User.ID == "" {
		return
	}
	if ev.Repo != nil && ev.Repo.Remote != "" {
		return // the record names its repository itself
	}
	uid := ev.User.ID
	fromProcess := ev.Source == event.SourceProcess || ev.Source == event.SourceOsquery
	agent := ""
	if fromProcess && ev.Agent != nil && ev.Agent.PID > 0 {
		agent = uid + "\x00" + strconv.Itoa(ev.Agent.PID)
	}
	if agent != "" && ev.Type != event.TypeAgentProcessStart {
		s.repoMu.Lock()
		m, ok := s.repoAgents[agent]
		if ok && ev.Type == event.TypeAgentProcessStop {
			delete(s.repoAgents, agent)
		}
		s.repoMu.Unlock()
		if ok {
			setRepo(ev, m)
			s.d.board.add("exclude.repo_matched", 1)
			return
		}
	}
	m, ok := s.excludedRepoOf(ev, uid, fromProcess)
	if agent != "" && ev.Type == event.TypeAgentProcessStart {
		// A start record is the first of its process: what an earlier
		// process with this pid was is forgotten either way.
		s.repoMu.Lock()
		if ok {
			if s.repoAgents == nil {
				s.repoAgents = map[string]repoMark{}
			}
			if len(s.repoAgents) >= maxRepoAgents {
				clear(s.repoAgents)
			}
			s.repoAgents[agent] = m
		} else {
			delete(s.repoAgents, agent)
		}
		s.repoMu.Unlock()
	}
	if ok {
		setRepo(ev, m)
		s.d.board.add("exclude.repo_matched", 1)
	}
}

// excludedRepoOf looks the record's directories up.
func (s *scanner) excludedRepoOf(ev *event.Event, uid string, fromProcess bool) (repoMark, bool) {
	dirs := privacy.SessionDirs(ev)
	if ev.Asset != nil && ev.Asset.Scope == event.ScopeProject && ev.Asset.Path != "" {
		dirs = append(dirs, ev.Asset.Path)
	}
	if ev.Check != nil && ev.Check.Scope == event.ScopeProject && ev.Check.Subject != "" {
		dirs = append(dirs, ev.Check.Subject)
	}
	if len(dirs) > maxRepoDirs {
		dirs = dirs[:maxRepoDirs]
	}
	for _, dir := range dirs {
		if !filepath.IsAbs(dir) || len(dir) > 4096 {
			continue
		}
		if !localPath(dir) {
			s.otherHost.Add(1)
			continue
		}
		if fromProcess && !s.sameView(ev, dir) {
			s.d.board.add("exclude.repo_foreign_ns", 1)
			continue
		}
		if m, ok := s.excludedRepoAt(dir, uid); ok {
			return m, true
		}
	}
	return repoMark{}, false
}

// excludedRepoAt returns the repository dir belongs to when one of its
// remotes is excluded. dir may also be a file in the repository.
func (s *scanner) excludedRepoAt(dir, uid string) (repoMark, bool) {
	repo, ok := s.repos.Lookup(filepath.Clean(dir), gitremote.Options{Owner: uid})
	if !ok {
		return repoMark{}, false
	}
	if remote := s.d.policy.ExcludedRemote(repo.Remotes); remote != "" {
		return repoMark{root: repo.Root, remote: remote}, true
	}
	if repo.Truncated {
		s.d.board.add("exclude.repo_truncated", 1)
	}
	return repoMark{}, false
}

// localPath is gitremote.LocalPath; a variable so that tests can apply
// the Windows rule on any system.
var localPath = gitremote.LocalPath

// sameView reports whether dir, a directory a process record names, is that
// directory in the sensor's own view: for the process itself or, when it is
// gone (most commands end before their record is read), for the agent
// process it belongs to.
func (s *scanner) sameView(ev *event.Event, dir string) bool {
	pid := 0
	if ev.Process != nil {
		pid = ev.Process.PID
	}
	if pid > 0 && s.mnt.same(pid, dir) {
		return true
	}
	if ev.Agent != nil && ev.Agent.PID > 0 && ev.Agent.PID != pid {
		return s.mnt.same(ev.Agent.PID, dir)
	}
	return pid <= 0 && s.mnt.same(0, dir)
}

// setRepo puts the excluded repository on a record, keeping what the
// record already says about its repository.
func setRepo(ev *event.Event, m repoMark) {
	r := event.Repo{}
	if ev.Repo != nil {
		r = *ev.Repo
	}
	r.Root, r.Remote = m.root, m.remote
	ev.Repo = &r
}

func (s *scanner) mark(key string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.recent) >= maxRecentProjects {
		for k, t := range s.recent {
			if now.Sub(t) >= projectAgain {
				delete(s.recent, k)
			}
		}
		if len(s.recent) >= maxRecentProjects {
			clear(s.recent)
		}
	}
	s.recent[key] = now
}

// noteAgents queues project scans for the working directories of agent
// processes the monitor sees (root-observed, so they also cover agents
// without hooks or transcripts).
func (s *scanner) noteAgents(agents []agentCWD) {
	if !s.projectsEnabled() {
		return
	}
	for _, a := range agents {
		if a.cwd == "" || a.user.ID == "" {
			continue
		}
		s.queueProject(&event.Event{
			Kind:    event.KindActivity,
			User:    &event.User{Name: a.user.Name, ID: a.user.ID},
			Session: &event.Session{CWD: a.cwd},
			Agent:   &event.Agent{ID: a.agent},
		}, a.pid)
	}
}

type agentCWD struct {
	agent, cwd string
	user       event.User
	pid        int
}

// projectWorker runs the queued project scans one at a time.
func (s *scanner) projectWorker(ctx context.Context) error {
	d := s.d
	for {
		var req projectReq
		select {
		case <-ctx.Done():
			return nil
		case req = <-s.projQ:
		}
		if d.gate.idle() {
			continue
		}
		u, ok := d.users.byID(req.uid)
		if !ok {
			d.board.add("scan.project_unknown_user", 1)
			continue
		}
		if !ownProjectDir(req.dir, req.uid) {
			// The directory comes from a user-written record: the sensor
			// only looks into directories that account owns, never into
			// /etc or another account's tree on its say-so.
			d.board.add("scan.project_refused", 1)
			continue
		}
		res, err := discovery.ScanProject(ctx, req.dir, u, discovery.Options{
			Catalog:   d.cat,
			Prev:      s.prev(),
			ChangeKey: s.changeKey,
			Reassess:  true,
			Host:      &d.host,
			Env:       d.scanEnv,
			Deadline:  projectDeadline,
			Now:       d.env.now,
		})
		d.board.add("scan.project_runs", 1)
		if err != nil {
			d.board.add("scan.project_errors", 1)
			continue
		}
		s.mu.Lock()
		if s.scanning {
			for _, ev := range res.Events {
				if ev.Asset != nil && ev.Asset.ID != "" {
					s.projIDs[ev.Asset.ID] = true
				}
			}
		}
		s.mu.Unlock()
		d.ingest(res.Events...)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(projectPause):
		}
	}
}

// prev is the state database's view of present assets, for differential
// output; nil without a database (every asset is then new).
func (s *scanner) prev() map[string]string {
	if s.d.store == nil {
		return nil
	}
	m, err := s.d.store.Snapshot()
	if err != nil {
		return nil
	}
	if m == nil {
		m = map[string]string{}
	}
	return m
}

// run schedules the machine scans and the hook view refresh.
func (s *scanner) run(ctx context.Context) error {
	d := s.d
	if !s.enabled() {
		d.board.surface(event.SurfaceStatus{Name: "scan", Status: "disabled", Reason: "config"})
	}
	interval := d.cfg.Sources.Scan.Interval.D()
	if interval < time.Minute {
		interval = time.Hour
	}
	fullEvery := d.cfg.Sources.Scan.FullEvery.D()
	if fullEvery <= 0 {
		fullEvery = 24 * time.Hour
	}
	var lastFull, lastScan, lastHooks time.Time
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	if !d.gate.idle() {
		// Before the first scan, which can take a minute: the pipeline's
		// coverage logic needs to know where hooks are installed.
		s.refreshHooks(ctx)
	}
	for {
		now := d.env.now()
		if s.enabled() && !d.gate.idle() && (lastScan.IsZero() || now.Sub(lastScan) >= interval) {
			full := lastFull.IsZero() || now.Sub(lastFull) >= fullEvery
			s.scan(ctx, full)
			lastScan = d.env.now()
			if full {
				lastFull = lastScan
			}
			lastHooks = time.Time{} // refresh the hook view right after a scan
		}
		if ctx.Err() != nil {
			return nil
		}
		if !d.gate.idle() && (lastHooks.IsZero() || now.Sub(lastHooks) >= hooksEvery) {
			s.refreshHooks(ctx)
			lastHooks = d.env.now()
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// scan runs one machine scan and records its outcome in the state
// database: MarkScan with the ids the scan saw when it was complete, with a
// zero finish time (nothing removed) when it was not.
func (s *scanner) scan(ctx context.Context, full bool) {
	d := s.d
	started := d.env.now()
	prev := s.prev()
	s.mu.Lock()
	s.scanning = true
	clear(s.projIDs)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.scanning = false
		s.mu.Unlock()
	}()
	var users []platform.UserHome
	if d.cfg.HostRoot == "" {
		users = d.users.all()
	}
	res, err := discovery.Scan(ctx, discovery.Options{
		Catalog:   d.cat,
		Users:     users,
		HostRoot:  d.cfg.HostRoot,
		Projects:  config.On(d.cfg.Sources.Scan.Projects, true),
		Prev:      prev,
		ChangeKey: s.changeKey,
		Full:      full,
		Reassess:  true,
		Host:      &d.host,
		Env:       d.scanEnv,
		Processes: d.procSnapshot(),
		Now:       d.env.now,
	})
	d.board.add("scan.runs", 1)
	if err != nil {
		d.board.add("scan.errors", 1)
		d.board.surface(event.SurfaceStatus{Name: "scan", Status: "failed", Reason: "error"})
		d.log.Warn("discovery scan failed", "error", err)
		if d.store != nil {
			_ = d.store.MarkScan(started, time.Time{}, nil)
		}
		return
	}
	d.ingest(res.Events...)
	led := res.Ledger
	complete := prev != nil && !led.Truncated && !ledgerIncomplete(led) && ctx.Err() == nil
	if d.store != nil {
		var err error
		if complete {
			err = d.store.MarkScan(started, d.env.now(), s.seen(prev, res.Events))
		} else {
			err = d.store.MarkScan(started, time.Time{}, nil)
		}
		if err != nil {
			d.board.add("scan.mark_errors", 1)
			d.noteStateErr(err)
		}
	}
	d.board.set("scan.assets_reported", uint64(reported(res.Events)))
	d.board.add("scan.denied", uint64(led.Denied))
	d.board.add("scan.read_errors", uint64(led.Errors))
	surf := event.SurfaceStatus{Name: "scan", Status: "ok", LastEvent: event.At(d.env.now()), Errors: uint64(led.Errors)}
	if !complete {
		d.board.add("scan.incomplete", 1)
		surf.Status, surf.Reason = "degraded", "incomplete"
	}
	d.board.surface(surf)
}

// reported counts the records a scan writes: those it returned only for
// their posture checks (Asset.PostureOnly) are not.
func reported(evs []*event.Event) int {
	n := 0
	for _, ev := range evs {
		if ev.Asset == nil || !ev.Asset.PostureOnly {
			n++
		}
	}
	return n
}

// ledgerIncomplete reports discovery's own verdict that removals could not
// be concluded (a refused home, a read error, a cap).
func ledgerIncomplete(l discovery.Ledger) bool {
	for _, n := range l.Notes {
		if strings.HasPrefix(n, "removals not reported") {
			return true
		}
	}
	return false
}

// seen is every asset the scan observed: the previous view minus what it
// reported removed, plus what it reported, plus what project scans reported
// while it ran (applied to the database before MarkScan, they must not be
// taken for removed).
func (s *scanner) seen(prev map[string]string, evs []*event.Event) []string {
	set := make(map[string]bool, len(prev)+len(evs))
	for id := range prev {
		set[id] = true
	}
	for _, ev := range evs {
		if ev.Asset == nil || ev.Asset.ID == "" {
			continue
		}
		if ev.Asset.Change == event.ChangeRemoved {
			delete(set, ev.Asset.ID)
		} else {
			set[ev.Asset.ID] = true
		}
	}
	s.mu.Lock()
	for id := range s.projIDs {
		set[id] = true
	}
	s.mu.Unlock()
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	return out
}

// refreshHooks rebuilds the hook registration view from hookinstall.Status
// for every account.
func (s *scanner) refreshHooks(ctx context.Context) {
	d := s.d
	view := map[[2]string]string{}
	users := d.users.all()
	installed := s.installedReleases(ctx, users)
	for _, u := range users {
		states, err := d.env.hookStatus(d.cat, hookinstall.Options{
			Home:      u.Home,
			Env:       d.procs.envFor(u.UID, d.cat),
			Root:      d.cfg.HostRoot,
			GOOS:      runtime.GOOS,
			Installed: installed,
		})
		if err != nil {
			d.board.add("hooks.status_errors", 1)
			continue
		}
		for agent, st := range combineHookStates(states) {
			if u.Name != "" {
				view[[2]string{agent, u.Name}] = st
			}
			if u.UID != "" {
				view[[2]string{agent, u.UID}] = st
			}
		}
	}
	d.hooks.set(view)
	d.board.add("hooks.status_refreshes", 1)
}

// releaseSearch bounds the search for installed agent releases in one
// refresh of the hook view.
const releaseSearch = 20 * time.Second

// installedReleases looks up, once per refresh, the installations of every
// agent whose hook file depends on the installed release (Claude Code: an
// event only newer releases know), so that a file that does not suit the
// installed release is not reported as a working registration.
func (s *scanner) installedReleases(ctx context.Context, users []platform.UserHome) map[string]hookinstall.Installed {
	d := s.d
	ids := hookinstall.ReleaseAware(d.cat, nil)
	if len(ids) == 0 || d.env.installations == nil {
		return nil
	}
	otherHomes := ""
	if !d.env.privileged {
		otherHomes = "the daemon runs without privilege and reads its own account's home only"
	}
	o := discovery.Options{Catalog: d.cat, Users: users, HostRoot: d.cfg.HostRoot, Deadline: releaseSearch}
	out := make(map[string]hookinstall.Installed, len(ids))
	for _, id := range ids {
		found, incomplete, err := d.env.installations(ctx, o, id)
		// The same view as hooks install and status build (cmd/hawkbell
		// hookReleasesWith), less the caller's PATH, which a service has
		// none of worth searching.
		in := hookinstall.Installed{Incomplete: incomplete, OtherHomes: otherHomes, Searched: discovery.SearchedLayouts(false)}
		if err != nil {
			in.Incomplete = "the search failed"
			d.board.add("hooks.release_search_errors", 1)
		}
		for _, f := range found {
			in.Releases = append(in.Releases, hookinstall.Release{Version: f.Version, Path: f.Path, Home: f.Home, AdminOnly: f.AdminOnly,
				Launched: f.Launched, Elsewhere: f.Elsewhere})
		}
		out[id] = in
	}
	return out
}

// combineHookStates reduces hookinstall's per-scope states to the one value
// per agent that engine.Options.Hooked expects: managed | user | modified |
// shadowed | unsupported | missing, the best tier that is effective first.
// insecure_permissions counts as modified (registered, but a non-admin can
// rewrite it); foreign_only as missing.
func combineHookStates(states []hookinstall.State) map[string]string {
	rank := map[string]int{"managed": 0, "user": 1, "modified": 2, "shadowed": 3, "unsupported": 4, "missing": 5}
	out := map[string]string{}
	for _, st := range states {
		v := ""
		switch st.Status {
		case hookinstall.StatusManaged:
			v = "managed"
		case hookinstall.StatusUser:
			v = "user"
		case hookinstall.StatusModified, hookinstall.StatusInsecure:
			v = "modified"
		case hookinstall.StatusShadowed:
			v = "shadowed"
		case hookinstall.StatusUnsupported:
			v = "unsupported"
		default:
			v = "missing"
		}
		if cur, ok := out[st.AgentID]; !ok || rank[v] < rank[cur] {
			out[st.AgentID] = v
		}
	}
	return out
}

// ownProjectDir reports whether dir is a real directory (not a link) owned
// by the account. Where ownership cannot be read (Windows without a SID
// match) discovery's own per-file owner check still applies. A path of
// another host is not looked at: on Windows, as LocalSystem, that would
// make the machine authenticate to a host the record's author picked.
func ownProjectDir(dir, uid string) bool {
	if !localPath(dir) {
		return false
	}
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	owner, ok := platform.PathOwner(dir)
	return !ok || owner == uid
}

// scanEnv is discovery.Options.Env: the relocation variables the process
// monitor saw for the account.
func (d *daemon) scanEnv(u platform.UserHome) map[string]string {
	return d.procs.envFor(u.UID, d.cat)
}

// procSnapshot converts the monitor's agent roots for discovery, which uses
// them to mark agents as running.
func (d *daemon) procSnapshot() []platform.Proc {
	agents := d.procs.list()
	if len(agents) == 0 {
		return nil
	}
	out := make([]platform.Proc, 0, len(agents))
	for _, a := range agents {
		out = append(out, platform.Proc{
			PID: a.PID, PPID: a.PPID, Name: a.Name, Exe: a.Exe, Args: a.Args,
			Start: a.Start, UID: a.User.ID, User: a.User.Name,
		})
	}
	return out
}
