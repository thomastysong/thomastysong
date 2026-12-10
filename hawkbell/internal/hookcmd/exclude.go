package hookcmd

import (
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/gitremote"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// Privacy exclusions in the hook.
//
// privacy.Policy.Excluded decides from a record's own fields. The hook
// adds what only a process running as the account, on the machine, at that
// moment can know:
//
//   - which repository the session's directory belongs to. No hook payload
//     names a remote, so privacy.exclude.repos is answered from the
//     repository's own files (package gitremote);
//   - what a path is once symbolic links are resolved: a working directory
//     reached through a link, and an excluded path that is itself a link
//     (agents report the physical directory);
//   - the project of a Cursor conversation (workspace_roots), which the
//     record keeps only when it has no working directory;
//   - that an earlier record of the session was excluded. An excluded
//     session stays excluded when the agent changes directory, and for a
//     payload that names no directory at all. The hook is a new process on
//     every call, so it keeps a note per excluded session in the account's
//     spool state: a file whose name is a hash of agent and session id
//     (spool.SaveState) and whose content is the time it was written. It
//     says nothing about the session and is deleted with the rest of the
//     session state, retention.spool after its last write; the hook
//     writes it again while records of the session keep coming.
//
// A session excluded for the account it runs as needs no note: every
// record of that account is excluded anyway. Without an exclusion that
// names paths or repositories no note is written and none is read.

const (
	// maxExcludeDirs bounds the directories examined for one record.
	maxExcludeDirs = 8
	// maxLinkedGlobs bounds the path patterns whose leading directory is
	// resolved through the file system.
	maxLinkedGlobs = 32
	// maxDirLen is the longest directory that is resolved.
	maxDirLen = 4096
	// noteRefresh is the age at which the note of an excluded session is
	// written again, at most; a quarter of retention.spool when that is
	// shorter.
	noteRefresh = time.Hour
)

// excludedStateAgent is the first half of the spool state key of an
// excluded session's note; the session id is the second. The spool hashes
// both into the file name. The daemon lists the note names of every
// account's spools (spool.NoteNames) and drops the telemetry of a session
// whose note it finds (spool.ExcludedNoteKey), so the key comes from the
// one definition both sides use.
func excludedStateAgent(agentID string) string { return spool.ExcludedNoteAgent(agentID) }

// sessionID names one session of one agent.
type sessionID struct{ agent, session string }

func sessionOf(e *event.Event) (sessionID, bool) {
	if e == nil || e.Session == nil || e.Session.ID == "" {
		return sessionID{}, false
	}
	s := sessionID{session: e.Session.ID}
	if e.Agent != nil {
		s.agent = e.Agent.ID
	}
	return s, true
}

// How one record is excluded.
type exclusion int

const (
	notExcluded exclusion = iota
	// recordExcluded: for the account, which holds for every record
	// without being remembered, or because the decision itself failed.
	recordExcluded
	// sessionExcluded: for where the session works. Its later records are
	// excluded too.
	sessionExcluded
)

// excluder decides the exclusions for the records of one payload.
type excluder struct {
	pol   *privacy.Policy // the exclusions, path patterns also under the names the file system gives them
	acct  *privacy.Policy // the account exclusions alone; nil when there are none
	paths bool            // path patterns are configured
	repos bool            // repository patterns are configured
	owner string          // the account, as gitremote.Options.Owner
	roots []string        // Cursor workspace roots
	real  map[string]string
	repo  map[string][]string
}

func (w *work) newExcluder(payload []byte) *excluder {
	ex := w.policy.Exclude
	x := &excluder{
		paths: len(ex.Paths) > 0,
		repos: len(ex.Repos) > 0,
		owner: w.env.UID,
		real:  map[string]string{},
		repo:  map[string][]string{},
	}
	pol := *w.policy
	if x.paths {
		pol.Exclude.Paths = linkedGlobs(ex.Paths, w.env.Home)
	}
	x.pol = &pol
	if len(ex.Users) > 0 {
		x.acct = &privacy.Policy{Exclude: privacy.Exclusions{Users: ex.Users}}
	}
	if (x.paths || x.repos) && w.agentID == hookio.AgentCursor {
		x.roots = topLevelStringList(payload, "workspace_roots", maxExcludeDirs)
	}
	return x
}

// decide reports whether e is excluded and how.
func (x *excluder) decide(e *event.Event) (res exclusion) {
	defer func() {
		if recover() != nil {
			// As in privacy.Policy.Excluded: a bug here must not turn
			// exclusion off for this record.
			res = recordExcluded
		}
	}()
	if x.acct != nil && x.acct.Excluded(e) {
		return recordExcluded
	}
	if x.pol.Excluded(e) {
		return sessionExcluded
	}
	if e.Kind == event.KindHealth || (!x.paths && !x.repos) {
		return notExcluded
	}
	dirs := privacy.SessionDirs(e)
	n := len(dirs)
	dirs = append(dirs, x.roots...)
	if len(dirs) > maxExcludeDirs {
		dirs = dirs[:maxExcludeDirs]
	}
	for i, d := range dirs {
		// The record's own directories were matched by name above; a
		// workspace root is on no record and still has to be.
		if x.dirExcluded(e, d, i >= n) {
			return sessionExcluded
		}
	}
	return notExcluded
}

// dirExcluded reports whether a directory the session works in is
// excluded: by the name links resolve to, by its own name when byName is
// set, or by the repository it belongs to.
func (x *excluder) dirExcluded(e *event.Event, dir string, byName bool) bool {
	if dir == "" || len(dir) > maxDirLen || strings.IndexByte(dir, 0) >= 0 || !filepath.IsAbs(dir) {
		return false
	}
	real := x.resolve(dir)
	if x.paths {
		if byName && x.pathExcluded(e, dir) {
			return true
		}
		if real != dir && x.pathExcluded(e, real) {
			return true
		}
	}
	if x.repos && x.pol.ExcludedRemote(x.remotes(real)) != "" {
		return true
	}
	return false
}

// pathExcluded asks the policy about a directory in place of the record's
// own: the same account on the same host, nothing else.
func (x *excluder) pathExcluded(e *event.Event, dir string) bool {
	probe := &event.Event{Kind: event.KindActivity, Host: e.Host, User: e.User, Session: &event.Session{CWD: dir}}
	return x.pol.Excluded(probe)
}

// resolve returns dir with symbolic links resolved, or dir itself when it
// cannot be resolved (it does not exist, or a link in it leads nowhere).
func (x *excluder) resolve(dir string) string {
	if r, ok := x.real[dir]; ok {
		return r
	}
	r, err := filepath.EvalSymlinks(dir)
	if err != nil || !filepath.IsAbs(r) || len(r) > maxDirLen {
		r = dir
	}
	x.real[dir] = r
	return r
}

// remotes returns the remotes of the repository dir belongs to.
func (x *excluder) remotes(dir string) []string {
	if r, ok := x.repo[dir]; ok {
		return r
	}
	var out []string
	if r, ok := gitremote.Lookup(dir, gitremote.Options{Owner: x.owner, Follow: true}); ok {
		out = r.Remotes
	}
	x.repo[dir] = out
	return out
}

// linkedGlobs returns the path patterns and, for a pattern whose leading
// directory has another name in the file system, the same pattern under
// that name: what the directory resolves to through symbolic links
// ("~/personal" that is a link to another disk), and for a "~" pattern
// the account's home as the OS reports it (the policy otherwise assumes
// the platform's usual place). A pattern that is not anchored at a
// directory, or whose leading directory does not exist, is kept as it is.
func linkedGlobs(globs []string, home string) []string {
	out := append([]string(nil), globs...)
	for i, g := range globs {
		if i >= maxLinkedGlobs {
			break
		}
		lead, rest, tilde, ok := leadingDir(g, home)
		if !ok {
			continue
		}
		add := func(dir string) {
			// A name with a pattern character in it would be read as a
			// pattern.
			if dir == "" || len(dir) > maxDirLen || strings.ContainsAny(dir, "*?[") {
				return
			}
			if rest != "" {
				dir += "/" + rest
			}
			out = append(out, dir)
		}
		if tilde {
			add(lead)
		}
		if real, err := filepath.EvalSymlinks(lead); err == nil && filepath.IsAbs(real) && real != lead {
			add(real)
		}
	}
	return out
}

// leadingDir splits an anchored path pattern into the directory it starts
// with (up to the first segment with a pattern character) and the rest.
// ok is false for a pattern that is not anchored at a directory: one that
// matches at any depth, starts with "**", or needs a home that is not
// known.
func leadingDir(glob, home string) (lead, rest string, tilde, ok bool) {
	s := strings.ReplaceAll(strings.TrimSpace(glob), `\`, "/")
	if len(s) > maxDirLen || strings.IndexByte(s, 0) >= 0 {
		return "", "", false, false
	}
	var base string
	switch {
	case s == "~" || strings.HasPrefix(s, "~/"):
		if home == "" || !filepath.IsAbs(home) {
			return "", "", false, false
		}
		base, s, tilde = filepath.Clean(home), s[1:], true
	case strings.HasPrefix(s, "/"):
		base = string(filepath.Separator)
	case len(s) >= 2 && s[1] == ':':
		base, s = s[:2]+string(filepath.Separator), s[2:]
	default:
		return "", "", false, false
	}
	segs := strings.Split(s, "/")
	var dirs []string
	i := 0
	for ; i < len(segs); i++ {
		seg := segs[i]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			// The policy collapses ".." by name; a parent through a link
			// is another directory. Left as written.
			return "", "", false, false
		}
		if strings.ContainsAny(seg, "*?[") {
			break
		}
		dirs = append(dirs, seg)
	}
	if len(dirs) == 0 && !tilde {
		return "", "", false, false
	}
	var tail []string
	for ; i < len(segs); i++ {
		if segs[i] != "" && segs[i] != "." {
			tail = append(tail, segs[i])
		}
	}
	return filepath.Join(append([]string{base}, dirs...)...), strings.Join(tail, "/"), tilde, true
}

// dropExcluded removes the records privacy.exclude covers: those excluded
// on their own, and those of a session that has an excluded record, in
// this payload or noted from an earlier one. It collects in w.exclNotes
// the sessions whose note has to be written; saveExcludedNotes writes
// them after the reply.
func (w *work) dropExcluded(evs []*event.Event, payload []byte) []*event.Event {
	kept := evs[:0]
	ex := w.policy.Exclude
	if len(ex.Paths)+len(ex.Repos)+len(ex.Users) == 0 {
		for _, e := range evs {
			if e != nil {
				kept = append(kept, e)
			}
		}
		return kept
	}
	x := w.newExcluder(payload)
	var now map[sessionID]bool // sessions with an excluded record in this payload
	for _, e := range evs {
		if e == nil {
			continue
		}
		switch x.decide(e) {
		case recordExcluded:
			continue
		case sessionExcluded:
			if s, ok := sessionOf(e); ok {
				if now == nil {
					now = map[sessionID]bool{}
				}
				now[s] = true
			}
			continue
		}
		kept = append(kept, e)
	}
	if !x.paths && !x.repos {
		return kept
	}
	noted := map[sessionID]bool{}
	for s := range now {
		// Looked up so that a fresh note is not written again.
		noted[s] = w.excludedNote(s)
	}
	out := kept[:0]
	for _, e := range kept {
		if s, ok := sessionOf(e); ok {
			was, seen := noted[s]
			if !seen {
				was = w.excludedNote(s)
				noted[s] = was
			}
			if was || now[s] {
				continue
			}
		}
		out = append(out, e)
	}
	for s := range now {
		if !noted[s] {
			w.exclNotes = append(w.exclNotes, s)
		}
	}
	return out
}

// excludedNote reports whether the session has a note from an earlier
// hook. A note that is due for refreshing is queued to be written again.
// Whatever the file holds, its presence is the note: the content only
// says how old it is.
func (w *work) excludedNote(s sessionID) bool {
	if w.spool == nil {
		return false
	}
	b, ok := w.spool.LoadState(excludedStateAgent(s.agent), s.session)
	if !ok {
		return false
	}
	refresh := noteRefresh
	if q := w.cfg.Retention.Spool.D() / 4; q > 0 && q < refresh {
		refresh = q
	}
	written, err := strconv.ParseInt(string(b), 10, 64)
	if age := w.t0.Sub(time.Unix(written, 0)); err != nil || age < 0 || age >= refresh {
		w.exclNotes = append(w.exclNotes, s)
	}
	return true
}

// saveExcludedNotes writes the notes dropExcluded queued. It runs after
// the reply, inside the time bound of the spool appends: spool.SaveState
// may wait for the spool's lock.
func (w *work) saveExcludedNotes() {
	if w.spool == nil {
		return
	}
	stamp := []byte(strconv.FormatInt(w.t0.Unix(), 10))
	for _, s := range w.exclNotes {
		_ = w.spool.SaveState(excludedStateAgent(s.agent), s.session, stamp)
	}
	w.exclNotes = nil
}
