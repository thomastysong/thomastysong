package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// exclusionNotes answers engine.ExclusionNoted: which sessions the hooks
// of each account noted that they excluded (privacy.exclude). The hook
// drops such a session's records and keeps a note in the spool it writes
// to, the account's system spool or its fallback spool under the home; the
// agent's OTel exporter still posts the session's telemetry, and the
// pipeline drops it on the note, within the reach the engine allows a note
// (engine/exclnote.go).
//
// The pipeline asks with its own lock held, so noted only looks at what
// run last read: the names of the notes in each account's spools
// (spool.NoteNames reads names and sizes, never follows a link out of the
// spool, and stops after a bounded number of entries). An account's notes
// are its own input to this root process: they are capped per account,
// and only ever answer for that account.
type exclusionNotes struct {
	d *daemon

	mu    sync.RWMutex
	byUID map[string]map[spool.NoteKey]struct{}

	// dirs is what the last pass found in each state directory, so that a
	// directory that did not change is not listed again.
	dirs map[string]noteDir
}

type noteDir struct {
	mod, at time.Time
	keys    []spool.NoteKey
	capped  bool
}

const (
	// notesEvery is how often the spools are looked at again. OTel
	// records that no account's session claims wait engine.HoldFor
	// (10 s) before they are processed, so a note written when the
	// session started is known by then.
	notesEvery = time.Second
	// maxNotesPerAccount bounds the notes kept for one account (its
	// system and fallback spools together). A note lives as long as the
	// session keeps running and retention.spool after.
	maxNotesPerAccount = 4096
	// maxNoteEntries bounds the directory entries looked at in one state
	// directory; guard-mode session states live there too.
	maxNoteEntries = 16384
	// maxNoteAccounts bounds the accounts whose spools are looked at.
	maxNoteAccounts = 1024
)

func newExclusionNotes(d *daemon) *exclusionNotes {
	return &exclusionNotes{d: d, byUID: map[string]map[spool.NoteKey]struct{}{}, dirs: map[string]noteDir{}}
}

// noted is engine.Options.ExclusionNoted.
func (n *exclusionNotes) noted(agentID, sessionID string, u *event.User) bool {
	if agentID == "" || sessionID == "" {
		return false
	}
	k := spool.ExcludedNoteKey(agentID, sessionID)
	hit := false
	if u == nil {
		n.mu.RLock()
		for _, set := range n.byUID {
			if _, ok := set[k]; ok {
				hit = true
				break
			}
		}
		n.mu.RUnlock()
	} else {
		uid := u.ID
		if uid == "" {
			uid = n.d.users.uidOf(u.Name)
		}
		if uid != "" {
			n.mu.RLock()
			_, hit = n.byUID[uid][k]
			n.mu.RUnlock()
		}
	}
	if hit {
		n.d.board.add("exclude.note_matched", 1)
	}
	return hit
}

func (n *exclusionNotes) run(ctx context.Context) error {
	t := time.NewTicker(notesEvery)
	defer t.Stop()
	for {
		n.refresh()
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// refresh reads the note names of every account's spools again.
func (n *exclusionNotes) refresh() {
	now := n.d.env.now()
	byUID := map[string]map[spool.NoteKey]struct{}{}
	dirs := map[string]noteDir{}
	var errs, capped uint64
	for _, u := range n.d.users.all() {
		if u.UID == "" {
			continue
		}
		set := byUID[u.UID]
		if set == nil {
			if len(byUID) >= maxNoteAccounts {
				capped++
				continue
			}
			set = map[spool.NoteKey]struct{}{}
			byUID[u.UID] = set
		}
		for _, p := range n.spoolsOf(u) {
			key := p.base + "\x00" + p.rel
			if _, done := dirs[key]; done {
				continue
			}
			nd, err := n.scan(p, key, now, maxNotesPerAccount-len(set))
			if err != nil {
				errs++
			}
			dirs[key] = nd
			if nd.capped {
				capped++
			}
			for _, k := range nd.keys {
				if len(set) >= maxNotesPerAccount {
					break
				}
				set[k] = struct{}{}
			}
		}
	}
	n.mu.Lock()
	n.byUID, n.dirs = byUID, dirs
	n.mu.Unlock()
	if errs > 0 {
		n.d.board.add("exclude.note_errors", errs)
	}
	n.d.board.set("exclude.note_capped", capped)
}

// notePlace is a spool directory: rel beneath base, which nothing in it may
// lead out of.
type notePlace struct{ base, rel string }

// spoolsOf lists the spools an account's hooks write notes to: its system
// spool, and its fallback spool, which must lie inside its home.
func (n *exclusionNotes) spoolsOf(u platform.UserHome) []notePlace {
	var out []notePlace
	if dir, ok := n.d.layout.spoolDirFor(u.UID); ok {
		out = append(out, notePlace{base: dir, rel: "."})
	}
	if u.Home != "" {
		if dir := platform.UserDirs(u.Home).Spool; dir != "" {
			rel, err := filepath.Rel(u.Home, dir)
			if err == nil && rel != "." && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				out = append(out, notePlace{base: u.Home, rel: rel})
			}
		}
	}
	return out
}

// scan lists one state directory, or keeps what the last pass found when
// the directory has not changed since well before that pass.
func (n *exclusionNotes) scan(p notePlace, key string, now time.Time, keep int) (noteDir, error) {
	var mod time.Time
	if fi, err := os.Lstat(filepath.Join(p.base, p.rel, "state")); err == nil && fi.IsDir() {
		mod = fi.ModTime()
	}
	n.mu.RLock()
	prev, ok := n.dirs[key]
	n.mu.RUnlock()
	// A change in the same clock tick as the last listing could be missed
	// by comparing times alone; such a directory is listed again.
	if ok && !mod.IsZero() && mod.Equal(prev.mod) && prev.at.Sub(mod) > 2*notesEvery && len(prev.keys) <= keep {
		return prev, nil
	}
	keys, capped, err := spool.NoteNames(p.base, p.rel, spool.NoteScan{Entries: maxNoteEntries, Keep: max(keep, 0)})
	return noteDir{mod: mod, at: now, keys: keys, capped: capped || (keep <= 0 && !mod.IsZero())}, err
}

// uidOf is the account id of an account name.
func (s *userSet) uidOf(name string) string {
	if name == "" {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.byName[name].UID
}
