package spool

import (
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Exclusion notes.
//
// A hook that excluded a session (privacy.exclude) keeps a note of it in
// the spool's state directory, so that its later runs skip the session
// without looking again. The note is a state file like any other: its name
// is the hash of ExcludedNoteAgent(agent) and the session id, its content a
// timestamp. The daemon reads the names of these files to drop the
// session's telemetry (internal/daemon), so both sides take the name from
// here.
//
// To the daemon, which runs as root, a state directory is input from the
// account that owns it: NoteNames never follows a link out of the
// directory it is given, never reads a file, and stops after a bounded
// number of entries.

// ExcludedNoteAgent is the first half of the state key of the note that a
// hook excluded a session of agentID; the session id is the second.
func ExcludedNoteAgent(agentID string) string { return "hawkbell-hook-excluded/" + agentID }

// NoteKey is a state file name without its suffix, decoded: what
// NoteNames returns and ExcludedNoteKey computes.
type NoteKey [16]byte

// ExcludedNoteKey is the key of the file that notes that a hook excluded
// sessionID of agentID.
func ExcludedNoteKey(agentID, sessionID string) NoteKey {
	k, _ := noteKeyOf(stateName(ExcludedNoteAgent(agentID), sessionID))
	return k
}

// MaxNoteSize is the largest state file taken for a note. A note holds a
// Unix time in decimal; anything larger is a session's guard state or
// something else, and is skipped without being read.
const MaxNoteSize = 32

// NoteScan bounds one NoteNames call.
type NoteScan struct {
	// Entries is the most directory entries looked at.
	Entries int
	// Keep is the most note names returned.
	Keep int
}

// NoteNames returns the keys of the files in the state directory of the
// spool at rel beneath base that may be exclusion notes: regular files of
// at most MaxNoteSize bytes with a state file name. ".." and links in rel
// or in the directory never lead out of base (os.Root), and nothing is
// read but names and sizes. capped reports that the directory held more
// than the bounds allowed to look at or keep; what was found up to then is
// returned. A missing directory is not an error.
func NoteNames(base, rel string, lim NoteScan) (keys []NoteKey, capped bool, err error) {
	if lim.Entries <= 0 || lim.Keep <= 0 {
		return nil, false, nil
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer root.Close()
	dir := filepath.Join(rel, "state")
	fi, err := root.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if !fi.IsDir() {
		// A link in place of the state directory: the hook never makes one.
		return nil, false, nil
	}
	f, err := root.Open(dir)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	seen := 0
	for seen < lim.Entries {
		n := min(256, lim.Entries-seen)
		ents, rerr := f.ReadDir(n)
		for _, e := range ents {
			seen++
			if !e.Type().IsRegular() {
				continue
			}
			k, ok := noteKeyOf(e.Name())
			if !ok {
				continue
			}
			info, err := root.Lstat(filepath.Join(dir, e.Name()))
			if err != nil || !info.Mode().IsRegular() || info.Size() > MaxNoteSize {
				continue
			}
			if len(keys) == lim.Keep {
				return keys, true, nil
			}
			keys = append(keys, k)
		}
		if rerr == io.EOF || (rerr == nil && len(ents) == 0) {
			return keys, false, nil
		}
		if rerr != nil {
			return keys, false, rerr
		}
	}
	// The bound ran out: capped unless the directory had nothing more.
	if more, _ := f.ReadDir(1); len(more) > 0 {
		return keys, true, nil
	}
	return keys, false, nil
}

// noteKeyOf decodes a state file name (stateName).
func noteKeyOf(name string) (NoteKey, bool) {
	var k NoteKey
	h, ok := strings.CutSuffix(name, ".json")
	if !ok || len(h) != 2*len(k) {
		return k, false
	}
	if _, err := hex.Decode(k[:], []byte(h)); err != nil {
		return k, false
	}
	return k, true
}
