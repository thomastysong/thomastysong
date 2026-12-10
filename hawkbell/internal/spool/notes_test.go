package spool

import (
	"crypto/sha256"
	"testing"
)

// The daemon finds a hook's note under the name the hook saved it with.
func TestExcludedNoteKeyMatchesSavedState(t *testing.T) {
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SaveState(ExcludedNoteAgent("claude-code"), "s-1", []byte("1765000000")); err != nil {
		t.Fatal(err)
	}
	// Neighbours: a guard state of the same session, larger than a note,
	// and a note of the same session id under another agent.
	if err := w.SaveState("claude-code", "s-1", []byte(`{"flags":["network","secret-read"],"calls":12}`)); err != nil {
		t.Fatal(err)
	}
	if err := w.SaveState(ExcludedNoteAgent("gemini-cli"), "s-2", []byte("1765000000")); err != nil {
		t.Fatal(err)
	}
	keys, capped, err := NoteNames(dir, ".", NoteScan{Entries: 100, Keep: 100})
	if err != nil || capped {
		t.Fatalf("NoteNames: %v, capped %v", err, capped)
	}
	has := func(k NoteKey) bool {
		for _, x := range keys {
			if x == k {
				return true
			}
		}
		return false
	}
	if !has(ExcludedNoteKey("claude-code", "s-1")) {
		t.Error("the note of claude-code s-1 was not found")
	}
	if !has(ExcludedNoteKey("gemini-cli", "s-2")) {
		t.Error("the note of gemini-cli s-2 was not found")
	}
	if has(ExcludedNoteKey("gemini-cli", "s-1")) || has(ExcludedNoteKey("claude-code", "s-2")) {
		t.Error("a note matched another agent's session")
	}
	if len(keys) != 2 {
		t.Errorf("%d names taken for notes, want 2 (the guard state is larger than a note)", len(keys))
	}
	// The name is the one the hook's spool has always used, so notes
	// written by an older hook are found too.
	sum := sha256.Sum256([]byte("hawkbell-hook-excluded/claude-code\x00s-1"))
	var want NoteKey
	copy(want[:], sum[:16])
	if ExcludedNoteKey("claude-code", "s-1") != want {
		t.Error("the note name changed")
	}
}
