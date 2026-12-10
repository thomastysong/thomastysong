//go:build linux || darwin

package spool

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// A state directory is the account's own input to a root process: nothing
// in it may lead the scan elsewhere, and it is bounded.
func TestNoteNamesHostile(t *testing.T) {
	note := func(t *testing.T, dir, agent, sid string) {
		t.Helper()
		p := filepath.Join(dir, "state", stateName(ExcludedNoteAgent(agent), sid))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("1765000000"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	all := NoteScan{Entries: 1000, Keep: 1000}

	t.Run("state directory is a link", func(t *testing.T) {
		outside := t.TempDir()
		note(t, outside, "claude-code", "victim")
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "spool"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outside, "state"), filepath.Join(home, "spool", "state")); err != nil {
			t.Fatal(err)
		}
		keys, _, err := NoteNames(home, "spool", all)
		if len(keys) != 0 {
			t.Errorf("followed a linked state directory: %d names (err %v)", len(keys), err)
		}
	})
	t.Run("a parent of the spool leads out of the base", func(t *testing.T) {
		outside := t.TempDir()
		note(t, filepath.Join(outside, "spool"), "claude-code", "victim")
		home := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(home, ".local")); err != nil {
			t.Fatal(err)
		}
		keys, _, err := NoteNames(home, filepath.Join(".local", "spool"), all)
		if len(keys) != 0 || err == nil {
			t.Errorf("left the base through a linked parent: %d names, err %v", len(keys), err)
		}
	})
	t.Run("dot-dot in the spool path", func(t *testing.T) {
		outside := t.TempDir()
		note(t, filepath.Join(outside, "spool"), "claude-code", "victim")
		home := filepath.Join(outside, "home")
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		keys, _, err := NoteNames(home, filepath.Join("..", "spool"), all)
		if len(keys) != 0 || err == nil {
			t.Errorf("left the base through ..: %d names, err %v", len(keys), err)
		}
	})
	t.Run("links, FIFOs, directories and large files are not notes", func(t *testing.T) {
		dir := t.TempDir()
		note(t, dir, "claude-code", "kept")
		state := filepath.Join(dir, "state")
		elsewhere := filepath.Join(t.TempDir(), "x")
		if err := os.WriteFile(elsewhere, []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(state, stateName(ExcludedNoteAgent("claude-code"), "link"))); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(filepath.Join(state, stateName(ExcludedNoteAgent("claude-code"), "fifo")), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(state, stateName(ExcludedNoteAgent("claude-code"), "dir")), 0o700); err != nil {
			t.Fatal(err)
		}
		big := make([]byte, MaxNoteSize+1)
		if err := os.WriteFile(filepath.Join(state, stateName(ExcludedNoteAgent("claude-code"), "big")), big, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(state, "not-a-state-name.json"), []byte("1"), 0o600); err != nil {
			t.Fatal(err)
		}
		keys, capped, err := NoteNames(dir, ".", all)
		if err != nil || capped {
			t.Fatalf("NoteNames: %v, capped %v", err, capped)
		}
		if len(keys) != 1 || keys[0] != ExcludedNoteKey("claude-code", "kept") {
			t.Errorf("names taken %v, want only the regular note", keys)
		}
	})
	t.Run("bounded", func(t *testing.T) {
		dir := t.TempDir()
		for i := range 50 {
			note(t, dir, "claude-code", "s-"+strconv.Itoa(i))
		}
		keys, capped, _ := NoteNames(dir, ".", NoteScan{Entries: 1000, Keep: 10})
		if len(keys) != 10 || !capped {
			t.Errorf("keep 10: %d names, capped %v", len(keys), capped)
		}
		keys, capped, _ = NoteNames(dir, ".", NoteScan{Entries: 20, Keep: 1000})
		if len(keys) != 20 || !capped {
			t.Errorf("look at 20: %d names, capped %v", len(keys), capped)
		}
		keys, capped, _ = NoteNames(dir, ".", NoteScan{Entries: 50, Keep: 50})
		if len(keys) != 50 || capped {
			t.Errorf("exactly at the bounds: %d names, capped %v", len(keys), capped)
		}
	})
	t.Run("missing", func(t *testing.T) {
		keys, capped, err := NoteNames(filepath.Join(t.TempDir(), "none"), ".", all)
		if len(keys) != 0 || capped || err != nil {
			t.Errorf("missing spool: %v %v %v", keys, capped, err)
		}
		keys, capped, err = NoteNames(t.TempDir(), ".", all)
		if len(keys) != 0 || capped || err != nil {
			t.Errorf("spool without state: %v %v %v", keys, capped, err)
		}
	})
}
