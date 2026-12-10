package daemon

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// saveNote writes a hook's exclusion note with the spool writer the hook
// uses.
func saveNote(t *testing.T, spoolDir, agentID, sid string) {
	t.Helper()
	mustMkdir(t, spoolDir, 0o700)
	w, err := spool.OpenWriter(spoolDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.SaveState(spool.ExcludedNoteAgent(agentID), sid, []byte("1765000000")); err != nil {
		t.Fatal(err)
	}
}

// Each account's notes answer for that account only, wherever its hook
// keeps them, and nothing an account plants leads the daemon to another
// account's notes.
func TestExclusionNotesPerAccount(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the links planted here are Unix-only")
	}
	f := newFixture(t)
	d, _ := f.unitDaemon()
	alice := f.user
	bobHome := filepath.Join(f.root, "home", "bob")
	mustMkdir(t, bobHome, 0o755)
	bob := platform.UserHome{Name: "bob", UID: "424242", Home: bobHome}
	d.users.set([]platform.UserHome{alice, bob})

	saveNote(t, f.spoolDir(), "claude-code", "s-sys")
	aliceFallback := platform.UserDirs(alice.Home).Spool
	saveNote(t, aliceFallback, "claude-code", "s-home")
	bobSys, _ := d.layout.spoolDirFor(bob.UID)
	saveNote(t, bobSys, "claude-code", "s-bob")
	// Bob's fallback spool leads into Alice's home: what is there is not
	// his.
	bobFallback := platform.UserDirs(bob.Home).Spool
	rel, err := filepath.Rel(bob.Home, bobFallback)
	if err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(bob.Home, splitFirst(rel))
	if err := os.Symlink(filepath.Join(alice.Home, splitFirst(rel)), first); err != nil {
		t.Fatal(err)
	}

	n := newExclusionNotes(d)
	n.refresh()
	au := &event.User{Name: alice.Name, ID: alice.UID}
	bu := &event.User{Name: bob.Name, ID: bob.UID}
	cases := []struct {
		name   string
		agent  string
		sid    string
		u      *event.User
		want   bool
		reason string
	}{
		{"alice's system spool", "claude-code", "s-sys", au, true, ""},
		{"alice's fallback spool", "claude-code", "s-home", au, true, ""},
		{"alice, named only", "claude-code", "s-sys", &event.User{Name: "alice"}, true, ""},
		{"any account", "claude-code", "s-bob", nil, true, ""},
		{"bob's note asked for alice", "claude-code", "s-bob", au, false, "a note answers for its own account only"},
		{"bob's own note", "claude-code", "s-bob", bu, true, ""},
		{"alice's note reached through bob's link", "claude-code", "s-home", bu, false, "bob's fallback spool leads out of his home"},
		{"another agent", "gemini-cli", "s-sys", au, false, "a note names its agent"},
		{"no note", "claude-code", "s-none", nil, false, ""},
		{"an account the daemon does not know", "claude-code", "s-sys", &event.User{Name: "mallory", ID: "777"}, false, ""},
	}
	for _, c := range cases {
		if got := n.noted(c.agent, c.sid, c.u); got != c.want {
			t.Errorf("%s: noted %v, want %v %s", c.name, got, c.want, c.reason)
		}
	}
	if got := d.board.get("exclude.note_matched"); got != 5 {
		t.Errorf("exclude.note_matched %d, want 5", got)
	}
	if got := d.board.get("exclude.note_errors"); got == 0 {
		t.Error("the link out of bob's home was not reported")
	}

	// A note written later is found on the next pass, and one the hook's
	// pruning removed is forgotten.
	saveNote(t, f.spoolDir(), "claude-code", "s-later")
	if err := os.Remove(filepath.Join(aliceFallback, "state", noteFile("claude-code", "s-home"))); err != nil {
		t.Fatal(err)
	}
	n.refresh()
	if !n.noted("claude-code", "s-later", au) {
		t.Error("a new note was not found")
	}
	if n.noted("claude-code", "s-home", au) {
		t.Error("a removed note still counts")
	}
}

// An account cannot make the daemon keep more than maxNotesPerAccount of
// its notes.
func TestExclusionNotesBounded(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	state := filepath.Join(f.spoolDir(), "state")
	mustMkdir(t, state, 0o700)
	for i := range maxNotesPerAccount + 10 {
		if err := os.WriteFile(filepath.Join(state, noteFile("claude-code", "s-"+strconv.Itoa(i))), []byte("1765000000"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	n := newExclusionNotes(d)
	n.refresh()
	if got := len(n.byUID[f.user.UID]); got != maxNotesPerAccount {
		t.Errorf("%d notes kept, want %d", got, maxNotesPerAccount)
	}
	if got := d.board.get("exclude.note_capped"); got == 0 {
		t.Error("the cap was not reported")
	}
}

// noteFile is the file name of a note (spool.ExcludedNoteKey, encoded).
func noteFile(agentID, sid string) string {
	k := spool.ExcludedNoteKey(agentID, sid)
	const hexd = "0123456789abcdef"
	b := make([]byte, 0, 2*len(k)+5)
	for _, c := range k {
		b = append(b, hexd[c>>4], hexd[c&15])
	}
	return string(b) + ".json"
}

func splitFirst(rel string) string {
	for i := 0; i < len(rel); i++ {
		if os.IsPathSeparator(rel[i]) {
			return rel[:i]
		}
	}
	return rel
}
