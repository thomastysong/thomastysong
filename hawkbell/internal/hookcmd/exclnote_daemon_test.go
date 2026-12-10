package hookcmd

import (
	"path/filepath"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// The note the hook keeps of an excluded session is the one the daemon
// looks for to drop that session's telemetry: the daemon lists the
// spool's note names (spool.NoteNames) and asks for spool.ExcludedNoteKey
// of the agent and session (internal/daemon exclnotes.go). A note of
// another name would leave the session's OTel records shipped.
func TestExcludedSessionNoteIsTheDaemonsKey(t *testing.T) {
	base := realTemp(t)
	tree := filepath.Join(base, "personal")
	other := filepath.Join(base, "work")
	mkdirs(t, tree, other)
	s := newSandbox(t, cfgObserve+"  exclude:\n    paths: "+yamlList(tree)+"\n")
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-tie-in", tree, "echo hello")); n != 0 {
		t.Fatalf("%d records inside the excluded tree", n)
	}
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-tie-out", other, "echo hello")); n != 1 {
		t.Fatalf("%d records outside the excluded tree", n)
	}
	keys, capped, err := spool.NoteNames(s.spool, ".", spool.NoteScan{Entries: 1000, Keep: 1000})
	if err != nil || capped {
		t.Fatalf("NoteNames: %v (capped %v)", err, capped)
	}
	has := func(k spool.NoteKey) bool {
		for _, x := range keys {
			if x == k {
				return true
			}
		}
		return false
	}
	for _, c := range []struct {
		agent, session string
		want           bool
	}{
		{"claude-code", "s-tie-in", true},
		{"claude-code", "s-tie-out", false},
		{"codex", "s-tie-in", false}, // the same session id of another agent
	} {
		if got := has(spool.ExcludedNoteKey(c.agent, c.session)); got != c.want {
			t.Errorf("daemon finds a note for %s/%s: %v, want %v (notes %d)", c.agent, c.session, got, c.want, len(keys))
		}
	}
}
