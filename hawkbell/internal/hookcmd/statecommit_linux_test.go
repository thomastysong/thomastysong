//go:build linux

package hookcmd

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// A save under the state lock does not wait for the spool's lock, which
// every hook takes in turn to append. Waiting for it there stretched each
// hold of the state lock on a busy machine, and a hook that has to take
// that lock after its answer has little time to get it, so it saved
// without the lock and a parallel save could overwrite its flag.
// spool.SaveState gives up on the spool's lock only after 100 ms, so a
// save that waits for it takes at least that long.
func TestStateSaveUnderStateLockSkipsSpoolLock(t *testing.T) {
	dir := t.TempDir()
	sw, err := spool.OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := &work{spool: sw, spoolDir: dir, deadline: time.Now().Add(5 * time.Second)}
	unlock, ok := w.lockStatesFor(time.Second)
	if !ok {
		t.Fatal("could not take the state lock")
	}
	defer unlock()
	release := holdLock(t, filepath.Join(dir, ".lock"))
	defer release()
	sessions := []sessRef{{key: "k", agent: "a", session: "s"}}
	states := []savedState{{agent: "a", session: "s", data: []byte(`{"v":1}`)}}
	start := time.Now()
	r := w.commitStates(sessions, map[string]loadedState{"k": {}}, states, lockHeld)
	took := time.Since(start)
	if r != stateSaved {
		t.Fatalf("commit = %v, want stateSaved", r)
	}
	if took >= 100*time.Millisecond {
		t.Fatalf("a save under the state lock took %v: it waited for the spool's lock", took)
	}
	if b, ok := sw.LoadState("a", "s"); !ok || string(b) != `{"v":1}` {
		t.Fatalf("state = %q %v", b, ok)
	}
}
