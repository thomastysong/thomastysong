package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// While a hook holds the state lock a scan leaves the state files alone,
// and deletes them on a later scan once the lock is free.
func TestPruneLeavesStateWhileStateLockHeld(t *testing.T) {
	dir := privateDir(t)
	p := filepath.Join(dir, "state", stateName("a", "s"))
	writeAged(t, p, old)
	tmp := filepath.Join(dir, ".tmp-9")
	writeAged(t, tmp, old)
	unlock, ok := tryLockFile(filepath.Join(dir, "state", StateLockName))
	if !ok {
		t.Skip("file locks are not available here")
	}
	if _, err := maybePrune(Target{Dir: dir}, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !exists(p) {
		t.Fatal("a scan deleted a state file while the state lock was held")
	}
	if exists(tmp) {
		t.Fatal("the scan skipped the files outside state/ too")
	}
	unlock()
	_ = os.Remove(filepath.Join(dir, pruneMarker))
	if _, err := maybePrune(Target{Dir: dir}, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if exists(p) {
		t.Fatal("an expired state file was kept after the state lock was released")
	}
}

// A due scan and a SaveStateHeld of the same session at once, the saver
// holding the state lock as the hook does: the scan must not delete the
// state file the save has just replaced, although the save never takes
// the spool's lock.
func TestPruneDoesNotDeleteStateSavedUnderStateLock(t *testing.T) {
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "state", stateName("a", "s"))
	lock := filepath.Join(dir, "state", StateLockName)
	rounds := 1000
	if testing.Short() {
		rounds = 200
	}
	lost := 0
	for i := 0; i < rounds; i++ {
		if err := w.SaveState("a", "s", []byte("old")); err != nil {
			t.Fatal(err)
		}
		setAge(t, p, old)
		_ = os.Remove(filepath.Join(dir, pruneMarker))
		done := make(chan error, 1)
		go func() {
			for {
				if unlock, ok := tryLockFile(lock); ok {
					defer unlock()
					break
				}
				time.Sleep(time.Millisecond)
			}
			done <- w.SaveStateHeld("a", "s", []byte("fresh"))
		}()
		if _, err := maybePrune(Target{Dir: dir}, 0, time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != "fresh" {
			lost++
		}
	}
	if lost != 0 {
		t.Fatalf("fresh state lost after a completed SaveStateHeld in %d of %d rounds", lost, rounds)
	}
}
