//go:build linux

package hookcmd

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

// A spool lock held by another process costs the health record of the bare
// call, and no more than the one wait after the answer.
func TestBareHookHeldSpoolLock(t *testing.T) {
	s := newSandbox(t, cfgObserve)
	unlock := holdLock(t, filepath.Join(s.spool, ".lock"))
	start := time.Now()
	ok := runWithoutArguments(bytes.NewReader(dialects[0].payload("ls")), opts{config: s.cfg}, OSEnv())
	took := time.Since(start)
	unlock()
	healthPending.Wait()
	if !ok {
		t.Fatal("not recognised")
	}
	if limit := (postReplyWait + 100*time.Millisecond) * raceSlowdown; took > limit {
		t.Fatalf("took %v with the spool lock held, want under %v", took, limit)
	}
}
