//go:build linux

package hookcmd

import (
	"bytes"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A spool lock held by another process costs the bare call no more than the
// one wait after the answer, and its health record is still written, without
// the lock, before it returns.
func TestBareHookHeldSpoolLock(t *testing.T) {
	s := newSandbox(t, cfgObserve)
	unlock := holdLock(t, filepath.Join(s.spool, ".lock"))
	start := time.Now()
	ok := runWithoutArguments(bytes.NewReader(dialects[0].payload("ls")), opts{config: s.cfg}, OSEnv())
	took := time.Since(start)
	held := healthReasons(s.ofKind(t, event.KindHealth))
	unlock()
	healthPending.Wait()
	if !ok {
		t.Fatal("not recognised")
	}
	if limit := (postReplyWait + 100*time.Millisecond) * raceSlowdown; took > limit {
		t.Fatalf("took %v with the spool lock held, want under %v", took, limit)
	}
	if !slices.Equal(held, []string{ReasonNoArguments}) {
		t.Fatalf("health %v with the lock held, want [%s]", held, ReasonNoArguments)
	}
}
