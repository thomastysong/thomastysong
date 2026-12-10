//go:build linux

package hookcmd

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// While another process holds the spool's lock, a call's records cannot be
// written. The supervisor's health record must still be in the spool when
// the hook exits, so the loss is counted: it is written without the lock
// once the wait is over, never left waiting for the lock (a hook process
// that exits takes such an append with it). Both shapes: a worker that
// answered and then waited for the lock until it was killed, and a worker
// that never answered (killed at the guard deadline; its health record is
// due inside the wait, and the second worker that would record the call
// waits for the lock too).
func TestHeldSpoolLockLossCountedBeforeExit(t *testing.T) {
	d := dialects[0]
	for _, c := range []struct {
		name, cfg, cmd, fault string
		deadline              time.Duration
	}{
		{"observe-answered", cfgObserve, "ls", "", observeDeadline},
		{"guard-answered", cfgGuardCrash, "hawkbell-test-block now", "", time.Second},
		{"guard-never-answered", cfgGuardCrash, "ls -la", "first:hang@reply", time.Second},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSandbox(t, c.cfg)
			unlock := holdLock(t, filepath.Join(s.spool, ".lock"))
			done := runSupervisedAsync(t, s, d.agent, bytes.NewReader(d.payload(c.cmd)), c.fault)
			var r hookResult
			select {
			case r = <-done:
			case <-time.After((c.deadline + 3*time.Second) * raceSlowdown):
				unlock()
				<-done
				healthPending.Wait()
				t.Fatal("supervisor did not return while the lock was held")
			}
			// What is in the spool now is what a hook process leaves
			// behind when it exits.
			held := s.lines(t)
			unlock()
			healthPending.Wait()
			if r.code != 0 || len(r.stderr) != 0 {
				t.Fatalf("exit %d stderr %q", r.code, r.stderr)
			}
			if len(held) != 1 || held[0].ev.Kind != event.KindHealth || held[0].ev.Health == nil || held[0].ev.Health.Reason != ReasonWorkerTimeout {
				var got []string
				for _, l := range held {
					got = append(got, l.file+":"+string(l.ev.Kind))
				}
				t.Fatalf("spool at exit with the lock held: %v, want one %s health record", got, ReasonWorkerTimeout)
			}
			if !strings.HasPrefix(held[0].file, "health-unlocked-") {
				t.Fatalf("health record in %s, want the file for lines written without the lock", held[0].file)
			}
			// Nothing was left waiting for the lock to write later.
			if after := s.lines(t); len(after) != 1 {
				t.Fatalf("%d spool lines once the lock was released, want the 1 written before", len(after))
			}
		})
	}
}
