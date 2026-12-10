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

// While another process holds the spool's lock, what a hook writes must be
// in the spool when the hook exits, never left waiting for the lock (a
// hook process that exits takes such an append with it). A worker that
// answered writes its records without the lock before it is killed, so
// nothing is lost and nothing is counted. A worker that never answered
// (killed at the guard deadline) is counted by the supervisor's health
// record, written without the lock inside the wait; the second worker
// records the call without the lock too, when it gets to it in that wait.
func TestHeldSpoolLockLossCountedBeforeExit(t *testing.T) {
	d := dialects[0]
	for _, c := range []struct {
		name, cfg, cmd, fault string
		deadline              time.Duration
		answered              bool
	}{
		{"observe-answered", cfgObserve, "ls", "", observeDeadline, true},
		{"guard-answered", cfgGuardCrash, "hawkbell-test-block now", "", time.Second, true},
		{"guard-never-answered", cfgGuardCrash, "ls -la", "first:hang@reply", time.Second, false},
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
			var got []string
			health, acts := 0, 0
			for _, l := range held {
				got = append(got, l.file+":"+string(l.ev.Kind))
				if !strings.Contains(l.file, "-unlocked-") {
					t.Fatalf("%s line in %s, want the file for lines written without the lock", l.ev.Kind, l.file)
				}
				switch {
				case l.ev.Kind == event.KindHealth && l.ev.Health != nil && l.ev.Health.Reason == ReasonWorkerTimeout:
					health++
				case l.ev.Kind == event.KindActivity:
					acts++
				default:
					t.Fatalf("unexpected %s line", l.ev.Kind)
				}
			}
			if c.answered && (acts != 1 || health != 0) {
				t.Fatalf("spool at exit with the lock held: %v, want the call's activity record and no health record", got)
			}
			if !c.answered && (health != 1 || acts > 1) {
				t.Fatalf("spool at exit with the lock held: %v, want one %s health record (and at most the second worker's activity)", got, ReasonWorkerTimeout)
			}
			// Nothing was left waiting for the lock to write later.
			if after := s.lines(t); len(after) != len(held) {
				t.Fatalf("%d spool lines once the lock was released, want the %d written before", len(after), len(held))
			}
		})
	}
}
