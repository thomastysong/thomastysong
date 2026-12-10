//go:build linux

package hookcmd

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// Any process of the account can hold the spool's lock for as long as it
// likes. A call's records must not be lost for that: the worker waits for
// the lock only until shortly before it would be killed, then writes every
// record without it, unnumbered, in the file for such lines, before the
// hook exits. Nothing is lost, so nothing is counted, and a guard rule's
// session flag set in the same call is kept as well.
func TestHeldSpoolLockKeepsEveryRecord(t *testing.T) {
	d := dialects[0]
	empty := func(b []byte) bool { return len(b) == 0 }
	for _, c := range []struct {
		name, cfg, cmd string
		deadline       time.Duration
		want           func([]byte) bool
		kinds          []event.Kind // at least one record of each
	}{
		{"observe", cfgObserve, "ls", observeDeadline, empty, []event.Kind{event.KindActivity}},
		{"guard-deny", cfgGuardCrash, "hawkbell-test-block now", time.Second, func(b []byte) bool { return replyCarries(b, hookio.ActionDeny) }, []event.Kind{event.KindActivity}},
		{"guard-arm", cfgGuardCrash, "hawkbell-test-arm", time.Second, empty, []event.Kind{event.KindActivity}},
		{"detect a finding with context", cfgDetectSlow, "hawkbell-test-block now", 10 * time.Second, empty, []event.Kind{event.KindActivity, event.KindDetection}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.cfg == cfgDetectSlow {
				detectTime(t)
			}
			s := newSandbox(t, c.cfg)
			unlock := holdLock(t, filepath.Join(s.spool, ".lock"))
			done := runSupervisedAsync(t, s, d.agent, bytes.NewReader(d.payload(c.cmd)), "")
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
			if r.code != 0 || len(r.stderr) != 0 || !c.want(r.stdout) {
				t.Fatalf("exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
			}
			if limit := (c.deadline + postReplyWait + time.Second) * raceSlowdown; r.dur > limit {
				t.Fatalf("took %v, want under %v", r.dur, limit)
			}
			seen := map[event.Kind]int{}
			for _, l := range held {
				if l.ev.Kind == event.KindHealth {
					t.Fatalf("health record %+v: nothing was lost", l.ev.Health)
				}
				if !strings.HasPrefix(l.file, string(l.ev.Kind.Stream())+"-unlocked-") || l.ev.Seq != 0 {
					t.Fatalf("%s line in %s with seq %d, want it written without the lock, unnumbered", l.ev.Kind, l.file, l.ev.Seq)
				}
				seen[l.ev.Kind]++
			}
			for _, k := range c.kinds {
				if seen[k] == 0 {
					t.Fatalf("no %s record at exit with the lock held (lines %v)", k, seen)
				}
			}
			if after := s.lines(t); len(after) != len(held) {
				t.Fatalf("%d spool lines once the lock was released, want the %d written before", len(after), len(held))
			}
			if c.cmd == "hawkbell-test-arm" {
				if r := s.supervised(t, d.agent, d.payload("hawkbell-test-armed"), ""); !replyCarries(r.stdout, hookio.ActionAsk) {
					t.Fatalf("the flag set while the spool lock was held was lost: %q", r.stdout)
				}
			}
		})
	}
}
