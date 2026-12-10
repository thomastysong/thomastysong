package engine

import (
	"strconv"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The hook-bypass finding for a run that has already ended when its calls
// are counted, and what a process says about a session it did not overlap.

var t0 = time.Date(2026, 11, 11, 12, 0, 0, 0, time.UTC) // the harness clock's start

// procAt is a root-observed process record of the monitor: a start, or the
// stop reported at stopped.
func procAt(pid int, u event.User, began, stopped time.Time, sess string) *event.Event {
	e := procStart(pid, u, nil)
	e.Process.StartTime = event.At(began)
	if !stopped.IsZero() {
		e.Type = event.TypeAgentProcessStop
		e.TS = event.At(stopped)
		e.Session = nil
		if sess != "" {
			e.Session = &event.Session{ID: sess}
		}
	}
	return e
}

func threeLogOnlyCalls(h *harness, sess string, when time.Time) {
	for i := 0; i < 3; i++ {
		h.ingest(transcript(event.TypeToolPre, sess, shell("c"+strconv.Itoa(i), "ls"), at(when.Add(time.Duration(i)*time.Second))))
	}
}

func TestBypassFindingForARunThatHasEnded(t *testing.T) {
	type live struct{ running bool }
	cases := []struct {
		name string
		// liveView: the pipeline also has the daemon's view of what runs
		// now (Options.RootSaw), which says no once the process is gone.
		liveView bool
		feed     func(h *harness, lv *live)
		findings int
		signals  uint64
	}{
		{"start, three calls, stop, then the hold", false, func(h *harness, lv *live) {
			h.ingest(procAt(700, userDev, t0.Add(-time.Second), time.Time{}, ""))
			threeLogOnlyCalls(h, "short", t0)
			h.advance(6 * time.Second)
			h.ingest(procAt(700, userDev, t0.Add(-time.Second), t0.Add(6*time.Second), ""))
		}, 1, 0},
		{"the same with the daemon's live view", true, func(h *harness, lv *live) {
			lv.running = true
			h.ingest(procAt(700, userDev, t0.Add(-time.Second), time.Time{}, ""))
			threeLogOnlyCalls(h, "short", t0)
			h.advance(6 * time.Second)
			h.ingest(procAt(700, userDev, t0.Add(-time.Second), t0.Add(6*time.Second), ""))
			lv.running = false
		}, 1, 0},
		{"the calls are read after the process has stopped", true, func(h *harness, lv *live) {
			h.ingest(procAt(700, userDev, t0.Add(-time.Second), time.Time{}, ""))
			h.advance(6 * time.Second)
			h.ingest(procAt(700, userDev, t0.Add(-time.Second), t0.Add(6*time.Second), ""))
			h.tick()
			h.advance(5 * time.Second) // the tailer's next poll
			threeLogOnlyCalls(h, "short", t0.Add(2*time.Second))
		}, 1, 0},
		{"only the stop record arrived", false, func(h *harness, lv *live) {
			threeLogOnlyCalls(h, "short", t0)
			h.advance(6 * time.Second)
			h.ingest(procAt(700, userDev, t0.Add(-time.Second), t0.Add(6*time.Second), ""))
		}, 1, 0},
		{"a process that started after the calls", true, func(h *harness, lv *live) {
			threeLogOnlyCalls(h, "short", t0)
			h.advance(HoldFor + time.Second)
			h.tick()
			h.advance(30 * time.Second)
			lv.running = true
			h.ingest(procAt(701, userDev, t0.Add(40*time.Second), time.Time{}, ""))
		}, 0, 1},
		{"a process that stopped before the calls", false, func(h *harness, lv *live) {
			h.ingest(procAt(702, userDev, t0.Add(-time.Hour), time.Time{}, ""))
			h.ingest(procAt(702, userDev, t0.Add(-time.Hour), t0.Add(-30*time.Second), ""))
			threeLogOnlyCalls(h, "short", t0)
		}, 0, 1},
		{"a process that stopped before the calls, named for the session", false, func(h *harness, lv *live) {
			// The monitor read this session's id from the process: that is
			// a statement about the session, whatever the clocks say.
			h.ingest(procAt(702, userDev, t0.Add(-time.Hour), time.Time{}, ""))
			h.ingest(procAt(702, userDev, t0.Add(-time.Hour), t0.Add(-30*time.Second), "short"))
			threeLogOnlyCalls(h, "short", t0)
		}, 1, 0},
		{"another account's process", false, func(h *harness, lv *live) {
			h.ingest(procAt(703, userEve, t0.Add(-time.Second), time.Time{}, ""))
			threeLogOnlyCalls(h, "short", t0)
		}, 0, 1},
		{"another agent's process", false, func(h *harness, lv *live) {
			p := procAt(704, userDev, t0.Add(-time.Second), time.Time{}, "")
			p.Agent = &event.Agent{ID: "codex"}
			h.ingest(p)
			threeLogOnlyCalls(h, "short", t0)
		}, 0, 1},
		{"a stop record the account wrote itself", false, func(h *harness, lv *live) {
			// It neither ends the root-observed process nor adds one.
			forged := procAt(705, userDev, t0.Add(-time.Second), t0.Add(time.Second), "short")
			forged.Integrity = event.IntegrityUser
			h.ingest(forged)
			threeLogOnlyCalls(h, "short", t0)
		}, 0, 1},
		{"no process record, live view says running", true, func(h *harness, lv *live) {
			// A pipeline without process records has only the present.
			lv.running = true
			threeLogOnlyCalls(h, "short", t0)
		}, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lv := &live{}
			h := newHarness(t, func(c *config.Config, o *Options) {
				c.Rules.MinClass = event.ClassSignal
				o.Hooked = func(string, string) string { return "user" }
				if tc.liveView {
					o.RootSaw = func(string, string) bool { return lv.running }
				}
			})
			tc.feed(h, lv)
			h.tick()
			h.advance(HoldFor + time.Second)
			h.tick()
			h.advance(5 * time.Second)
			h.tick()
			if n := len(h.out.rule(RuleHookBypass)); n != tc.findings {
				t.Errorf("%d hook-bypass findings, want %d (rules %v)", n, tc.findings, ruleIDs(h.out.all()))
			}
			if st := h.stats(); st["coverage.bypass_signals"] != tc.signals {
				t.Errorf("bypass_signals=%d, want %d", st["coverage.bypass_signals"], tc.signals)
			}
		})
	}
}

// A stopped process is gone from everything that says what runs now, and
// from memory once the calls of its session can no longer be outstanding.
func TestStoppedProcessIsRememberedBriefly(t *testing.T) {
	st := openState(t)
	h := newHarness(t, func(c *config.Config, o *Options) {
		o.State = st
		o.Hooked = func(string, string) string { return "user" }
	})
	running := func() int {
		n := 0
		for _, r := range rows(t, st, "agent_processes") {
			if r["running"] == "1" {
				n++
			}
		}
		return n
	}
	h.ingest(procAt(710, userDev, t0.Add(-time.Second), time.Time{}, ""))
	h.tick()
	if n := running(); n != 1 {
		t.Fatalf("%d running agent_processes rows, want 1", n)
	}
	h.advance(3 * time.Second)
	h.ingest(procAt(710, userDev, t0.Add(-time.Second), t0.Add(3*time.Second), "s-710"))
	h.tick()
	if n := running(); n != 0 {
		t.Errorf("%d running agent_processes rows after the stop, want 0", n)
	}
	for _, c := range h.p.Coverage() {
		if c.AgentID == "claude-code" && c.User == "dev" && (c.Processes != 0 || c.State == "blind") {
			t.Errorf("coverage after the stop: %+v", c)
		}
	}
	h.p.pmu.Lock()
	n, seen := len(h.p.procs), h.p.rootSaw("claude-code", "dev")
	h.p.pmu.Unlock()
	if n != 1 || seen {
		t.Errorf("after the stop: %d remembered (want 1), seen running=%v (want false)", n, seen)
	}
	h.advance(procLinger)
	h.tick()
	h.p.pmu.Lock()
	n = len(h.p.procs)
	h.p.pmu.Unlock()
	if n != 0 {
		t.Errorf("%d processes remembered after %s, want 0", n, procLinger)
	}
}

// The table of remembered processes is bounded, and a stopped process
// makes room before a running one does.
func TestProcessTableEvictsStoppedFirst(t *testing.T) {
	h := newHarness(t, nil)
	began := t0.Add(-time.Hour)
	h.ingest(procAt(1, userDev, began, time.Time{}, ""))
	h.tick()
	h.advance(time.Second)
	// Newer than pid 1 and stopped.
	h.ingest(procAt(2, userDev, began, time.Time{}, ""), procAt(2, userDev, began, t0, ""))
	h.tick()
	h.advance(time.Second)
	for pid := 3; pid <= maxProcs; pid++ {
		h.ingest(procAt(pid, userDev, began, time.Time{}, ""))
	}
	h.tick()
	h.ingest(procAt(maxProcs+1, userDev, began, time.Time{}, ""))
	h.tick()
	h.p.pmu.Lock()
	defer h.p.pmu.Unlock()
	if len(h.p.procs) != maxProcs {
		t.Fatalf("%d processes, cap %d", len(h.p.procs), maxProcs)
	}
	var has1, has2 bool
	for _, pr := range h.p.procs {
		has1 = has1 || pr.ap.PID == 1
		has2 = has2 || pr.ap.PID == 2
	}
	if !has1 || has2 {
		t.Errorf("running pid 1 kept=%v, stopped pid 2 kept=%v: the stopped one must go first", has1, has2)
	}
}
