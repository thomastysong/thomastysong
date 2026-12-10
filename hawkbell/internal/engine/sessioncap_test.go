package engine

import (
	"strconv"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// One account, or anyone who can post telemetry without an account, opens
// more sessions than the session table holds between two steps of another
// account's session. The other account's session must stay live with its
// rule state, so the second step still completes the sequence; the flood
// costs the account that opened it its own oldest sessions.
func TestAnotherAccountCannotEvictASession(t *testing.T) {
	flood := maxSessions + 64
	cases := []struct {
		name string
		// open returns the records of n sessions of the flooding party.
		open func(n int) []*event.Event
		// settle lets records that wait for an account be released.
		settle bool
		// own: the flood comes from the victim's own account, so its own
		// oldest session (the victim's) is the one that goes.
		own bool
	}{
		{name: "another account's hook records", open: func(n int) []*event.Event {
			out := make([]*event.Event, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, hook(event.TypeToolPre, "eve-"+strconv.Itoa(i), as(userEve), shell("e"+strconv.Itoa(i), "ls")))
			}
			return out
		}},
		{name: "another account's session-log records", open: func(n int) []*event.Event {
			out := make([]*event.Event, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, transcript(event.TypePromptSubmit, "eve-log-"+strconv.Itoa(i), as(userEve), prompt("hello "+strconv.Itoa(i))))
			}
			return out
		}},
		{name: "telemetry without an account", settle: true, open: func(n int) []*event.Event {
			out := make([]*event.Event, 0, n)
			for i := 0; i < n; i++ {
				e := base(event.SourceOTel, event.TypeToolPre, "otel-"+strconv.Itoa(i), shell("o"+strconv.Itoa(i), "ls"))
				e.User = nil
				out = append(out, e)
			}
			return out
		}},
		{name: "the victim's own account (benign neighbour: its own oldest goes)", own: true, open: func(n int) []*event.Event {
			out := make([]*event.Event, 0, n)
			for i := 0; i < n; i++ {
				out = append(out, hook(event.TypeToolPre, "dev-"+strconv.Itoa(i), shell("d"+strconv.Itoa(i), "ls")))
			}
			return out
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.ingest(hook(event.TypeToolPost, "victim", fileTool("w", event.ToolFileWrite, testHome+"/proj/run.sh", "id")))
			h.tick()
			evs := c.open(flood)
			for i := 0; i < len(evs); i += 512 {
				h.ingest(evs[i:min(i+512, len(evs))]...)
				h.tick()
			}
			if c.settle {
				h.advance(HoldFor)
				h.tick()
			}
			h.ingest(hook(event.TypeToolPre, "victim", shell("x", "bash run.sh")))
			h.tick()
			st := h.stats()
			got := len(h.out.rule("HB-T-002"))
			evicted := 0
			for _, s := range h.out.ofType(event.TypeSessionSummary) {
				if s.Session != nil && s.Session.ID == "victim" && s.Labels["end_reason"] == "evicted" {
					evicted++
				}
			}
			if c.own {
				// The account's own flood ends its own least recently active
				// session first: that is the bound, and it is counted.
				if evicted != 1 || st["engine.sessions_evicted.account"] == 0 {
					t.Fatalf("own flood: victim evicted %d times, counters %v", evicted, evictionCounters(st))
				}
				return
			}
			if got != 1 || evicted != 0 {
				t.Fatalf("write-then-run after another party's %d sessions: HB-T-002 %d, victim evicted %d, counters %v",
					flood, got, evicted, evictionCounters(st))
			}
			if st["engine.sessions_evicted.account"] == 0 {
				t.Errorf("the flood's own evictions are not counted: %v", evictionCounters(st))
			}
			if st["engine.sessions"] > maxSessions {
				t.Errorf("%d live sessions, at most %d", st["engine.sessions"], maxSessions)
			}
		})
	}
}

// When the table is full with several accounts each under their own cap,
// the account holding the most sessions gives up its oldest: an account
// with fewer live sessions never pays for another's.
func TestFullTableEvictsFromTheLargestAccount(t *testing.T) {
	h := newHarness(t, nil)
	h.ingest(hook(event.TypeToolPost, "victim", fileTool("w", event.ToolFileWrite, testHome+"/proj/run.sh", "id")))
	h.tick()
	// Enough accounts at their cap to fill the table, opened after the
	// victim's session, and then one more session of each.
	per := maxSessionsPerAccount
	accts := maxSessions/per + 1
	for round := 0; round < 2; round++ {
		for a := 0; a < accts; a++ {
			u := event.User{ID: strconv.Itoa(2000 + a), Name: "u" + strconv.Itoa(a)}
			var evs []*event.Event
			n := per
			if round == 1 {
				n = 1
			}
			for i := 0; i < n; i++ {
				sid := "a" + strconv.Itoa(a) + "-r" + strconv.Itoa(round) + "-" + strconv.Itoa(i)
				evs = append(evs, hook(event.TypeToolPre, sid, as(u), shell(sid, "ls")))
			}
			h.ingest(evs...)
			h.tick()
		}
	}
	h.ingest(hook(event.TypeToolPre, "victim", shell("x", "bash run.sh")))
	h.tick()
	st := h.stats()
	if n := len(h.out.rule("HB-T-002")); n != 1 {
		t.Fatalf("the victim's one session paid for a full table: HB-T-002 %d, counters %v", n, evictionCounters(st))
	}
	if st["engine.sessions_evicted.full"] == 0 {
		t.Errorf("a full table evicted nothing: %v", evictionCounters(st))
	}
	if st["engine.sessions"] > maxSessions {
		t.Errorf("%d live sessions, at most %d", st["engine.sessions"], maxSessions)
	}
}

// Benign neighbour: a few accounts with a handful of sessions each evict
// nothing and count nothing.
func TestFewSessionsEvictNothing(t *testing.T) {
	h := newHarness(t, nil)
	for a, u := range []event.User{userDev, userEve, {ID: "1003", Name: "ann"}} {
		for i := 0; i < 20; i++ {
			sid := "s" + strconv.Itoa(a) + "-" + strconv.Itoa(i)
			h.ingest(hook(event.TypeToolPre, sid, as(u), shell(sid, "ls")))
		}
	}
	h.tick()
	st := h.stats()
	if st["engine.sessions"] != 60 || st["engine.sessions_evicted.account"] != 0 || st["engine.sessions_evicted.full"] != 0 {
		t.Errorf("counters %v, sessions %d", evictionCounters(st), st["engine.sessions"])
	}
	if n := len(h.out.where(func(e *event.Event) bool { return e.Labels["end_reason"] == "evicted" })); n != 0 {
		t.Errorf("%d sessions evicted", n)
	}
}

func evictionCounters(st map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for _, k := range []string{"engine.sessions", "engine.sessions_evicted.account", "engine.sessions_evicted.full",
		"rules.sessions", "rules.sessions_evicted", "rules.sessions_evicted_account"} {
		out[k] = st[k]
	}
	return out
}
