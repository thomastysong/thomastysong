package rules

import (
	"strconv"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

const writeRunRule = `  - id: HB-W-001
    title: runs a file the session wrote
    severity: medium
    match: {session.runs_written_file: true}
    dedup: [session.written_exec_path]
    evidence: [session.written_exec_path]` + dummyTest + "\n"

// A session's rule state (here the paths it wrote) must survive another
// party opening more sessions than the engine keeps; the party that opens
// them gives up its own oldest first.
func TestRuleStateSurvivesAnotherAccountsSessions(t *testing.T) {
	flood := DefaultMaxSessions + 50
	cases := []struct {
		name string
		mod  func(i int) func(*event.Event)
		lost bool // the victim's own account: its oldest session goes
	}{
		{name: "another account", mod: func(i int) func(*event.Event) {
			return func(e *event.Event) { e.User = &event.User{ID: "2000", Name: "eve"} }
		}},
		{name: "records without an account", mod: func(i int) func(*event.Event) {
			return func(e *event.Event) { e.User = nil }
		}},
		{name: "the same uid on another host", mod: func(i int) func(*event.Event) {
			return func(e *event.Event) { e.Host = &event.Host{ID: "host-2", OS: "linux"} }
		}},
		{name: "the victim's own account (benign neighbour)", lost: true, mod: func(i int) func(*event.Event) {
			return func(*event.Event) {}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := engine(mustPack(t, writeRunRule), newClock())
			e.Eval(ev(event.TypeToolPost, file(event.ToolFileWrite, "/home/u/proj/run.sh"), session("victim")))
			for i := 0; i < flood; i++ {
				e.Eval(ev(event.TypeToolPre, shell("ls"), session("f-"+strconv.Itoa(i)), c.mod(i)))
			}
			r := e.Eval(ev(event.TypeToolPre, shell("bash run.sh"), session("victim")))
			st := e.Stats()
			if c.lost {
				if len(r.Detections) != 0 || st["sessions_evicted_account"] == 0 {
					t.Fatalf("own flood: detections %v, stats %v", ids(r.Detections), capStats(st))
				}
				return
			}
			if len(r.Detections) != 1 {
				t.Fatalf("write-then-run after %d sessions of another party: %v, stats %v", flood, ids(r.Detections), capStats(st))
			}
			if st["sessions_evicted_account"] == 0 || st["sessions"] > DefaultMaxSessions {
				t.Errorf("stats %v", capStats(st))
			}
		})
	}
}

// A full table takes the oldest session of the account that holds the
// most; one session of a small account is never the one to go.
func TestRuleStateFullTableTakesFromTheLargest(t *testing.T) {
	e := engine(mustPack(t, writeRunRule), newClock())
	e.Eval(ev(event.TypeToolPost, file(event.ToolFileWrite, "/home/u/proj/run.sh"), session("victim")))
	per := perAccountSessions(DefaultMaxSessions)
	for round := 0; round < 2; round++ {
		for a := 0; a <= DefaultMaxSessions/per; a++ {
			n := per
			if round == 1 {
				n = 1
			}
			for i := 0; i < n; i++ {
				e.Eval(ev(event.TypeToolPre, shell("ls"), user(strconv.Itoa(3000+a)),
					session("a"+strconv.Itoa(a)+"-"+strconv.Itoa(round)+"-"+strconv.Itoa(i))))
			}
		}
	}
	r := e.Eval(ev(event.TypeToolPre, shell("bash run.sh"), session("victim")))
	st := e.Stats()
	if len(r.Detections) != 1 {
		t.Fatalf("the victim's one session paid for a full table: %v, stats %v", ids(r.Detections), capStats(st))
	}
	if st["sessions"] != DefaultMaxSessions || st["sessions_evicted"] <= st["sessions_evicted_account"] {
		t.Errorf("stats %v", capStats(st))
	}
}

// Imported state (a rule reload carries every live session over) has no
// account until the session's next event: it is kept up to the table's
// size, not cut to one account's share.
func TestImportedStateIsNotCutToOneAccount(t *testing.T) {
	s := mustPack(t, writeRunRule)
	src := engine(s, newClock())
	// Four accounts, each within its share of the source engine.
	n := DefaultMaxSessions - 10
	acct := func(i int) func(*event.Event) { return user(strconv.Itoa(4000 + i%4)) }
	keys := make([]string, 0, n)
	for i := 0; i < n; i++ {
		x := ev(event.TypeToolPost, file(event.ToolFileWrite, "/home/u/proj/run.sh"), session("imp-"+strconv.Itoa(i)), acct(i))
		src.Eval(x)
		keys = append(keys, SessionKey(x))
	}
	if st := src.Stats(); st["sessions"] != uint64(n) {
		t.Fatalf("source engine: %v", capStats(st))
	}
	dst := engine(s, newClock())
	for _, k := range keys {
		b, ok := src.ExportSession(k)
		if !ok {
			t.Fatal("export failed")
		}
		if err := dst.ImportSession(k, b); err != nil {
			t.Fatal(err)
		}
	}
	st := dst.Stats()
	if st["sessions"] != uint64(n) || st["sessions_evicted"] != 0 {
		t.Fatalf("imported %d, stats %v", n, capStats(st))
	}
	// The first imported session still knows what it wrote; its next
	// event files it under its account, whose share then applies.
	if r := dst.Eval(ev(event.TypeToolPre, shell("bash run.sh"), session("imp-0"), acct(0))); len(r.Detections) != 1 {
		t.Fatalf("imported state lost: %v", ids(r.Detections))
	}
	for i := 1; i < n; i++ {
		dst.Eval(ev(event.TypeToolPre, shell("ls"), session("imp-"+strconv.Itoa(i)), acct(i)))
	}
	if st = dst.Stats(); st["sessions"] != uint64(n) || st["sessions_evicted"] != 0 {
		t.Fatalf("after filing: %v", capStats(st))
	}
	for i := 0; i < 10; i++ {
		dst.Eval(ev(event.TypeToolPre, shell("ls"), session("new-"+strconv.Itoa(i)), acct(0)))
	}
	per := perAccountSessions(DefaultMaxSessions)
	if st = dst.Stats(); st["sessions_evicted_account"] != uint64((n+3)/4+10-per) {
		t.Errorf("filed imported states do not count against their account's share: %v", capStats(st))
	}
}

func TestPerAccountSessions(t *testing.T) {
	for _, c := range []struct{ max, want int }{
		{1, 1}, {3, 3}, {256, 256}, {300, 256}, {1024, 256}, {2000, 500}, {4096, 1024},
	} {
		if got := perAccountSessions(c.max); got != c.want {
			t.Errorf("perAccountSessions(%d) = %d, want %d", c.max, got, c.want)
		}
	}
}

func capStats(st map[string]uint64) map[string]uint64 {
	return map[string]uint64{"sessions": st["sessions"], "sessions_evicted": st["sessions_evicted"],
		"sessions_evicted_account": st["sessions_evicted_account"]}
}
