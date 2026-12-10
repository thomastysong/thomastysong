package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Text typed into a running shell (Codex write_stdin) has no hook event.
// Where the session's hooks fire, its session-log record without a hook
// twin means nothing; where they do not fire at all, the session log is the
// only record of what was typed and the call counts as one the hooks did
// not report.

// stdinCalls splits the records of the write_stdin session log into the
// records without a call (session start and the like), the shell it starts
// (exec_command) and the two calls that type into it.
func stdinCalls(t *testing.T) (meta, shellRecs, typed []*event.Event) {
	t.Helper()
	for _, e := range codexLogRecords(t, codexStdinLog) {
		switch {
		case e.Tool == nil:
			meta = append(meta, e)
		case e.Tool.UseID == "call_stub_0_0":
			shellRecs = append(shellRecs, e)
		case e.Tool.Name == "write_stdin":
			typed = append(typed, e)
		}
	}
	if len(shellRecs) != 2 || len(typed) != 4 {
		t.Fatalf("fixture changed: %d shell and %d write_stdin records", len(shellRecs), len(typed))
	}
	return meta, shellRecs, typed
}

// renamed gives copies of records of one call another call id.
func renamed(recs []*event.Event, use string) []*event.Event {
	var out []*event.Event
	for _, e := range recs {
		c := *e
		t := *e.Tool
		t.UseID = use
		c.Tool, c.ID, c.Dedupe = &t, "", ""
		out = append(out, &c)
	}
	return out
}

func TestTypedInputCountsWhenNoHookFires(t *testing.T) {
	t.Run("no hook fires", func(t *testing.T) {
		h := newHarness(t, observed)
		logs := codexLogRecords(t, codexStdinLog)
		h.ingest(codexProc(921, logs))
		h.ingest(logs...)
		h.advance(HoldFor + time.Second)
		h.tick()
		f := h.out.rule(RuleHookBypass)
		if len(f) != 1 {
			t.Fatalf("want one hook-bypass finding, got %v", ruleIDs(h.out.all()))
		}
		// The shell it started and the two calls that typed into it.
		if f[0].Labels[LabelUnmatchedCalls] != "3" {
			t.Errorf("unmatched_calls %q, want 3", f[0].Labels[LabelUnmatchedCalls])
		}
		var typed int
		for _, e := range h.local.ofType(event.TypeToolPre) {
			if e.Tool.Name == "write_stdin" {
				typed++
			}
		}
		if typed != 2 {
			t.Errorf("%d write_stdin records, want 2", typed)
		}
	})

	t.Run("hooks fire, log first", func(t *testing.T) {
		h := newHarness(t, observed)
		logs := codexLogRecords(t, codexStdinLog)
		hooks := codexHookTwins(codexLogRecords(t, codexStdinLog))
		_, _, typed := stdinCalls(t)
		h.ingest(codexProc(922, logs))
		h.ingest(logs...)
		h.ingest(renamed(typed[:2], "call_stub_7_0")...)
		h.advance(2 * time.Second)
		h.ingest(hooks...)
		h.advance(HoldFor + time.Second)
		h.tick()
		if ids := bypassIDs(h); len(ids) != 0 {
			t.Errorf("%v raised for write_stdin calls in a session whose hooks fire", ids)
		}
		if u := unmatchedOf(h, logs[0]); len(u) != 0 {
			t.Errorf("unmatched calls %v", u)
		}
	})

	t.Run("first hook record after the typed calls were released", func(t *testing.T) {
		h := newHarness(t, observed)
		meta, shellRecs, typed := stdinCalls(t)
		h.ingest(codexProc(923, meta))
		h.ingest(meta...)
		h.ingest(typed...)
		h.advance(HoldFor + time.Second)
		h.tick()
		if u := unmatchedOf(h, meta[0]); len(u) != 2 {
			t.Fatalf("unmatched %v before any hook record, want the two typed calls", u)
		}
		// The hooks report the shell's start: they fire. The typed calls
		// are exempt again.
		h.ingest(codexHookTwins(renamed(shellRecs, "call_stub_0_0"))...)
		h.ingest(shellRecs...)
		h.advance(HoldFor + time.Second)
		h.tick()
		// One more command the hooks did not report: one, not three.
		h.ingest(renamed(shellRecs, "call_stub_9_0")...)
		h.advance(HoldFor + time.Second)
		h.tick()
		if ids := bypassIDs(h); len(ids) != 0 {
			t.Errorf("%v raised: typed calls released before the first hook record still counted", ids)
		}
		if u := unmatchedOf(h, meta[0]); !slices.Equal(u, []string{"call_stub_9_0"}) {
			t.Errorf("unmatched %v, want [call_stub_9_0]", u)
		}
	})
}

// The list of typed calls a first hook record takes off is bounded like the
// unmatched list itself.
func TestTypedUnmatchedIsBounded(t *testing.T) {
	s := &session{unmatched: map[string]string{}, hookRecords: map[string]int{}}
	for i := 0; i < 4*maxUnmatched; i++ {
		id := "call-" + time.Duration(i).String()
		s.typedUnmatchedCall(id, "ev-"+id, time.Time{})
		s.typedUnmatchedCall(id, "ev-"+id, time.Time{}) // its result record
	}
	if len(s.typedUnmatched) > maxUnmatched || len(s.unmatched) > maxUnmatched {
		t.Fatalf("typed %d unmatched %d, want at most %d", len(s.typedUnmatched), len(s.unmatched), maxUnmatched)
	}
	s.hookToolRecord(event.TypeToolPre)
	if len(s.unmatched) != 0 || len(s.unmatchedIDs) != 0 || s.typedUnmatched != nil {
		t.Errorf("after the first hook record: unmatched %d ids %d typed %d", len(s.unmatched), len(s.unmatchedIDs), len(s.typedUnmatched))
	}
}
