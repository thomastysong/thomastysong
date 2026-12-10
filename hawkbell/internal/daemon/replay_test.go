package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
	"github.com/thomastysong/thomastysong/hawkbell/internal/sink"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// replayDaemon is a daemon with a files outbox and a state database, and
// no loops running: the test plays the worker that writes both.
func (f *fixture) replayDaemon() (*daemon, *state.Store) {
	f.t.Helper()
	d, _ := f.unitDaemon()
	files, err := sink.NewFiles(sink.FilesOptions{Dir: d.layout.outbox, RetainBytes: -1, RetainAge: -1, Format: "native", Now: time.Now})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = files.Close() })
	st, err := state.Open(filepath.Join(f.root, "state.db"))
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = st.Close() })
	d.files, d.store = files, st
	return d, st
}

func finding(id string) *event.Event {
	ev := event.New(event.KindDetection, event.TypeDetectionFinding, event.SourceSensor)
	ev.ID = id
	ev.User = &event.User{Name: "alice", ID: "1000"}
	ev.Agent = &event.Agent{ID: "claude-code"}
	ev.Session = &event.Session{ID: "s-" + id}
	ev.Detection = &event.Detection{RuleID: "HB-EXEC-001", Title: "Download piped to a shell", Severity: "high", Confidence: "high", Count: 1}
	return ev
}

func stateIDs(t *testing.T, st *state.Store) map[string]string {
	t.Helper()
	rows, err := st.Query("detections", []string{"event_id", "count"})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, r := range rows {
		out[r["event_id"]] = r["count"]
	}
	return out
}

// A kill between a round's outbox write and its state write leaves findings
// that only the outbox has; the next start writes them to the state
// database, once, and leaves the rest alone.
func TestReplayAfterKill(t *testing.T) {
	f := newFixture(t)
	d, st := f.replayDaemon()
	ctx := context.Background()

	// Normal rounds: both stores have det-1 and det-2 (det-2 counted 3
	// times since); then a clean mark.
	both := []*event.Event{finding("det-1"), finding("det-2")}
	if err := d.files.Write(both); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(both); err != nil {
		t.Fatal(err)
	}
	more := finding("det-2")
	more.Detection.Count = 3
	if err := st.Apply([]*event.Event{more}); err != nil {
		t.Fatal(err)
	}
	d.markOutbox(ctx, false)

	// The killed round: in the outbox only. Neighbours: a context record
	// and a torn last line, neither of which is a finding to store.
	lost := []*event.Event{finding("det-3"), finding("det-4")}
	ctxRec := finding("ctx-1")
	ctxRec.Type = privacy.TypeContext
	if err := d.files.Write(append(lost, ctxRec)); err != nil {
		t.Fatal(err)
	}
	seg, _, _ := detectionEnd(d.layout.outbox)
	appendFile(t, filepath.Join(d.layout.outbox, seg), `{"v":1,"id":"det-torn","kind":"detection","type":"detection.finding","detection":{"rule_id":"HB-EXEC-001"`)

	d.replayOutbox(ctx)
	got := stateIDs(t, st)
	for _, id := range []string{"det-1", "det-2", "det-3", "det-4"} {
		if _, ok := got[id]; !ok {
			t.Errorf("%s is not in the state database after the replay", id)
		}
	}
	if len(got) != 4 {
		t.Errorf("state rows %v, want det-1 to det-4", got)
	}
	if got["det-2"] != "3" {
		t.Errorf("det-2 count %s, want 3: a stored row was rewritten", got["det-2"])
	}
	if n := d.board.get("state.replayed"); n != 2 {
		t.Errorf("state.replayed %d, want 2", n)
	}
	// Started again without anything new: nothing more is written.
	d.replayOutbox(ctx)
	if n := d.board.get("state.replayed"); n != 2 {
		t.Errorf("a second start wrote again: state.replayed %d", n)
	}
}

// What a purge removed is not brought back from the outbox, and without a
// mark nothing is replayed.
func TestReplayRespectsPurgeAndMark(t *testing.T) {
	t.Run("no mark", func(t *testing.T) {
		f := newFixture(t)
		d, st := f.replayDaemon()
		if err := d.files.Write([]*event.Event{finding("det-1")}); err != nil {
			t.Fatal(err)
		}
		d.replayOutbox(context.Background())
		if got := stateIDs(t, st); len(got) != 0 {
			t.Errorf("replayed without a mark: %v", got)
		}
	})
	t.Run("purged since the mark", func(t *testing.T) {
		f := newFixture(t)
		d, st := f.replayDaemon()
		d.markOutbox(context.Background(), false) // empty stream
		if err := d.files.Write([]*event.Event{finding("det-1")}); err != nil {
			t.Fatal(err)
		}
		if _, err := st.PurgeUser("alice"); err != nil {
			t.Fatal(err)
		}
		d.replayOutbox(context.Background())
		if got := stateIDs(t, st); len(got) != 0 {
			t.Errorf("a purged account's finding came back: %v", got)
		}
		if n := d.board.get("state.replay_skipped_purge"); n != 1 {
			t.Errorf("state.replay_skipped_purge %d, want 1", n)
		}
	})
	t.Run("kill switch on", func(t *testing.T) {
		f := newFixture(t)
		d, st := f.replayDaemon()
		d.markOutbox(context.Background(), false)
		if err := d.files.Write([]*event.Event{finding("det-1")}); err != nil {
			t.Fatal(err)
		}
		f.off.Store(true)
		d.replayOutbox(context.Background())
		if got := stateIDs(t, st); len(got) != 0 {
			t.Errorf("the state database was written with the kill switch on: %v", got)
		}
	})
	t.Run("an empty stream at the mark", func(t *testing.T) {
		f := newFixture(t)
		d, st := f.replayDaemon()
		d.markOutbox(context.Background(), false)
		if err := d.files.Write([]*event.Event{finding("det-1")}); err != nil {
			t.Fatal(err)
		}
		d.replayOutbox(context.Background())
		if got := stateIDs(t, st); len(got) != 1 {
			t.Errorf("state rows %v, want det-1", got)
		}
	})
}

// The replay reads at most the newest bytes it is allowed, from a line
// boundary, across segments.
func TestReplayIsBounded(t *testing.T) {
	f := newFixture(t)
	d, st := f.replayDaemon()
	var evs []*event.Event
	for i := range 200 {
		evs = append(evs, finding("det-"+strconv.Itoa(i)))
	}
	if err := d.files.Write(evs); err != nil {
		t.Fatal(err)
	}
	seg, size, err := detectionEnd(d.layout.outbox)
	if err != nil || seg == "" {
		t.Fatalf("no detection segment: %v", err)
	}
	// A cut in the middle of the stream: about a quarter of it.
	stats, err := replayFrom(context.Background(), d.layout.outbox, outboxMark{}, st, time.Now().Add(time.Minute), size/4)
	if err != nil {
		t.Fatal(err)
	}
	got := stateIDs(t, st)
	if stats.written != len(got) || len(got) < 30 || len(got) > 60 {
		t.Errorf("%d rows from a quarter of 200 records (stats %+v)", len(got), stats)
	}
	if _, ok := got["det-199"]; !ok {
		t.Error("the newest record was not among those replayed")
	}
	if _, ok := got["det-0"]; ok {
		t.Error("the oldest record was replayed despite the bound")
	}
	// A deadline already passed: the first batch is not written.
	f2 := newFixture(t)
	d2, st2 := f2.replayDaemon()
	if err := d2.files.Write(evs); err != nil {
		t.Fatal(err)
	}
	stats, _ = replayFrom(context.Background(), d2.layout.outbox, outboxMark{}, st2, time.Now().Add(-time.Second), 1<<30)
	if !stats.cut {
		t.Errorf("the time bound did not cut the replay: %+v", stats)
	}
	if got := stateIDs(t, st2); len(got) != 0 {
		t.Errorf("%d rows written after the deadline", len(got))
	}
}

// A mark that is not the daemon's own (planted, unreadable) is no mark.
func TestReadOutboxMark(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, outboxMarkFile)
	for _, c := range []struct {
		body string
		ok   bool
	}{
		{`{"segment":"detection-20261210-14-0003.ndjson","offset":12,"purges":1}`, true},
		{`{"segment":"","offset":0,"purges":0}`, true},
		{`{"segment":"../../etc/passwd","offset":0}`, false},
		{`{"segment":"detection-20261210-14-0003.ndjson","offset":-5}`, false},
		{`not json`, false},
	} {
		if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, ok := readOutboxMark(p); ok != c.ok {
			t.Errorf("%s: usable %v, want %v", c.body, ok, c.ok)
		}
	}
	os.Remove(p)
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), p); err == nil {
		if _, ok := readOutboxMark(p); ok {
			t.Error("a link was read as the mark")
		}
	}
}
