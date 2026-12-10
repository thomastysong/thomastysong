package daemon

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// Rows a state table's cap dropped must show in the heartbeat counters: a
// Fleet-only deployment has no other trace of them.
func TestStateEvictionsReachTheBoard(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	d.reportEvictions() // no store: nothing to report, no panic
	st, err := state.Open(filepath.Join(f.root, "state", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	d.store = st
	d.reportEvictions()
	for k := range d.board.counters() {
		if strings.HasPrefix(k, "state.evicted.") {
			t.Fatalf("%s reported before anything was evicted", k)
		}
	}

	limit := state.RowCaps()["sessions"]
	const extra = 7
	now := time.Now()
	evs := make([]*event.Event, limit+extra)
	for i := range evs {
		evs[i] = &event.Event{
			ID: fmt.Sprintf("s%05d", i), TS: event.At(now.Add(-time.Hour + time.Duration(i)*time.Millisecond)),
			Kind: event.KindSummary, User: &event.User{Name: "dev", ID: "1000"}, Agent: &event.Agent{ID: "claude-code"},
			Session: &event.Session{ID: fmt.Sprintf("forged-%05d", i)}, Summary: &event.Summary{},
		}
	}
	if err := st.Apply(evs); err != nil {
		t.Fatal(err)
	}
	d.reportEvictions()
	c := d.board.counters()
	if c["state.evicted.sessions"] != extra {
		t.Fatalf("state.evicted.sessions = %d, want %d (board %v)", c["state.evicted.sessions"], extra, c)
	}
	if _, ok := c["state.evicted.detections"]; ok {
		t.Error("a table that never overflowed has a counter")
	}
}

// The heartbeat reads its counters through gauges: what the sink and the
// state store count must be in it without waiting for a maintenance pass.
func TestGaugesCarrySinkAndStoreCounters(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	if _, ok := d.gauges()["outbox.torn_tails"]; ok {
		t.Fatal("outbox.torn_tails reported by a daemon without an outbox")
	}
	d.files = tornCounter(0)
	if _, ok := d.gauges()["outbox.torn_tails"]; ok {
		t.Error("outbox.torn_tails reported although no segment was torn")
	}
	d.files = tornCounter(2)
	if got := d.gauges()["outbox.torn_tails"]; got != 2 {
		t.Errorf("outbox.torn_tails = %d, want 2", got)
	}
}

// tornCounter is an outbox sink that has found n torn segment ends.
type tornCounter uint64

func (tornCounter) Name() string               { return "files" }
func (tornCounter) Write([]*event.Event) error { return nil }
func (tornCounter) Flush() error               { return nil }
func (tornCounter) Close() error               { return nil }
func (c tornCounter) TornTails() uint64        { return uint64(c) }
