package daemon

import (
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The OTLP status carries the counters of receiver records dropped because
// the receiver was flooded, only those that are not zero, and no other
// counter under that name.
func TestOTLPStatusFloodCounters(t *testing.T) {
	hb := func(c map[string]uint64) *event.Event {
		return &event.Event{Health: &event.Health{Counters: c, Surfaces: []event.SurfaceStatus{{Name: "otel", Status: "ok"}}}}
	}
	o := otlpStatusOf(hb(map[string]uint64{"otlp.requests": 9, "ingest.bytes_dropped": 7, "ingest.stale_dropped": 0,
		"correlate.overrun_dropped": 3, "ingest.queue_dropped": 50, "dropped": 60}))
	if o == nil {
		t.Fatal("no OTLP status")
	}
	want := map[string]uint64{"ingest.bytes_dropped": 7, "correlate.overrun_dropped": 3}
	if len(o.Flooded) != len(want) {
		t.Errorf("flooded = %v, want %v", o.Flooded, want)
	}
	for k, v := range want {
		if o.Flooded[k] != v {
			t.Errorf("flooded[%s] = %d, want %d", k, o.Flooded[k], v)
		}
	}
	if o = otlpStatusOf(hb(map[string]uint64{"otlp.requests": 9, "ingest.stale_dropped": 0})); o == nil || o.Flooded != nil {
		t.Errorf("not flooded: %+v", o)
	}
	if got := FloodCounters(); len(got) != 3 || got[0] != "ingest.bytes_dropped" {
		t.Errorf("FloodCounters = %v", got)
	}
}
