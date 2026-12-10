package main

import (
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// doctor's OTLP line names the counters of OTLP records the daemon dropped
// because the receiver was flooded (too many, too large, or too slow to
// process), and says nothing of them while they are zero.
func TestDoctorOTLPFlood(t *testing.T) {
	const otlpOn = "sources:\n  otlp:\n    enabled: true\n"
	ok := []event.SurfaceStatus{{Name: "otel", Status: "ok", Events: 120}}
	cases := []struct {
		name     string
		counters map[string]uint64
		want     doctorLine
	}{
		{
			name: "flooded",
			counters: map[string]uint64{"otlp.requests": 40, "otlp.peer_unknown": 0,
				"ingest.bytes_dropped": 3000, "ingest.stale_dropped": 900, "correlate.overrun_dropped": 12},
			want: doctorLine{status: "warn",
				summary: []string{"3912", "flooded", "ingest.bytes_dropped 3000", "ingest.stale_dropped 900", "correlate.overrun_dropped 12"},
				detail:  []string{"120 event", "hook spools"}},
		},
		{
			name:     "one counter",
			counters: map[string]uint64{"otlp.requests": 40, "otlp.peer_unknown": 0, "ingest.stale_dropped": 5, "ingest.bytes_dropped": 0},
			want: doctorLine{status: "warn", summary: []string{"5 ", "flooded", "ingest.stale_dropped 5"},
				not: []string{"ingest.bytes_dropped", "correlate.overrun_dropped"}},
		},
		{
			name:     "not flooded",
			counters: map[string]uint64{"otlp.requests": 40, "otlp.peer_unknown": 0, "ingest.stale_dropped": 0, "ingest.bytes_dropped": 0, "correlate.overrun_dropped": 0},
			want:     doctorLine{status: "ok", summary: []string{"120 event"}, not: []string{"flooded", "_dropped"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, data := testConfig(t, otlpOn)
			ta := newTestApp(t)
			writeDaemonHeartbeat(t, data, tc.counters, ok...)
			ta.run("doctor", "--config", cfg, "--json")
			var r doctorReport
			decodeJSON(t, ta.out.String(), &r)
			tc.want.check(t, checkOf(&r, "otlp"))
		})
	}
}
