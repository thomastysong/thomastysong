package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/sink"
)

// doctor shows what the daemon's heartbeat says about the session-log
// reader: unknown record types and abandoned archives as warnings, the
// per-format counts as detail.
func TestDoctorTranscriptCounters(t *testing.T) {
	cases := []struct {
		name     string
		counters map[string]uint64
		surface  event.SurfaceStatus
		status   string
		summary  []string
		detail   []string
	}{
		{
			name: "a new record type and a cut archive",
			counters: map[string]uint64{
				"transcript.unknown_record": 1, "transcript.archive_abandoned": 2,
				"transcript.lines.claude": 900, "transcript.unknown_records.claude": 7, "transcript.malformed_records.claude": 3,
			},
			surface: event.SurfaceStatus{Name: "transcripts", Status: "ok", Errors: 2, SchemaDrift: true},
			status:  "warn",
			summary: []string{"1 record type(s) the parsers do not know", "2 compressed session log(s)", "schema_drift"},
			detail:  []string{"claude: 900 lines, 7 unknown records, 3 malformed"},
		},
		{
			name:     "nothing unusual",
			counters: map[string]uint64{"transcript.lines.codex": 40},
			surface:  event.SurfaceStatus{Name: "transcripts", Status: "ok"},
			status:   "ok",
			detail:   []string{"codex: 40 lines, 0 unknown records, 0 malformed"},
		},
		{
			name:    "switched off",
			surface: event.SurfaceStatus{Name: "transcripts", Status: "disabled", Reason: "config"},
			status:  "ok",
			summary: []string{"not read (config)"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, data := testConfig(t, "")
			ta := newTestApp(t)
			ta.run("doctor", "--config", cfg, "--json")
			var r doctorReport
			decodeJSON(t, ta.out.String(), &r)
			if c := checkOf(&r, "transcripts"); c.Status != "skip" {
				t.Fatalf("without a heartbeat: %+v", c)
			}

			ev := event.New(event.KindHealth, event.TypeHealthHeartbeat, event.SourceSensor)
			ev.Health = &event.Health{Mode: "daemon", Counters: tc.counters, Surfaces: []event.SurfaceStatus{tc.surface}}
			b, err := json.Marshal(ev)
			if err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(data, "outbox")
			if err := os.MkdirAll(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(dir, sink.SegmentName("health", time.Now(), 1)), string(b)+"\n", 0o640)

			ta.run("doctor", "--config", cfg, "--json")
			decodeJSON(t, ta.out.String(), &r)
			c := checkOf(&r, "transcripts")
			if c.Status != tc.status {
				t.Fatalf("transcripts check = %+v, want %s", c, tc.status)
			}
			for _, w := range tc.summary {
				if !strings.Contains(c.Summary, w) {
					t.Errorf("summary %q lacks %q", c.Summary, w)
				}
			}
			for _, w := range tc.detail {
				if !strings.Contains(c.Detail, w) {
					t.Errorf("detail %q lacks %q", c.Detail, w)
				}
			}
		})
	}
}
