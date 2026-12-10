package daemon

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

func heartbeatLine(t *testing.T, mode string, at time.Time, counters map[string]uint64, surf ...event.SurfaceStatus) string {
	t.Helper()
	ev := event.New(event.KindHealth, event.TypeHealthHeartbeat, event.SourceSensor)
	ev.TS = event.Time{Time: at}
	ev.Health = &event.Health{Mode: mode, Counters: counters, Surfaces: surf}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n"
}

func TestTranscriptStatusFromHeartbeat(t *testing.T) {
	at := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	daemonHB := heartbeatLine(t, "daemon", at, map[string]uint64{
		"transcript.unknown_record":             2,
		"transcript.archive_abandoned":          1,
		"transcript.lines.claude":               900,
		"transcript.unknown_records.claude":     7,
		"transcript.malformed_records.claude":   3,
		"transcript.lines.codex":                40,
		"transcript.truncated":                  5, // not a per-format counter
		"transcript.lines.a.b":                  9, // not a format name
		"transcript.unknown_records.gemini-cli": 0,
	}, event.SurfaceStatus{Name: "transcripts", Status: "ok", Errors: 6, SchemaDrift: true},
		event.SurfaceStatus{Name: "hooks", Status: "degraded"})
	older := heartbeatLine(t, "daemon", at.Add(-time.Hour), map[string]uint64{"transcript.unknown_record": 99})

	cases := []struct {
		name  string
		files map[string]string // segment name -> content
		check func(t *testing.T, ts TranscriptStatus)
	}{
		{
			name: "the last daemon heartbeat of the newest segment",
			files: map[string]string{
				sink.SegmentName("health", at.Add(-time.Hour), 1): older,
				sink.SegmentName("health", at, 1): older + daemonHB +
					heartbeatLine(t, "scan", at.Add(time.Minute), map[string]uint64{"transcript.unknown_record": 50}) +
					`{"type":"health.heartbeat","health":{"mode":"daemon","counters":{"transcript.unknown_record":77}`, // torn: no newline
				sink.SegmentName("detection", at, 1): daemonHB,
			},
			check: func(t *testing.T, ts TranscriptStatus) {
				if !ts.Found || !ts.Heartbeat.Equal(at) {
					t.Fatalf("status = %+v", ts)
				}
				if ts.UnknownRecord != 2 || ts.ArchiveAbandoned != 1 || !ts.SchemaDrift || ts.Errors != 6 || ts.Status != "ok" {
					t.Errorf("status = %+v", ts)
				}
				want := map[string]TranscriptFormat{"claude": {Lines: 900, Unknown: 7, Malformed: 3}, "codex": {Lines: 40}}
				if len(ts.Formats) != len(want) {
					t.Errorf("formats = %+v", ts.Formats)
				}
				for k, v := range want {
					if ts.Formats[k] != v {
						t.Errorf("format %s = %+v, want %+v", k, ts.Formats[k], v)
					}
				}
			},
		},
		{
			name:  "no outbox yet",
			files: nil,
			check: func(t *testing.T, ts TranscriptStatus) {
				if ts.Found || ts.Error != "" {
					t.Errorf("status = %+v", ts)
				}
			},
		},
		{
			name:  "hook heartbeats only",
			files: map[string]string{sink.SegmentName("health", at, 1): heartbeatLine(t, "hook", at, nil) + "not json\n"},
			check: func(t *testing.T, ts TranscriptStatus) {
				if ts.Found {
					t.Errorf("status = %+v", ts)
				}
			},
		},
		{
			name: "the heartbeat is further back than the tail that is read",
			files: map[string]string{sink.SegmentName("health", at, 2): daemonHB +
				strings.Repeat(`{"type":"health.error","health":{"mode":"daemon"}}`+"\n", heartbeatTail/40)},
			check: func(t *testing.T, ts TranscriptStatus) {
				if ts.Found {
					t.Errorf("a heartbeat beyond the bound was read: %+v", ts)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "outbox")
			if tc.files != nil {
				mustMkdir(t, dir, 0o750)
			}
			for n, c := range tc.files {
				mustWrite(t, filepath.Join(dir, n), c, 0o640)
			}
			tc.check(t, transcriptStatus(dir, "native"))
		})
	}
	if ts := transcriptStatus(t.TempDir(), "ocsf"); ts.Found || !strings.Contains(ts.Error, "ocsf") {
		t.Errorf("ocsf outbox: %+v", ts)
	}
}

// A planted link among the segments is not followed.
func TestTranscriptStatusRefusesLinks(t *testing.T) {
	at := time.Now().UTC()
	dir := filepath.Join(t.TempDir(), "outbox")
	mustMkdir(t, dir, 0o750)
	elsewhere := filepath.Join(t.TempDir(), "x.ndjson")
	mustWrite(t, elsewhere, heartbeatLine(t, "daemon", at, map[string]uint64{"transcript.unknown_record": 4}), 0o644)
	if err := os.Symlink(elsewhere, filepath.Join(dir, sink.SegmentName("health", at, 1))); err != nil {
		t.Skip(err)
	}
	if ts := transcriptStatus(dir, "native"); ts.Found {
		t.Errorf("read through a link: %+v", ts)
	}
}
