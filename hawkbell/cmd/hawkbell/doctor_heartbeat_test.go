package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/sink"
)

// writeDaemonHeartbeat puts one daemon heartbeat into the outbox of data.
func writeDaemonHeartbeat(t *testing.T, data string, counters map[string]uint64, surfaces ...event.SurfaceStatus) {
	t.Helper()
	ev := event.New(event.KindHealth, event.TypeHealthHeartbeat, event.SourceSensor)
	ev.Health = &event.Health{Mode: "daemon", Counters: counters, Surfaces: surfaces}
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(data, "outbox")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, filepath.Join(dir, sink.SegmentName("health", time.Now(), 1)), string(b)+"\n", 0o640)
}

type doctorLine struct {
	status  string
	summary []string // substrings of the summary
	detail  []string // substrings of the detail
	not     []string // substrings neither may hold
}

func (w doctorLine) check(t *testing.T, c check) {
	t.Helper()
	if c.Status != w.status {
		t.Fatalf("check = %+v, want %s", c, w.status)
	}
	for _, s := range w.summary {
		if !strings.Contains(c.Summary, s) {
			t.Errorf("summary %q lacks %q", c.Summary, s)
		}
	}
	for _, s := range w.detail {
		if !strings.Contains(c.Detail, s) {
			t.Errorf("detail %q lacks %q", c.Detail, s)
		}
	}
	for _, s := range w.not {
		if strings.Contains(c.Summary+c.Detail, s) {
			t.Errorf("check %+v holds %q", c, s)
		}
	}
}

// A hook registration whose arguments never reach hawkbell is named with
// its remedy; the hook supervisor's other failures are detail.
func TestDoctorHookErrors(t *testing.T) {
	const hint = "a hook command runs hawkbell without arguments: re-run hawkbell hooks install"
	cases := []struct {
		name     string
		counters map[string]uint64
		want     doctorLine
	}{
		{
			name:     "hooks without arguments",
			counters: map[string]uint64{"hook_errors.hook_started_without_arguments": 3, "hook_errors.hook_worker_timeout": 1},
			want:     doctorLine{status: "warn", summary: []string{hint, "3"}, detail: []string{"hook_started_without_arguments: 3", "hook_worker_timeout: 1"}},
		},
		{
			name:     "other failures only",
			counters: map[string]uint64{"hook_errors.hook_worker_crash": 2, "hook_errors.other": 1},
			want:     doctorLine{status: "ok", summary: []string{"3"}, detail: []string{"hook_worker_crash: 2", "other: 1"}, not: []string{hint}},
		},
		{
			name:     "no failures",
			counters: map[string]uint64{"hook_errors.hook_started_without_arguments": 0},
			want:     doctorLine{status: "ok", summary: []string{"no hook errors"}, not: []string{hint}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, data := testConfig(t, "")
			ta := newTestApp(t)
			ta.run("doctor", "--config", cfg, "--json")
			var r doctorReport
			decodeJSON(t, ta.out.String(), &r)
			if c := checkOf(&r, "hook_errors"); c.Status != "skip" {
				t.Fatalf("without a heartbeat: %+v", c)
			}
			writeDaemonHeartbeat(t, data, tc.counters, event.SurfaceStatus{Name: "hooks", Status: "ok"})
			ta.run("doctor", "--config", cfg, "--json")
			r = doctorReport{}
			decodeJSON(t, ta.out.String(), &r)
			tc.want.check(t, checkOf(&r, "hook_errors"))
		})
	}
}

// doctor has an OTLP line: the receiver's counts, its degraded states, and
// on Linux a warning when export requests came from a sender whose
// account could not be established.
func TestDoctorOTLP(t *testing.T) {
	const otlpOn = "sources:\n  otlp:\n    enabled: true\n"
	unknown := doctorLine{status: "warn", summary: []string{"4 of 40", "HB-COV-902"}, detail: []string{"120 event"}}
	if runtime.GOOS != "linux" {
		// Elsewhere the sender is never looked up: expected, not a warning.
		unknown = doctorLine{status: "ok", summary: []string{"120 event"}, detail: []string{"not looked up", "HB-COV-902"}}
	}
	cases := []struct {
		name     string
		cfg      string
		counters map[string]uint64
		surfaces []event.SurfaceStatus
		want     doctorLine
	}{
		{
			name:     "senders not established",
			cfg:      otlpOn,
			counters: map[string]uint64{"otlp.requests": 40, "otlp.peer_unknown": 4},
			surfaces: []event.SurfaceStatus{{Name: "otel", Status: "ok", Events: 120}},
			want:     unknown,
		},
		{
			name:     "every sender established",
			cfg:      otlpOn,
			counters: map[string]uint64{"otlp.requests": 40, "otlp.peer_unknown": 0, "correlate.otel_peer_mismatch": 2},
			surfaces: []event.SurfaceStatus{{Name: "otel", Status: "ok", Events: 120, Errors: 1}},
			want:     doctorLine{status: "ok", summary: []string{"120 event", "40 export request", "1 refused"}, detail: []string{"2 record(s) named a session of another account"}, not: []string{"could not be established"}},
		},
		{
			name:     "protobuf exports",
			cfg:      otlpOn,
			counters: map[string]uint64{"otlp.requests": 0, "otlp.peer_unknown": 0},
			surfaces: []event.SurfaceStatus{{Name: "otel", Status: "degraded", Reason: "otel.protobuf_rejected", Errors: 7}},
			want:     doctorLine{status: "warn", summary: []string{"otel.protobuf_rejected"}, detail: []string{"application/json"}},
		},
		{
			name:     "cannot listen",
			cfg:      otlpOn,
			surfaces: []event.SurfaceStatus{{Name: "otel", Status: "failed", Reason: "listen"}},
			want:     doctorLine{status: "warn", summary: []string{"not running", "listen"}},
		},
		{
			name:     "kill switch",
			cfg:      otlpOn,
			counters: map[string]uint64{"otlp.requests": 3, "otlp.peer_unknown": 3},
			surfaces: []event.SurfaceStatus{{Name: "otel", Status: "disabled", Reason: "kill_switch"}},
			want:     doctorLine{status: "ok", summary: []string{"idle", "kill_switch"}},
		},
		{
			name:     "enabled, but the daemon's heartbeat has no receiver",
			cfg:      otlpOn,
			counters: map[string]uint64{"events_in": 1},
			want:     doctorLine{status: "warn", summary: []string{"no OTLP receiver"}},
		},
		{
			name:     "off",
			counters: map[string]uint64{"events_in": 1},
			want:     doctorLine{status: "ok", summary: []string{"off"}},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, data := testConfig(t, tc.cfg)
			ta := newTestApp(t)
			ta.run("doctor", "--config", cfg, "--json")
			var r doctorReport
			decodeJSON(t, ta.out.String(), &r)
			if c := checkOf(&r, "otlp"); tc.cfg != "" && c.Status != "skip" {
				t.Fatalf("without a heartbeat: %+v", c)
			}
			writeDaemonHeartbeat(t, data, tc.counters, tc.surfaces...)
			ta.run("doctor", "--config", cfg, "--json")
			r = doctorReport{}
			decodeJSON(t, ta.out.String(), &r)
			tc.want.check(t, checkOf(&r, "otlp"))
		})
	}
}
