package daemon

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/sink"
)

// Status reads the hook supervisor's failures and the OTLP receiver from
// the same daemon heartbeat as the session-log reader, so that doctor can
// show a mis-installed hook and how much OTel evidence is unauthenticated.
func TestStatusHookErrorsAndOTLPFromHeartbeat(t *testing.T) {
	at := time.Date(2026, 12, 10, 9, 0, 0, 0, time.UTC)
	many := map[string]uint64{}
	for i := 0; i < 100; i++ {
		many["hook_errors.hook_x"+strconv.Itoa(i)] = 1
	}
	cases := []struct {
		name     string
		counters map[string]uint64
		surfaces []event.SurfaceStatus
		check    func(t *testing.T, s Snapshot)
	}{
		{
			name: "a hook without arguments, other failures and an OTLP receiver",
			counters: map[string]uint64{
				"hook_errors." + hookcmd.ReasonNoArguments:   3,
				"hook_errors." + hookcmd.ReasonWorkerTimeout: 2,
				"hook_errors.other":                          1,
				"hook_errors.":                               9, // no reason
				"hook_errors.Hook_Bad":                       9, // not a reason the daemon writes
				"hook_errors.a.b":                            9,
				"hook_errors." + strings.Repeat("x", 80):     9,
				"hook_errors_total":                          9,
				"otlp.requests":                              40,
				"otlp.peer_unknown":                          4,
				"correlate.otel_peer_mismatch":               2,
			},
			surfaces: []event.SurfaceStatus{
				{Name: "otel", Status: "degraded", Reason: "otel.schema_drift", Events: 120, Errors: 1, SchemaDrift: true},
				{Name: "transcripts", Status: "ok"},
			},
			check: func(t *testing.T, s Snapshot) {
				want := map[string]uint64{hookcmd.ReasonNoArguments: 3, hookcmd.ReasonWorkerTimeout: 2, "other": 1}
				if len(s.HookErrors) != len(want) {
					t.Errorf("hook errors = %v, want %v", s.HookErrors, want)
				}
				for k, v := range want {
					if s.HookErrors[k] != v {
						t.Errorf("hook error %s = %d, want %d", k, s.HookErrors[k], v)
					}
				}
				o := s.OTLP
				if o == nil {
					t.Fatal("no OTLP status")
				}
				if o.Status != "degraded" || o.Reason != "otel.schema_drift" || o.Events != 120 || o.Errors != 1 || !o.SchemaDrift ||
					o.Requests != 40 || o.PeerUnknown != 4 || o.PeerMismatch != 2 {
					t.Errorf("otlp = %+v", *o)
				}
			},
		},
		{
			name:     "nothing failed, no receiver",
			counters: map[string]uint64{"hook_errors.hook_spool": 0, "correlate.otel_peer_mismatch": 0},
			surfaces: []event.SurfaceStatus{{Name: "transcripts", Status: "ok"}},
			check: func(t *testing.T, s Snapshot) {
				if len(s.HookErrors) != 0 || s.OTLP != nil {
					t.Errorf("hook errors %v, otlp %+v", s.HookErrors, s.OTLP)
				}
			},
		},
		{
			name:     "a receiver that has not been asked anything yet",
			surfaces: []event.SurfaceStatus{{Name: "otel", Status: "ok"}},
			check: func(t *testing.T, s Snapshot) {
				if s.OTLP == nil || s.OTLP.Status != "ok" || s.OTLP.Requests != 0 {
					t.Errorf("otlp = %+v", s.OTLP)
				}
			},
		},
		{
			name:     "a heartbeat full of invented reasons",
			counters: many,
			check: func(t *testing.T, s Snapshot) {
				if len(s.HookErrors) > maxHookReasons {
					t.Errorf("%d hook error reasons kept, at most %d", len(s.HookErrors), maxHookReasons)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := t.TempDir()
			cfg := config.Default(data)
			dir := cfg.OutboxDir()
			mustMkdir(t, dir, 0o750)
			mustWrite(t, filepath.Join(dir, sink.SegmentName("health", at, 1)), heartbeatLine(t, "daemon", at, tc.counters, tc.surfaces...), 0o640)
			s, err := Status(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if !s.Transcripts.Found {
				t.Fatalf("heartbeat not found: %+v", s.Transcripts)
			}
			tc.check(t, s)
		})
	}

	// Without a heartbeat there is nothing to say.
	s, err := Status(config.Default(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	if s.HookErrors != nil || s.OTLP != nil || s.Transcripts.Found {
		t.Errorf("without a heartbeat: hook errors %v, otlp %+v", s.HookErrors, s.OTLP)
	}
}
