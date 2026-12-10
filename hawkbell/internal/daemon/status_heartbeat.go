package daemon

import (
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// OTLPStatus is the loopback OTel receiver as the last daemon heartbeat
// describes it: its surface and its counters.
type OTLPStatus struct {
	Status      string `json:"status"`
	Reason      string `json:"reason,omitempty"`
	Events      uint64 `json:"events,omitempty"`
	Errors      uint64 `json:"errors,omitempty"` // refused requests
	SchemaDrift bool   `json:"schema_drift,omitempty"`
	// Requests counts the log export requests the receiver converted
	// (otlp.requests); PeerUnknown those of them with events whose
	// sender's account it could not establish (otlp.peer_unknown), whose
	// hook-run counts can only raise the unauthenticated-telemetry signal;
	// PeerMismatch the records whose sender was another account than the
	// session they named, which were not attributed
	// (correlate.otel_peer_mismatch). All count since the daemon started.
	Requests     uint64 `json:"requests,omitempty"`
	PeerUnknown  uint64 `json:"peer_unknown,omitempty"`
	PeerMismatch uint64 `json:"peer_mismatch,omitempty"`
	// Flooded counts the receiver's records the pipeline dropped
	// unprocessed because they came in faster or larger than it processes
	// them, by counter: ingest.bytes_dropped, ingest.stale_dropped and
	// correlate.overrun_dropped (only OTLP records are dropped these
	// ways). Only non-zero counters are listed.
	Flooded map[string]uint64 `json:"flooded,omitempty"`
}

// floodCounters are the heartbeat counters of OTLP records dropped
// because the receiver was flooded, in the order doctor names them.
var floodCounters = []string{"ingest.bytes_dropped", "ingest.stale_dropped", "correlate.overrun_dropped"}

// FloodCounters returns the names Flooded can hold, in a fixed order.
func FloodCounters() []string { return append([]string(nil), floodCounters...) }

const (
	// maxHookReasons bounds the hook error reasons taken from a
	// heartbeat. The daemon writes nine names (hookReasons and "other"),
	// but the file is read without trusting that.
	maxHookReasons = 16
	// maxHookReasonLen is the longest reason taken.
	maxHookReasonLen = 48
)

// hookErrorsOf is the hook supervisor's failures by reason, counted since
// the daemon started (hook_errors.<reason>), in heartbeat hb; nil when
// there were none or there is no heartbeat.
func hookErrorsOf(hb *event.Event) map[string]uint64 {
	if hb == nil || hb.Health == nil {
		return nil
	}
	var out map[string]uint64
	for k, v := range hb.Health.Counters {
		reason, ok := strings.CutPrefix(k, "hook_errors.")
		if !ok || v == 0 || !hookReasonName(reason) {
			continue
		}
		if out == nil {
			out = map[string]uint64{}
		}
		if len(out) >= maxHookReasons {
			break
		}
		out[reason] = v
	}
	return out
}

// hookReasonName reports whether s has the shape of a counter name the
// daemon makes from a reason: lower-case letters and underscores.
func hookReasonName(s string) bool {
	if s == "" || len(s) > maxHookReasonLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < 'a' || c > 'z') && c != '_' {
			return false
		}
	}
	return true
}

// otlpStatusOf is the OTLP receiver in heartbeat hb, or nil when hb shows
// none (sources.otlp is off, or there is no heartbeat).
func otlpStatusOf(hb *event.Event) *OTLPStatus {
	if hb == nil || hb.Health == nil {
		return nil
	}
	c := hb.Health.Counters
	var o *OTLPStatus
	for _, s := range hb.Health.Surfaces {
		if s.Name == "otel" {
			o = &OTLPStatus{Status: s.Status, Reason: s.Reason, Events: s.Events, Errors: s.Errors, SchemaDrift: s.SchemaDrift}
		}
	}
	if _, counted := c["otlp.requests"]; o == nil && counted {
		o = &OTLPStatus{}
	}
	if o == nil {
		return nil
	}
	o.Requests, o.PeerUnknown, o.PeerMismatch = c["otlp.requests"], c["otlp.peer_unknown"], c["correlate.otel_peer_mismatch"]
	for _, k := range floodCounters {
		if v := c[k]; v > 0 {
			if o.Flooded == nil {
				o.Flooded = map[string]uint64{}
			}
			o.Flooded[k] = v
		}
	}
	return o
}
