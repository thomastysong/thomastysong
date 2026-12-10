package daemon

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/otelrecv"
)

// otlpToolResult is one OTLP/HTTP JSON log export with a Claude Code
// tool_result event of session sid.
func otlpToolResult(sid, useID string) []byte {
	ns := strconv.FormatInt(time.Now().UnixNano(), 10)
	return []byte(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}}]},` +
		`"scopeLogs":[{"scope":{"name":"com.anthropic.claude_code.events"},"logRecords":[{"timeUnixNano":"` + ns + `",` +
		`"body":{"stringValue":"claude_code.tool_result"},"attributes":[` +
		`{"key":"event.name","value":{"stringValue":"tool_result"}},` +
		`{"key":"session.id","value":{"stringValue":"` + sid + `"}},` +
		`{"key":"tool_name","value":{"stringValue":"Bash"}},` +
		`{"key":"tool_use_id","value":{"stringValue":"` + useID + `"}},` +
		`{"key":"success","value":{"stringValue":"true"}}]}]}]}]}`)
}

// postHandler sends one export straight to the receiver's handler, as a
// loopback exporter would but without a TCP connection: the receiver
// cannot look its sender up.
func postHandler(r *otelrecv.Receiver, ct string, body []byte) int {
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4318/v1/logs", bytes.NewReader(body))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Content-Type", ct)
	w := httptest.NewRecorder()
	r.Handler().ServeHTTP(w, req)
	return w.Code
}

func surfaceOf(list []event.SurfaceStatus, name string) (event.SurfaceStatus, bool) {
	for _, s := range list {
		if s.Name == name {
			return s, true
		}
	}
	return event.SurfaceStatus{}, false
}

// The heartbeat says how many OTel export requests came from a sender
// whose account the receiver could not establish (their hook-run counts
// can only raise the unauthenticated-telemetry signal), next to how many
// requests it converted, and a receiver that could not listen stays
// reported as failed.
func TestOTLPReceiverCountersOnTheBoard(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	defer d.pipe.Close()
	d.otel = otelrecv.New(otelrecv.Options{Emit: func(*event.Event) {}})
	for i, c := range []struct {
		ct   string
		body []byte
		code int
	}{
		{"application/json", otlpToolResult("s-o1", "toolu_o1"), http.StatusOK},
		{"application/json", otlpToolResult("s-o1", "toolu_o2"), http.StatusOK},
		{"application/x-protobuf", []byte("\x0a\x00"), http.StatusUnsupportedMediaType},
		{"application/json", []byte(`{"resourceLogs":[]}`), http.StatusOK}, // no events: nobody to look up
	} {
		if got := postHandler(d.otel, c.ct, c.body); got != c.code {
			t.Fatalf("request %d: status %d, want %d", i, got, c.code)
		}
	}
	d.refreshOTel()
	if got := d.board.get("otlp.peer_unknown"); got != 2 {
		t.Errorf("otlp.peer_unknown = %d, want 2", got)
	}
	if got := d.board.get("otlp.requests"); got != 3 {
		t.Errorf("otlp.requests = %d, want 3", got)
	}
	s, ok := surfaceOf(d.board.surfaces(), "otel")
	if !ok || s.Events != 2 || s.Status != "degraded" {
		t.Errorf("otel surface = %+v (found %v), want 2 events, degraded by the protobuf request", s, ok)
	}

	// A receiver that cannot listen: the refresh does not turn its
	// failure back into a healthy surface.
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	d.otel = otelrecv.New(otelrecv.Options{Addr: busy.Addr().String(), Emit: func(*event.Event) {}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = d.runOTel(ctx); close(done) }()
	waitFor(t, 10*time.Second, "the failed otel surface", func() bool {
		s, _ := surfaceOf(d.board.surfaces(), "otel")
		return s.Status == "failed"
	})
	d.refreshOTel()
	if s, _ := surfaceOf(d.board.surfaces(), "otel"); s.Status != "failed" || s.Reason != "listen" {
		t.Errorf("after a refresh the receiver that never listened reads %+v", s)
	}
	cancel()
	<-done
}

// End to end, with the process monitor off (as in a container without
// host processes): the OTLP receiver's surface and counters reach the
// daemon's heartbeat, the one written at shutdown included.
func TestOTLPReceiverReachesTheHeartbeat(t *testing.T) {
	f := newFixture(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	f.cfg.Sources.OTLP.Enabled = true
	f.cfg.Sources.OTLP.Addr = addr
	stop := f.start()
	defer stop()

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	waitFor(t, 15*time.Second, "the receiver to accept an export", func() bool {
		resp, err := client.Post("http://"+addr+"/v1/logs", "application/json", bytes.NewReader(otlpToolResult("s-e2e", "toolu_e1")))
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})
	stop()

	hb, err := lastHeartbeat(f.cfg.OutboxDir())
	if err != nil || hb == nil {
		t.Fatalf("no daemon heartbeat in the outbox: %v", err)
	}
	s, ok := surfaceOf(hb.Health.Surfaces, "otel")
	if !ok || s.Events < 1 {
		t.Errorf("otel surface in the last heartbeat = %+v (found %v), want at least one event", s, ok)
	}
	c := hb.Health.Counters
	if c["otlp.requests"] < 1 {
		t.Errorf("otlp.requests = %d, want at least 1 (counters %v)", c["otlp.requests"], c)
	}
	if _, ok := c["otlp.peer_unknown"]; !ok || c["otlp.peer_unknown"] > c["otlp.requests"] {
		t.Errorf("otlp.peer_unknown = %d (present %v) of %d requests", c["otlp.peer_unknown"], ok, c["otlp.requests"])
	}
}
