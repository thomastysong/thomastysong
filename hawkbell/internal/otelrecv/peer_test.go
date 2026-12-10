package otelrecv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// hookRunBody is a Claude Code hook_execution_complete batch in the shape
// the agent exports it (attributes as Claude Code 2.1.322 sent them, with
// test session ids).
var hookRunBody = otlpBody(claudeRes, "com.anthropic.claude_code.events",
	claudeRec("hook_execution_complete", kv{"hook_event": "PreToolUse", "hook_name": "PreToolUse:Bash",
		"num_hooks": "1", "num_success": "1", "num_blocking": "0", "num_non_blocking_error": "0",
		"num_cancelled": "0", "hook_source": "merged", "total_duration_ms": "12"}))

func TestHookRunBodyIsAHookRun(t *testing.T) {
	ev := one(t, hookRunBody)
	if name, runs, ok := IsHookRun(ev); !ok || name != "PreToolUse" || runs != 1 {
		t.Fatalf("IsHookRun = %q %d %v", name, runs, ok)
	}
}

// Every record of a request served over TCP carries the sender's account
// where the platform can establish it, and nothing elsewhere.
func TestReceiverMarksTheSender(t *testing.T) {
	var c collector
	r, base, stop := startReceiver(t, Options{Emit: c.emit})
	client := localClient()
	body := otlpBody(claudeRes, "", claudeRec("tool_result", kv{"tool_name": "Bash", "tool_use_id": "toolu_1", "success": "true"}),
		claudeRec("tool_result", kv{"tool_name": "Read", "tool_use_id": "toolu_2", "success": "true"}))
	if code, msg := post(t, client, base+"/v1/logs", "application/json", body); code != http.StatusOK {
		t.Fatalf("status %d %s", code, msg)
	}
	client.CloseIdleConnections()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if c.len() != 2 {
		t.Fatalf("%d events", c.len())
	}
	for _, ev := range c.evs {
		uid, known := Peer(ev)
		switch runtime.GOOS {
		case "linux":
			if !known || uid != strconv.Itoa(os.Getuid()) {
				t.Errorf("linux: peer %q known=%v, want %d", uid, known, os.Getuid())
			}
		default:
			if known {
				t.Errorf("%s: peer %q reported, no lookup exists here", runtime.GOOS, uid)
			}
		}
		// The mark never reaches the wire, whatever the platform.
		if b, _ := json.Marshal(ev); strings.Contains(string(b), "otel_peer") {
			t.Errorf("peer serialized: %s", b)
		}
	}
	wantUnknown := uint64(0)
	if runtime.GOOS != "linux" {
		wantUnknown = 1
	}
	eq(t, "PeerUnknown", r.Stats().PeerUnknown, wantUnknown)
}

// runReceiver serves r (configured by the caller) on a free loopback port.
func runReceiver(t *testing.T, r *Receiver) (base string, stop func() error) {
	t.Helper()
	r.opts.Addr = "127.0.0.1:0"
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	select {
	case <-r.Ready():
	case err := <-done:
		cancel()
		t.Fatalf("Run returned early: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("receiver did not start")
	}
	var once sync.Once
	var runErr error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case runErr = <-done:
			case <-time.After(10 * time.Second):
				t.Error("Run did not return after cancel")
			}
		})
		return runErr
	}
	t.Cleanup(func() { _ = stop() })
	return "http://" + r.Addr(), stop
}

func TestReceiverUnknownSender(t *testing.T) {
	// A failed lookup leaves the records unmarked and is counted.
	var c collector
	r := New(Options{Emit: c.emit})
	looked := 0
	r.peerOf = func(netip.AddrPort, netip.AddrPort) (uint32, bool) { looked++; return 0, false }
	base, stop := runReceiver(t, r)
	client := localClient()
	if code, msg := post(t, client, base+"/v1/logs", "application/json", hookRunBody); code != http.StatusOK {
		t.Fatalf("status %d %s", code, msg)
	}
	// Requests without events (metrics, an empty batch) do not look up.
	post(t, client, base+"/v1/metrics", "application/json", []byte("{}"))
	post(t, client, base+"/v1/logs", "application/json", []byte(`{"resourceLogs":[]}`))
	client.CloseIdleConnections()
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if c.len() != 1 {
		t.Fatalf("%d events", c.len())
	}
	if uid, known := Peer(c.evs[0]); known {
		t.Errorf("unknown sender marked as %q", uid)
	}
	eq(t, "PeerUnknown", r.Stats().PeerUnknown, uint64(1))
	eq(t, "lookups", looked, 1)

	// The handler called without a TCP listener (a caller's own server, a
	// test) knows no sender either.
	var d collector
	h := New(Options{Emit: d.emit})
	h.peerOf = func(netip.AddrPort, netip.AddrPort) (uint32, bool) { return 1234, true }
	if w := do(h, http.MethodPost, "/v1/logs", hookRunBody); w.Code != http.StatusOK {
		t.Fatalf("handler: %d", w.Code)
	}
	if d.len() != 1 {
		t.Fatalf("%d events", d.len())
	}
	if uid, known := Peer(d.evs[0]); known {
		t.Errorf("handler without a listener marked %q", uid)
	}
}

func TestPeerMarkHelpers(t *testing.T) {
	if _, known := Peer(nil); known {
		t.Error("nil event")
	}
	ev := &event.Event{}
	if _, known := Peer(ev); known {
		t.Error("unmarked event")
	}
	SetPeer(ev, "")
	if _, known := Peer(ev); known || ev.Feat != nil {
		t.Error("empty uid marked")
	}
	SetPeer(ev, "1000")
	if uid, known := Peer(ev); !known || uid != "1000" {
		t.Errorf("Peer = %q %v", uid, known)
	}
	// A value of another type under the key (no code sets one) is not a
	// sender.
	ev.Feat[peerKey] = 1000
	if _, known := Peer(ev); known {
		t.Error("non-string mark read as a sender")
	}
	// The key stays out of what rules see (features.Fields leaves keys
	// with this prefix out).
	if peerKey[:len("features.")] != "features." {
		t.Errorf("peer key %q is in the rules' field view", peerKey)
	}
}
