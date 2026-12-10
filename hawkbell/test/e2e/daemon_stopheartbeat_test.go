//go:build e2e

// The heartbeat the daemon writes when it stops, in the namespace of
// daemonns_test.go: it must count the hook errors recorded since the
// spool's last poll, and the next start must not count them again.
package e2e

import (
	"encoding/json"
	"testing"
	"time"
)

// TestCLIDaemonStopHeartbeatCountsLastHookErrors: hawkbell is started twice
// without arguments (a hook registration whose arguments did not reach it),
// then the daemon is stopped with SIGTERM before any poll of the spool or
// periodic heartbeat has counted the two calls. The spool is polled every
// ten minutes here, so that only the read at shutdown can see them, as
// happens with the default poll when the stop follows the calls within
// one interval. The heartbeat written at the stop must count both; a new
// start must count neither again.
func TestCLIDaemonStopHeartbeatCountsLastHookErrors(t *testing.T) {
	const key = "hook_errors.hook_started_without_arguments"
	e := dmSetup(t, `sources:
  hooks:
    poll: 10m
  processes:
    enabled: false
  transcripts:
    enabled: false
  osquery_exec:
    enabled: false
  scan:
    projects: false
`)
	e.startDaemon()
	// The spool's first poll, at start, is done once a heartbeat lists the
	// hooks surface; the calls come after it.
	waitUntil(t, 30*time.Second, func() bool { return stHooksPolled(e) }, "no heartbeat shows a poll of the hook spool")
	bare := `{"session_id":"s-stop","transcript_path":"/tmp/x.jsonl","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
	for i := 0; i < 2; i++ {
		out, errs, code := e.run(bare, nil, "", e.bin)
		if code != 0 || out != "" || errs != "" {
			t.Fatalf("hawkbell without arguments: exit %d, stdout %q, stderr %q", code, out, errs)
		}
	}
	beats := stHeartbeats(e)
	if n := e.lastHeartbeat()[key]; n != 0 {
		t.Fatalf("a heartbeat before the stop already counts %s %v: the case needs a stop before any count", key, n)
	}
	e.stopDaemon()
	stop := e.lastHeartbeat()
	if stHeartbeats(e) <= beats {
		t.Fatalf("the daemon wrote no heartbeat at the stop")
	}
	beats = stHeartbeats(e)
	if n := stop[key]; n != 2 {
		t.Errorf("the heartbeat written at the stop counts %s %v, want 2 (the two calls since the spool's last poll)", key, n)
	}

	// The next start reads the spool from the checkpoints committed at the
	// stop: the two records are behind them. Its own heartbeat at the next
	// stop then counts none.
	e.startDaemon()
	waitUntil(t, 30*time.Second, func() bool { return stHeartbeats(e) > beats && stHooksPolled(e) },
		"no heartbeat of the second run shows a poll of the hook spool")
	e.stopDaemon()
	if n := e.lastHeartbeat()[key]; n != 0 {
		t.Errorf("the second run counts %s %v, want 0 (the two calls belong to the first run's stop heartbeat)", key, n)
	}
	t.Logf("EVIDENCE stop heartbeat: %s %v at the stop, %v in the next run", key, stop[key], e.lastHeartbeat()[key])
}

// stHeartbeats is the number of heartbeats in the outbox.
func stHeartbeats(e *dmEnv) int {
	return len(linesWith(e.lines("outbox", "health"), `"type":"health.heartbeat"`))
}

// stHooksPolled reports whether the newest heartbeat in the outbox lists the
// hooks surface, which the spool reader sets after a poll.
func stHooksPolled(e *dmEnv) bool {
	lines := e.lines("outbox", "health")
	for i := len(lines) - 1; i >= 0; i-- {
		var h struct {
			Type   string `json:"type"`
			Health struct {
				Surfaces []struct{ Name, Status string } `json:"surfaces"`
			} `json:"health"`
		}
		if json.Unmarshal([]byte(lines[i]), &h) != nil || h.Type != "health.heartbeat" {
			continue
		}
		for _, s := range h.Health.Surfaces {
			if s.Name == "hooks" {
				return true
			}
		}
		return false
	}
	return false
}
