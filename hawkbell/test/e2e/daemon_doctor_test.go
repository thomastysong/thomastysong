//go:build e2e

// `hawkbell doctor` against a real daemon heartbeat: the hook supervisor's
// failures (a hook registration that starts hawkbell without arguments)
// and the OTLP receiver's state (a protobuf export it refuses), in the
// text and the JSON report. In the namespace of daemonns_test.go.
package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestCLIDaemonDoctorHookErrorsAndOTLP(t *testing.T) {
	const otlpAddr = "127.0.0.1:4319"
	e := dmSetup(t, `guard:
  mode: "off"
sources:
  hooks:
    poll: 100ms
  processes:
    enabled: false
  transcripts:
    enabled: false
  otlp:
    enabled: true
    addr: `+otlpAddr+`
  osquery_exec:
    enabled: false
  scan:
    projects: false
`)
	e.startDaemon()
	// Wait for the receiver with a bare connection: a request would count.
	waitUntil(t, 20*time.Second, func() bool { return nsDial(e.ns.pid, otlpAddr) == nil },
		"the OTLP receiver does not listen on "+otlpAddr)

	// 1. hawkbell started without arguments, as an agent release that drops
	// the registered hook command's arguments would start it: it must stay
	// silent and exit 0, and count the call.
	bare := `{"session_id":"s-bare","transcript_path":"/tmp/x.jsonl","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
	for i := 0; i < 2; i++ {
		out, errs, code := e.run(bare, nil, "", e.bin)
		if code != 0 || out != "" || errs != "" {
			t.Fatalf("hawkbell without arguments: exit %d, stdout %q, stderr %q", code, out, errs)
		}
	}

	// 2. One OTLP/HTTP JSON export the receiver takes and one protobuf
	// export it refuses.
	export := fmt.Sprintf(`{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"claude-code"}}]},"scopeLogs":[{"scope":{"name":"com.anthropic.claude_code.events"},"logRecords":[{"timeUnixNano":"%d","body":{"stringValue":"claude_code.tool_result"},"attributes":[{"key":"event.name","value":{"stringValue":"tool_result"}},{"key":"session.id","value":{"stringValue":"s-doctor-e2e"}},{"key":"tool_name","value":{"stringValue":"Bash"}},{"key":"tool_use_id","value":{"stringValue":"tu-1"}},{"key":"success","value":{"stringValue":"true"}}]}]}]}]}`,
		time.Now().UnixNano())
	post := func(contentType, body string) string {
		out, errs, code := e.run("", nil, "", "curl", "-s", "--noproxy", "*", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST",
			"-H", "Content-Type: "+contentType, "--data-binary", body, "http://"+otlpAddr+"/v1/logs")
		if code != 0 {
			t.Fatalf("curl: exit %d %s", code, errs)
		}
		return out
	}
	if got := post("application/json", export); got != "200" {
		t.Errorf("JSON export: HTTP %s, want 200", got)
	}
	if got := post("application/x-protobuf", "x"); got != "415" {
		t.Errorf("protobuf export: HTTP %s, want 415", got)
	}

	// 3. A periodic heartbeat counts both; the last one (written at
	// SIGTERM) keeps the counts, and doctor reads them from the state
	// database after the daemon stopped.
	waitUntil(t, 30*time.Second, func() bool {
		hb := e.lastHeartbeat()
		return hb["hook_errors.hook_started_without_arguments"] == 2 && hb["otlp.requests"] == 1
	}, "no heartbeat counts the two hook calls without arguments and the OTLP exports")
	e.stopDaemon()
	out, errs, code := e.run("", nil, "", e.bin, "doctor", "--config", e.cfg, "--json")
	var doc struct {
		Daemon struct {
			HookErrors map[string]float64 `json:"hook_errors"`
			OTLP       map[string]any     `json:"otlp"`
		} `json:"daemon"`
		Checks []struct{ ID, Status, Summary string } `json:"checks"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("doctor --json: exit %d %v\n%s\n%s", code, err, cliClip(out, 3000), errs)
	}
	if n := doc.Daemon.HookErrors["hook_started_without_arguments"]; n != 2 {
		t.Errorf("doctor --json daemon.hook_errors = %v, want hook_started_without_arguments 2", doc.Daemon.HookErrors)
	}
	o := doc.Daemon.OTLP
	if o["requests"] != float64(1) || o["errors"] != float64(1) || o["events"] != float64(1) ||
		o["reason"] != "otel.protobuf_rejected" || o["status"] != "degraded" {
		t.Errorf("doctor --json daemon.otlp = %v, want 1 request taken, 1 refused (errors 1), 1 event, degraded (otel.protobuf_rejected)", o)
	}
	status := map[string]string{}
	for _, c := range doc.Checks {
		status[c.ID] = c.Status
	}
	if status["hook_errors"] != "warn" || status["otlp"] != "warn" {
		t.Errorf("doctor --json checks: hook_errors %q, otlp %q, want warn and warn", status["hook_errors"], status["otlp"])
	}
	text, _, _ := e.run("", nil, "", e.bin, "doctor", "--config", e.cfg)
	for _, want := range []string{"without arguments: re-run hawkbell hooks install", "otel.protobuf_rejected", "pin the http/json protocol"} {
		if !strings.Contains(text, want) {
			t.Errorf("doctor does not say %q:\n%s", want, cliClip(text, 4000))
		}
	}
}
