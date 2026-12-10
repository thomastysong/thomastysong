//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestFluentBitExtremeTimestamps: hook records whose time the account that
// writes its own spool can choose (year 1, year 9999, 2099, 1970, an
// offset, none) go through the daemon and then through the shipped inputs
// fragment of the real Fluent Bit image. Fluent Bit takes the record's ts
// as event time and cannot pack a time before 1970 or past its range: such
// a line used to be dropped by the tail input, findings included. The
// daemon must store a time out of range as the arrival time, keep the
// claim in labels.ts_claimed, and every outbox line must then arrive,
// tagged by stream, with no parse error and no packing error in Fluent
// Bit's log. Needs Linux (the daemon) and the Fluent Bit gate.
func TestFluentBitExtremeTimestamps(t *testing.T) {
	requireFluentBit(t)
	if runtime.GOOS != "linux" {
		t.Skip("the daemon runs on Linux in this test")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "bin", "hawkbell")
	e2eBinary(t, bin)
	data := filepath.Join(tmp, "data")
	cfg := filepath.Join(tmp, "hawkbell.yaml")
	cliWrite(t, cfg, fmt.Sprintf(`data_dir: %s
heartbeat: 10s
privacy:
  profile: full
sources:
  scan:
    enabled: false
  osquery_exec:
    enabled: false
  processes:
    enabled: false
  transcripts:
    enabled: false
`, data), 0o644)
	// The spool of this account, as the daemon lays it out.
	spool := filepath.Join(data, "spool", strconv.Itoa(os.Getuid()))
	if err := os.MkdirAll(spool, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chmod(filepath.Join(data, "spool"), 0o711)
	var env []string
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); k != "HOME" && k != "HAWKBELL_SPOOL" && k != "HAWKBELL_HOST_ID" {
			env = append(env, kv)
		}
	}
	env = append(env, "HOME="+filepath.Join(tmp, "home"))
	var dlog bytes.Buffer
	d := exec.Command(bin, "run", "--config", cfg, "--log-level", "debug")
	d.Env = env
	d.Stdout, d.Stderr = &dlog, &dlog
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- d.Wait() }()
	stopped := false
	defer func() {
		if !stopped {
			d.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("daemon log:\n%s", cliClip(dlog.String(), 8000))
		}
	}()
	waitUntil(t, 20*time.Second, func() bool {
		_, err := os.Stat(filepath.Join(data, "state.db"))
		return err == nil
	}, "the daemon never created its state database")

	// One spool line per case; the case is the tool call id.
	now := time.Now().UTC()
	claimed := map[string]string{
		"plain":        "",
		"finding_now":  "",
		"finding_2099": "2099-01-01T00:00:00.000000Z",
		"finding_1970": "1970-01-01T00:00:01.000000Z",
		"finding_nots": "-",
		"ts_year1":     "0001-01-01T00:00:01.000000Z",
		"ts_year9999":  "9999-12-31T23:59:59.999999Z",
		"ts_offset":    "2026-11-27T10:00:00+05:30",
	}
	// Out of range for the pipeline: more than a minute ahead or before 1970.
	outOfRange := map[string]bool{"finding_2099": true, "ts_year1": true, "ts_year9999": true}
	var lines bytes.Buffer
	i := 0
	for c, ts := range claimed {
		i++
		cmd := "echo hello"
		if strings.HasPrefix(c, "finding_") {
			cmd = dmCurl
		}
		ev := map[string]any{
			"v": 1, "kind": "activity", "type": "tool.pre", "source": "hook", "fidelity": "observed",
			"agent":   map[string]any{"id": "claude-code"},
			"session": map[string]any{"id": fmt.Sprintf("5e55%04x-0000-4000-8000-000000000001", i), "cwd": "/home/dev/w", "permission_mode": "default"},
			"tool":    map[string]any{"name": "Bash", "kind": "shell", "use_id": c},
			"target":  map[string]any{"command": cmd},
			"labels":  map[string]any{"hook_event": "PreToolUse", "hook_mode": "observe"},
		}
		switch ts {
		case "":
			ev["ts"] = now.Format("2006-01-02T15:04:05.000000Z")
		case "-":
		default:
			ev["ts"] = ts
		}
		b, _ := json.Marshal(map[string]any{"v": 1, "event": ev, "content": map[string]any{"tool_input": map[string]any{"command": cmd, "description": c}}})
		lines.Write(append(b, '\n'))
	}
	f, err := os.OpenFile(filepath.Join(spool, "activity-"+now.Format("20060102")+".ndjson"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	f.Write(lines.Bytes())
	f.Close()

	outbox := filepath.Join(data, "outbox")
	byCase := func() map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, r := range records(segmentLines(t, outbox, "activity")) {
			tool, _ := r["tool"].(map[string]any)
			if c, _ := tool["use_id"].(string); r["type"] == "tool.pre" && c != "" {
				if _, ok := claimed[c]; ok {
					out[c] = r
				}
			}
		}
		return out
	}
	waitUntil(t, 40*time.Second, func() bool { return len(byCase()) == len(claimed) },
		"not every case reached the outbox")
	syscall.Kill(d.Process.Pid, syscall.SIGTERM)
	select {
	case err := <-exited:
		stopped = true
		if err != nil {
			t.Fatalf("daemon exit after SIGTERM: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("daemon did not stop within 30 s of SIGTERM")
	}

	// What the daemon wrote: no time Fluent Bit cannot pack, the claim kept.
	got := byCase()
	for c, want := range claimed {
		r := got[c]
		labels, _ := r["labels"].(map[string]any)
		gotClaim, _ := labels["ts_claimed"].(string)
		if outOfRange[c] && gotClaim != want {
			t.Errorf("%s: labels.ts_claimed %q, want %q", c, gotClaim, want)
		}
		if !outOfRange[c] && gotClaim != "" {
			t.Errorf("%s: labels.ts_claimed %q on a time in range", c, gotClaim)
		}
	}
	written := 0
	for _, s := range []string{"activity", "detection", "summary", "health", "inventory", "posture"} {
		for _, l := range segmentLines(t, outbox, s) {
			written++
			var r struct {
				TS string `json:"ts"`
			}
			json.Unmarshal([]byte(l), &r)
			ts, err := time.Parse(time.RFC3339Nano, r.TS)
			if err != nil || ts.Year() < 1970 || ts.After(time.Now().Add(2*time.Minute)) {
				t.Errorf("outbox %s record with ts %q (%v): %s", s, r.TS, err, cliClip(l, 300))
			}
		}
	}
	findings := len(linesWith(segmentLines(t, outbox, "detection"), "HB-EXEC-001", `"detection.finding"`))
	if findings < 4 {
		t.Errorf("%d HB-EXEC-001 findings in the outbox, want one per finding_ case (4)", findings)
	}

	// Through Fluent Bit with the shipped inputs.
	port := freePort(t)
	rcv := newReceiver()
	rcv.start(t, port)
	defer rcv.stop()
	fb := newFluentBit(t, "pipeline:\n  outputs:\n"+httpOutput("extreme_ts", "match: '*'", port), false)
	fb.outbox = outbox
	fb.start()
	defer fb.kill(true)
	waitFor(t, 60*time.Second, func() bool { return rcv.total() >= written }, func() string {
		return fmt.Sprintf("%d of %d outbox lines delivered\n%s", rcv.total(), written, fb.logs())
	})
	time.Sleep(3 * time.Second) // anything more than the outbox holds would arrive now
	if n := rcv.total(); n != written {
		t.Errorf("Fluent Bit delivered %d records, the outbox holds %d", n, written)
	}
	rcv.mu.Lock()
	defer rcv.mu.Unlock()
	for id, tag := range rcv.tags {
		if strings.HasPrefix(id, "parse_error:") || tag == "hawkbell.parse_error" {
			t.Errorf("a line reached hawkbell.parse_error: %s", cliClip(id, 300))
		}
	}
	if bad := fb.logLines("error packing event"); len(bad) > 0 {
		t.Errorf("Fluent Bit could not pack %d record(s): %s", len(bad), cliClip(strings.Join(bad, "\n"), 1500))
	}
	for c, r := range got {
		id, _ := r["id"].(string)
		ts, _ := time.Parse(time.RFC3339Nano, fmt.Sprint(r["ts"]))
		want := float64(ts.UnixMicro()) / 1e6
		if d, ok := rcv.dates[id]; !ok || d < want-0.001 || d > want+0.001 {
			t.Errorf("%s: event time %.6f (received %v), want the record's ts %s", c, d, ok, r["ts"])
		}
	}
	t.Logf("outbox lines %d, delivered %d, HB-EXEC-001 findings %d", written, len(rcv.ids), findings)
}
