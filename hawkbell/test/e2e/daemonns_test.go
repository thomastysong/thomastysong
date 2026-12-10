//go:build e2e

// Daemon tests in a private namespace: the CLI suite's tests that need the
// root daemon to see a machine the test controls. They reuse the real-agent
// namespace (raStartNS: private mount, PID and network namespaces, /root
// and /home empty, /etc an overlay), so the daemon reads only the homes,
// session logs and processes the test makes, and nothing of the host's.
// Every process runs as root with HOME=/root inside the namespace; the data
// directory and the configuration are in t.TempDir(), visible on both
// sides. They need Linux, root, unshare, nsenter and overlayfs and skip
// otherwise. HAWKBELL_E2E_BIN runs them against a binary built elsewhere
// (for example a release, to see a test fail on a defect it pins) instead
// of building one from this tree.
//
//	go test -tags e2e ./test/e2e -run CLIDaemon -v
package e2e

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

type dmEnv struct {
	t    *testing.T
	tmp  string
	bin  string
	data string
	cfg  string
	ns   *raNS
	env  []string

	daemon *dmDaemon
}

// dmDaemon is one `hawkbell run` inside the namespace.
type dmDaemon struct {
	cmd    *exec.Cmd
	log    *bytes.Buffer
	pid    int // the daemon's pid as the host sees it
	exited chan error
	done   bool
}

// dmRequire skips unless the namespace can be made here.
func dmRequire(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for a private mount, PID and network namespace")
	}
	for _, tool := range []string{"unshare", "nsenter"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not found", tool)
		}
	}
	if fs, _ := os.ReadFile("/proc/filesystems"); !bytes.Contains(fs, []byte("overlay")) {
		t.Skip("no overlayfs")
	}
}

// dmSetup builds the binary, writes the configuration (data_dir is
// prepended) and starts the namespace.
func dmSetup(t *testing.T, cfg string) *dmEnv {
	t.Helper()
	dmRequire(t)
	tmp := t.TempDir()
	if strings.HasPrefix(tmp, "/root/") || strings.HasPrefix(tmp, "/home/") {
		t.Skipf("the temporary directory %s is hidden inside the namespace (/root and /home are masked)", tmp)
	}
	e := &dmEnv{t: t, tmp: tmp, bin: filepath.Join(tmp, "bin", "hawkbell"), data: filepath.Join(tmp, "data"),
		cfg: filepath.Join(tmp, "etc", "hawkbell.yaml")}
	e2eBinary(t, e.bin)
	for _, d := range []string{filepath.Dir(e.bin), tmp} {
		os.Chmod(d, 0o755)
	}
	e.writeConfig(cfg)
	e.ns = raStartNS(t, tmp, e.cfg)
	e.env = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "HOME=/root", "LANG=C.UTF-8"}
	t.Cleanup(func() {
		if e.daemon != nil && !e.daemon.done && t.Failed() {
			t.Logf("daemon log:\n%s", cliClip(e.daemon.log.String(), 12000))
		}
	})
	return e
}

// e2eBinary puts the hawkbell binary at path: built from this tree, or a
// copy of HAWKBELL_E2E_BIN when that is set.
func e2eBinary(t *testing.T, path string) {
	t.Helper()
	if prebuilt := os.Getenv("HAWKBELL_E2E_BIN"); prebuilt != "" {
		b, err := os.ReadFile(prebuilt)
		if err != nil {
			t.Fatalf("HAWKBELL_E2E_BIN: %v", err)
		}
		cliWrite(t, path, string(b), 0o755)
		return
	}
	args := []string{"build", "-trimpath", "-o", path}
	if tags := os.Getenv("HAWKBELL_E2E_BUILD_TAGS"); tags != "" {
		args = append(args, "-tags", tags)
	}
	build := exec.Command("go", append(args, "./cmd/hawkbell")...)
	build.Dir = cliRepoRoot(t)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
}

func (e *dmEnv) writeConfig(body string) {
	e.t.Helper()
	cliWrite(e.t, e.cfg, fmt.Sprintf("data_dir: %s\nheartbeat: 10s\n", e.data)+body, 0o644)
}

// run runs argv in the namespace to completion.
func (e *dmEnv) run(stdin string, extraEnv []string, dir string, argv ...string) (string, string, int) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := e.ns.cmd(ctx, dir, append(append([]string(nil), e.env...), extraEnv...), argv...)
	cmd.Stdin = strings.NewReader(stdin)
	var o, eb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &eb
	err := cmd.Run()
	if ee, ok := err.(*exec.ExitError); ok {
		return o.String(), eb.String(), ee.ExitCode()
	}
	if err != nil {
		e.t.Fatalf("%v: %v", argv, err)
	}
	return o.String(), eb.String(), 0
}

// sh runs a shell script in the namespace and fails the test on an error.
func (e *dmEnv) sh(script string) string {
	e.t.Helper()
	out, errs, code := e.run("", nil, "", "/bin/sh", "-ec", script)
	if code != 0 {
		e.t.Fatalf("sh: exit %d\n%s\n%s\n%s", code, script, out, errs)
	}
	return out
}

// hook calls `hawkbell hook --agent claude-code` in the namespace the way
// Claude Code does: one payload on stdin, exit 0 and nothing on stderr.
func (e *dmEnv) hook(payload map[string]any, extraEnv ...string) string {
	e.t.Helper()
	b, _ := json.Marshal(payload)
	out, errs, code := e.run(string(b), extraEnv, "", e.bin, "hook", "--agent", "claude-code", "--config", e.cfg)
	if code != 0 || errs != "" {
		e.t.Fatalf("hook %v: exit %d, stderr %q", payload["hook_event_name"], code, errs)
	}
	return out
}

// claudePayload is a Claude Code hook payload of session sid; cwd "" leaves
// the field out (a payload that names no directory).
func claudePayload(sid, cwd, event string, extra map[string]any) map[string]any {
	p := map[string]any{
		"session_id":      sid,
		"transcript_path": "/root/.claude/projects/-root/" + sid + ".jsonl",
		"permission_mode": "default",
		"hook_event_name": event,
	}
	if cwd != "" {
		p["cwd"] = cwd
	}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

// startDaemon starts `hawkbell run` and waits for its state database and
// root's spool directory.
func (e *dmEnv) startDaemon() *dmDaemon {
	e.t.Helper()
	d := &dmDaemon{log: &bytes.Buffer{}, exited: make(chan error, 1)}
	d.cmd = e.ns.cmd(context.Background(), "", e.env, e.bin, "run", "--config", e.cfg, "--log-level", "debug")
	d.cmd.Stdout, d.cmd.Stderr = d.log, d.log
	if err := d.cmd.Start(); err != nil {
		e.t.Fatal(err)
	}
	go func() { d.exited <- d.cmd.Wait() }()
	e.daemon = d
	// nsenter forks the process that joins the PID namespace and runs the
	// daemon: its child.
	waitUntil(e.t, 10*time.Second, func() bool {
		if s := raChildOf(d.cmd.Process.Pid); s != "" {
			d.pid, _ = strconv.Atoi(s)
		}
		return d.pid > 0
	}, "the daemon process did not start")
	waitUntil(e.t, 30*time.Second, func() bool {
		_, e1 := os.Stat(filepath.Join(e.data, "state.db"))
		_, e2 := os.Stat(filepath.Join(e.data, "spool", "0"))
		return e1 == nil && e2 == nil
	}, "the daemon did not create its state database and root's spool")
	return d
}

// stopDaemon stops the daemon with SIGTERM (it processes what is queued,
// writes a last heartbeat and exits 0).
func (e *dmEnv) stopDaemon() {
	e.t.Helper()
	d := e.daemon
	if d == nil || d.done {
		return
	}
	syscall.Kill(d.pid, syscall.SIGTERM)
	select {
	case err := <-d.exited:
		d.done = true
		if err != nil {
			e.t.Fatalf("daemon exit after SIGTERM: %v\n%s", err, cliClip(d.log.String(), 8000))
		}
	case <-time.After(40 * time.Second):
		e.t.Fatalf("daemon did not stop within 40 s of SIGTERM\n%s", cliClip(d.log.String(), 8000))
	}
}

// killDaemon kills the daemon with SIGKILL: no flush, no last heartbeat.
func (e *dmEnv) killDaemon() {
	e.t.Helper()
	d := e.daemon
	if d == nil || d.done {
		return
	}
	syscall.Kill(d.pid, syscall.SIGKILL)
	select {
	case <-d.exited:
		d.done = true
	case <-time.After(20 * time.Second):
		e.t.Fatal("daemon did not die within 20 s of SIGKILL")
	}
}

// lines returns every line of the stream's segments under data/<sub>
// (outbox, local) or of every account's spool (sub "spool", stream "").
func (e *dmEnv) lines(sub, stream string) []string {
	e.t.Helper()
	if sub == "spool" {
		var out []string
		dirs, _ := filepath.Glob(filepath.Join(e.data, "spool", "*"))
		for _, d := range dirs {
			for _, s := range []string{"activity", "detection"} {
				out = append(out, segmentLines(e.t, d, s)...)
			}
		}
		return out
	}
	if stream != "" {
		return segmentLines(e.t, filepath.Join(e.data, sub), stream)
	}
	var out []string
	for _, s := range []string{"activity", "detection", "summary", "health", "inventory", "posture"} {
		out = append(out, segmentLines(e.t, filepath.Join(e.data, sub), s)...)
	}
	return out
}

// records decodes lines into maps, skipping what is not JSON.
func records(lines []string) []map[string]any {
	var out []map[string]any
	for _, l := range lines {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

// sessionOf returns a record's session.id.
func sessionOf(r map[string]any) string {
	s, _ := r["session"].(map[string]any)
	id, _ := s["id"].(string)
	return id
}

// ruleOf returns a finding's rule id.
func ruleOf(r map[string]any) string {
	d, _ := r["detection"].(map[string]any)
	id, _ := d["rule_id"].(string)
	return id
}

// findingsOf lists the rule ids of the findings of session sid in the
// outbox.
func (e *dmEnv) findingsOf(sid string) []string {
	var out []string
	for _, r := range records(linesWith(e.lines("outbox", "detection"), sid)) {
		if r["type"] == "detection.finding" && sessionOf(r) == sid {
			out = append(out, ruleOf(r))
		}
	}
	sort.Strings(out)
	return out
}

// stateText dumps every row of every table of the state database as one
// line of text per row, and appends the raw bytes of the database and its
// write-ahead log, so that a value is found wherever it is stored.
func (e *dmEnv) stateText() string {
	e.t.Helper()
	var b strings.Builder
	db, err := sql.Open("sqlite", "file:"+filepath.Join(e.data, "state.db")+"?mode=ro")
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		e.t.Fatalf("state database: %v", err)
	}
	var tables []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	for _, tbl := range tables {
		r, err := db.Query(`SELECT * FROM "` + tbl + `"`)
		if err != nil {
			e.t.Fatalf("state table %s: %v", tbl, err)
		}
		cols, _ := r.Columns()
		for r.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			r.Scan(ptrs...)
			fmt.Fprintf(&b, "%s:", tbl)
			for i, v := range vals {
				if bs, ok := v.([]byte); ok {
					v = string(bs)
				}
				fmt.Fprintf(&b, " %s=%v", cols[i], v)
			}
			b.WriteByte('\n')
		}
		r.Close()
	}
	for _, suf := range []string{"", "-wal"} {
		raw, _ := os.ReadFile(filepath.Join(e.data, "state.db"+suf))
		b.Write(raw)
	}
	return b.String()
}

// stateDetections returns the event ids of the state database's
// detections rows with rule id rule.
func (e *dmEnv) stateDetections(rule string) map[string]bool {
	e.t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(e.data, "state.db")+"?mode=ro")
	if err != nil {
		e.t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT event_id FROM detections WHERE rule_id = ?`, rule)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		rows.Scan(&id)
		out[id] = true
	}
	return out
}

// lastHeartbeat returns the counters of the newest heartbeat in the outbox.
func (e *dmEnv) lastHeartbeat() map[string]float64 {
	var last map[string]float64
	for _, l := range e.lines("outbox", "health") {
		var h struct {
			Type   string `json:"type"`
			Health struct {
				Counters map[string]float64 `json:"counters"`
			} `json:"health"`
		}
		if json.Unmarshal([]byte(l), &h) == nil && h.Health.Counters != nil {
			last = h.Health.Counters
		}
	}
	return last
}

// mustNotContain fails the test for every needle found in hay, naming
// where and quoting the context.
func mustNotContain(t *testing.T, where, hay string, needles ...string) {
	t.Helper()
	for _, n := range needles {
		if i := strings.Index(hay, n); i >= 0 {
			lo, hi := max(0, i-200), min(len(hay), i+len(n)+200)
			t.Errorf("%s holds %q: ...%s...", where, n, strings.ToValidUTF8(hay[lo:hi], "?"))
		}
	}
}
