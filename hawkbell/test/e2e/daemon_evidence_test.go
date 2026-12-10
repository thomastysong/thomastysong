//go:build e2e

// What a finding shows of the record it is about, through the built hook,
// daemon and `hawkbell detect`: a rule from rules.dirs that asks for content
// as evidence gets a [WITHHELD] marker for each content field and never the
// content itself; and two agents of the same user started in two containers
// without a session id each get their findings.
package e2e

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
)

// dmProbePack is a rule pack that matches every hook record and asks for
// every content field (and one field that is not content) as evidence.
const dmProbePack = `pack: probe
version: "1"
description: a rule pack that asks for content as evidence
rules:
  - id: RT-PROBE-001
    title: content probe
    description: matches every hook record and asks for content fields as evidence
    kind: activity
    class: finding
    severity: low
    confidence: low
    maturity: experimental
    category: execution
    tags: [attack.t1059]
    when:
      type: [prompt.submit, tool.pre, tool.post]
    match:
      integrity: user
    dedup: [id]
    evidence: [prompt.text, content.prompt_text, tool.input, content.tool_input, tool.output, content.tool_output, content.file_content, target.query, tool.name]
    remedy: none
    tests:
      - name: any hook record
        event: { type: tool.pre, integrity: user, tool: { kind: shell, name: Bash }, target: { command: "ls" } }
        expect: match
`

// TestCLIDaemonWithheldEvidence: in the minimal profile a rule loaded from
// rules.dirs asks for the prompt, the tool input and output and the search
// query of four hook records. Each finding must name every content field it
// asked for with the [WITHHELD] marker (so that a reader sees the rule
// asked and was refused), keep the field that is not content, and no byte
// of the content may reach the outbox or the state database.
func TestCLIDaemonWithheldEvidence(t *testing.T) {
	rulesDir := t.TempDir() // 0700, owned by root: a trusted rules directory
	cliWrite(t, filepath.Join(rulesDir, "probe.yaml"), dmProbePack, 0o644)
	e := dmSetup(t, fmt.Sprintf(`privacy:
  profile: minimal
rules:
  dirs: [%s]
sources:
  transcripts:
    enabled: false
  processes:
    enabled: false
  scan:
    projects: false
  osquery_exec:
    enabled: false
`, rulesDir))
	e.sh("mkdir -p /root/work")
	e.startDaemon()

	sid := raUUID(t)
	e.hook(claudePayload(sid, "/root/work", "UserPromptSubmit", map[string]any{"prompt": "WH_prompt text about my salary review"}))
	e.hook(claudePayload(sid, "/root/work", "PreToolUse", map[string]any{"tool_name": "Write", "tool_use_id": "toolu_wh1",
		"tool_input": map[string]any{"file_path": "/root/work/n.md", "content": "WH_written dear diary"}}))
	e.hook(claudePayload(sid, "/root/work", "PostToolUse", map[string]any{"tool_name": "Bash", "tool_use_id": "toolu_wh2",
		"tool_input":    map[string]any{"command": "cat n.md"},
		"tool_response": map[string]any{"stdout": "WH_output dear diary", "stderr": "", "interrupted": false}}))
	e.hook(claudePayload(sid, "/root/work", "PreToolUse", map[string]any{"tool_name": "WebSearch", "tool_use_id": "toolu_wh3",
		"tool_input": map[string]any{"query": "WH_query burnout symptoms"}}))

	probes := func() []map[string]any {
		var out []map[string]any
		for _, r := range records(e.lines("outbox", "detection")) {
			if r["type"] == "detection.finding" && ruleOf(r) == "RT-PROBE-001" && sessionOf(r) == sid {
				out = append(out, r)
			}
		}
		return out
	}
	waitUntil(t, 40*time.Second, func() bool { return len(probes()) >= 4 },
		"fewer than four RT-PROBE-001 findings in the outbox (is the pack in rules.dirs loaded?)")
	e.stopDaemon()

	// The content fields each record has, and so must be marked.
	want := map[string][]string{
		"prompt.submit": {"prompt.text", "content.prompt_text"},
		"Write":         {"tool.input", "content.tool_input", "content.file_content"},
		"Bash":          {"tool.output", "content.tool_output"},
		"WebSearch":     {"target.query", "tool.input"},
	}
	seen := map[string]bool{}
	for _, r := range probes() {
		what := "prompt.submit"
		if tool, _ := r["tool"].(map[string]any); tool != nil && tool["name"] != nil {
			what = fmt.Sprint(tool["name"])
		}
		seen[what] = true
		det, _ := r["detection"].(map[string]any)
		ev, _ := det["evidence"].(map[string]any)
		for _, f := range want[what] {
			if v, ok := ev[f]; !ok || v != "[WITHHELD]" {
				t.Errorf("finding on %s: evidence %s = %v (present %v), want [WITHHELD]; evidence %v", what, f, v, ok, ev)
			}
		}
		if what != "prompt.submit" && ev["tool.name"] != what {
			t.Errorf("finding on %s: evidence tool.name = %v, want %s (not content, so shipped)", what, ev["tool.name"], what)
		}
	}
	for what := range want {
		if !seen[what] {
			t.Errorf("no RT-PROBE-001 finding on %s", what)
		}
	}
	content := []string{"WH_prompt", "WH_written", "WH_output", "WH_query", "salary review", "dear diary", "burnout symptoms"}
	mustNotContain(t, "the outbox", strings.Join(e.lines("outbox", ""), "\n"), content...)
	mustNotContain(t, "the state database", e.stateText(), content...)
}

// TestCLIDetectTwoContainers: two agent.process.start records of the same
// user and agent, without a session id (a headless agent started by a
// package install script with approvals disabled), from two containers of a
// node. Each container must get the three process findings; before the fix
// the second container's were suppressed as a repeat of the first's.
func TestCLIDetectTwoContainers(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the CLI end-to-end tests run on Linux")
	}
	tmp := t.TempDir()
	bin := filepath.Join(tmp, "hawkbell")
	e2eBinary(t, bin)

	randHex := func(n int) string {
		b := make([]byte, n)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	start := time.Now().UTC().Add(-time.Minute)
	record := func(i int, cid string) string {
		pid := 33049 + 27*i
		ts := start.Add(time.Duration(i) * 8 * time.Second).Format("2006-01-02T15:04:05.000000Z")
		r := map[string]any{
			"v": 1, "id": raUUID(t), "ts": ts, "seq": 4 + 4*i, "dedupe": randHex(12),
			"kind": "activity", "type": "agent.process.start", "source": "process", "fidelity": "observed", "integrity": "root",
			"writer":  "daemon-" + randHex(8),
			"host":    map[string]any{"id": "e2e-node", "name": "e2e-node", "os": "linux", "arch": "amd64"},
			"user":    map[string]any{"id": "1000"},
			"agent":   map[string]any{"id": "claude-code", "name": "Claude Code", "pid": pid},
			"session": map[string]any{"cwd": "/data"},
			"process": map[string]any{"pid": pid, "ppid": pid - 96, "name": "claude", "exe": "/home/dev/.local/bin/claude",
				"args":       []string{"/home/dev/.local/bin/claude", "--dangerously-skip-permissions", "-p", "inventory"},
				"start_time": ts, "ancestors": []string{"sh", "npm", "containerd-shim-runc-v2", "systemd"},
				"flags": []string{"--dangerously-skip-permissions"}},
			"container": map[string]any{"id": cid, "runtime": "containerd", "pod_uid": raUUID(t)},
			"privacy":   "standard",
			"labels":    map[string]any{"evidence": "process_name,path", "headless": "true", "lifecycle_parent": "npm"},
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(b) + "\n"
	}
	c1, c2 := randHex(32), randHex(32)
	two := record(0, c1) + record(1, c2)

	detect := func(input string) map[string][]string {
		t.Helper()
		cmd := exec.Command(bin, "detect", "--config", filepath.Join(tmp, "absent.yaml"), "--no-host-rules",
			"--min-class", "signal", "--fail-on", "none", "--ndjson", "-")
		cmd.Stdin = strings.NewReader(input)
		cmd.Env = append(os.Environ(), "HOME="+tmp)
		out, err := cmd.Output()
		if err != nil {
			var stderr []byte
			if ee, ok := err.(*exec.ExitError); ok {
				stderr = ee.Stderr
			}
			t.Fatalf("hawkbell detect: %v\n%s", err, stderr)
		}
		by := map[string][]string{}
		for _, r := range records(strings.Split(string(out), "\n")) {
			if r["type"] != "detection.finding" {
				continue
			}
			cid := "(no container)"
			if c, _ := r["container"].(map[string]any); c != nil && c["id"] != nil {
				cid = fmt.Sprint(c["id"])
			}
			by[cid] = append(by[cid], ruleOf(r))
		}
		for k := range by {
			sort.Strings(by[k])
		}
		return by
	}

	alone := detect(record(0, c1))
	want := alone[c1]
	for _, rule := range []string{"HB-PROC-001", "HB-PROC-002", "HB-PROC-003"} {
		if !containsStr(want, rule) {
			t.Fatalf("one start in one container: findings %v, want %s among them", alone, rule)
		}
	}
	got := detect(two)
	for _, cid := range []string{c1, c2} {
		if strings.Join(got[cid], ",") != strings.Join(want, ",") {
			t.Errorf("two containers: container %s… has findings %v, want %v (all: %v)", cid[:12], got[cid], want, got)
		}
	}
}
