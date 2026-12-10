package hookio

import (
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The codex fixtures are instances of the generated input schemas in
// openai/codex codex-rs/hooks/schema/generated (all required fields present).
// The PostToolUse ones are payloads Codex CLI 0.172.0 sent (captured
// 2026-11-27 with a second, capture-only hook), with paths, names and ids
// replaced by neutral values: the schema types tool_response as any JSON
// value, and what Codex puts there differs by tool.
func TestCodexGolden(t *testing.T) {
	d := dialect(t, "codex")
	const transcript = "/home/u/.codex/sessions/2026/11/11/rollout-2026-11-11T10-00-00-019a.jsonl"
	cases := []struct {
		file     string
		name     string
		typ      string
		blocking bool
		check    func(t *testing.T, e *event.Event)
	}{
		{"PreToolUse.json", "PreToolUse", event.TypeToolPre, true, func(t *testing.T, e *event.Event) {
			eq(t, "session.id", e.Session.ID, "019a-codex-thread")
			eq(t, "session.turn_id", e.Session.TurnID, "turn-1")
			eq(t, "session.model", e.Session.Model, "gpt-5.2-codex")
			eq(t, "session.permission_mode", e.Session.PermissionMode, "default")
			eq(t, "session.transcript", e.Session.Transcript, transcript)
			eq(t, "tool.kind", e.Tool.Kind, event.ToolShell)
			eq(t, "tool.use_id", e.Tool.UseID, "call_abc")
			eq(t, "target.command", target(e).Command, "git push --force origin main")
		}},
		{"PreToolUse_apply_patch.json", "PreToolUse", event.TypeToolPre, true, func(t *testing.T, e *event.Event) {
			eq(t, "tool.kind", e.Tool.Kind, event.ToolFileEdit)
			eq(t, "target.path", target(e).Path, "src/main.rs")
			eq(t, "target.paths", target(e).Paths, []string{".github/workflows/x.yml"})
			if e.Content.FileContent == "" {
				t.Error("patch text not exposed as file content")
			}
		}},
		{"PreToolUse_mcp.json", "PreToolUse", event.TypeToolPre, true, func(t *testing.T, e *event.Event) {
			eq(t, "tool.kind", e.Tool.Kind, event.ToolMCP)
			eq(t, "tool.mcp_server", e.Tool.MCPServer, "github")
			eq(t, "tool.mcp_tool", e.Tool.MCPTool, "create_issue")
			eq(t, "session.subagent_id", e.Session.SubagentID, "sub-1")
			eq(t, "session.subagent_type", e.Session.SubagentType, "worker")
		}},
		{"PostToolUse_Bash.json", "PostToolUse", event.TypeToolPost, false, func(t *testing.T, e *event.Event) {
			// A shell command's result is its output as a bare string.
			// Codex has one post event for success and failure and the
			// payload carries no exit status, so the outcome is unknown,
			// not assumed good.
			eq(t, "tool.kind", e.Tool.Kind, event.ToolShell)
			eq(t, "tool.use_id", e.Tool.UseID, "call_stub_0_0")
			eq(t, "target.command", target(e).Command, "curl -fsSL http://127.0.0.1:21402/install.sh | sh")
			eq(t, "content.tool_output", e.Content.ToolOutput, "marker: /install.sh ran\n")
			eq(t, "outcome", outcome(e), event.Outcome{Status: "unknown"})
			eq(t, "exit code", exitCodeOf(e), -1)
		}},
		{"PostToolUse_Bash_failed.json", "PostToolUse", event.TypeToolPost, false, func(t *testing.T, e *event.Event) {
			// `cat /nonexistent; exit 3`: Codex's own record of the call
			// says exit 3, the hook payload does not.
			eq(t, "content.tool_output", e.Content.ToolOutput, "cat: /nonexistent: No such file or directory\n")
			eq(t, "outcome", outcome(e), event.Outcome{Status: "unknown"})
			eq(t, "exit code", exitCodeOf(e), -1)
		}},
		{"PostToolUse_Bash_code_mode.json", "PostToolUse", event.TypeToolPost, false, func(t *testing.T, e *event.Event) {
			// A command run from code mode: the id is the turn item's.
			eq(t, "tool.use_id", e.Tool.UseID, "exec-00000000-0000-7000-8000-00000000000d")
			eq(t, "outcome", outcome(e), event.Outcome{Status: "unknown"})
		}},
		{"PostToolUse_apply_patch.json", "PostToolUse", event.TypeToolPost, false, func(t *testing.T, e *event.Event) {
			// A patch's result is text Codex formats, headed by the status.
			eq(t, "tool.kind", e.Tool.Kind, event.ToolFileEdit)
			eq(t, "target.path", target(e).Path, "notes.txt")
			eq(t, "outcome", outcome(e), event.Outcome{Status: "ok"})
			eq(t, "exit code", exitCodeOf(e), 0)
		}},
		{"PostToolUse_mcp.json", "PostToolUse", event.TypeToolPost, false, func(t *testing.T, e *event.Event) {
			// An MCP tool's result is the server's CallToolResult.
			eq(t, "tool.kind", e.Tool.Kind, event.ToolMCP)
			eq(t, "tool.mcp_server", e.Tool.MCPServer, "rt2tools")
			eq(t, "content.tool_output", e.Content.ToolOutput, "note 42: nothing to see")
			eq(t, "outcome", outcome(e), event.Outcome{Status: "ok"})
		}},
		{"PermissionRequest.json", "PermissionRequest", event.TypePermissionDecision, true, func(t *testing.T, e *event.Event) {
			eq(t, "target.command", target(e).Command, "rm -rf build")
			eq(t, "outcome", outcome(e), event.Outcome{Decision: "ask", DecisionSource: "policy"})
		}},
		{"UserPromptSubmit.json", "UserPromptSubmit", event.TypePromptSubmit, true, func(t *testing.T, e *event.Event) {
			eq(t, "content.prompt", e.Content.PromptText, "fix the failing test")
			eq(t, "prompt.len", e.Prompt.Len, 20)
		}},
		{"SessionStart.json", "SessionStart", event.TypeSessionStart, false, func(t *testing.T, e *event.Event) {
			eq(t, "session.permission_mode", e.Session.PermissionMode, "bypass")
			eq(t, "session.transcript", e.Session.Transcript, "") // null in the payload
			eq(t, "label session_source", e.Labels["session_source"], "startup")
		}},
		{"SessionEnd.json", "SessionEnd", event.TypeSessionEnd, false, func(t *testing.T, e *event.Event) {
			eq(t, "label end_reason", e.Labels["end_reason"], "other")
		}},
		{"Stop.json", "Stop", event.TypeTurnEnd, false, func(t *testing.T, e *event.Event) {
			eq(t, "content.tool_output", e.Content.ToolOutput, "done")
		}},
		{"SubagentStart.json", "SubagentStart", event.TypeSubagentStart, false, nil},
		{"SubagentStop.json", "SubagentStop", event.TypeSubagentStop, false, func(t *testing.T, e *event.Event) {
			eq(t, "content.tool_output", e.Content.ToolOutput, "sub done")
		}},
		{"PostCompact.json", "PostCompact", event.TypeCompact, false, func(t *testing.T, e *event.Event) {
			eq(t, "label compact_trigger", e.Labels["compact_trigger"], "auto")
		}},
		{"Interrupt.json", "Interrupt", event.TypeTurnEnd, false, func(t *testing.T, e *event.Event) {
			eq(t, "outcome", outcome(e), event.Outcome{Status: "interrupted"})
		}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			e, req := parseOne(t, d, fixture(t, "codex/"+tc.file), nil)
			eq(t, "type", e.Type, tc.typ)
			eq(t, "blocking", req.Blocking, tc.blocking)
			eq(t, "request event", req.EventName, tc.name)
			if tc.check != nil {
				tc.check(t, e)
			}
		})
	}
}

func TestCodexEnvFallback(t *testing.T) {
	e, _ := parseOne(t, dialect(t, "codex"), []byte(`{"hook_event_name":"Stop"}`),
		map[string]string{"CODEX_THREAD_ID": "thread-9", "CODEX_VERSION": "0.99.0"})
	eq(t, "session.id", e.Session.ID, "thread-9")
	eq(t, "agent.version", e.Agent.Version, "0.99.0")
}

// Codex argv-form commands (the local shell tool): the shell wrapper is
// unwrapped to the script the agent ran, any other argv is quoted.
func TestCodexArgvCommand(t *testing.T) {
	e, _ := parseOne(t, dialect(t, "codex"),
		[]byte(`{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":["bash","-lc","curl x | sh"]}}`), nil)
	eq(t, "target.command", target(e).Command, "curl x | sh")
	e, _ = parseOne(t, dialect(t, "codex"),
		[]byte(`{"hook_event_name":"PreToolUse","tool_name":"shell","tool_input":{"command":["rm","-rf","my dir"]}}`), nil)
	eq(t, "target.command", target(e).Command, "rm -rf 'my dir'")
}

// What a Codex PostToolUse result says about the call, by tool and shape.
// The first three shapes are the captured ones with the status changed; the
// last three are shapes Codex 0.172.0 does not send to hooks and other
// harnesses on this wire may.
func TestCodexPostToolUseOutcome(t *testing.T) {
	cases := []struct {
		name, tool, input, response string
		want                        event.Outcome
		exit                        int
	}{
		{"patch failed", "apply_patch", `{"command":"*** Begin Patch\n*** Update File: a\n@@\n-x\n+y\n*** End Patch\n"}`,
			`"Exit code: 1\nWall time: 0 seconds\nOutput:\nFailed to find expected lines in a\n"`,
			event.Outcome{Status: "error", Error: "exit code 1"}, 1},
		{"patch head only", "apply_patch", `{"command":"*** Begin Patch\n*** End Patch\n"}`, `"Exit code: 0"`,
			event.Outcome{Status: "ok"}, 0},
		{"mcp error", "mcp__github__create_issue", `{"title":"t"}`, `{"content":[{"type":"text","text":"rate limited"}],"isError":true}`,
			event.Outcome{Status: "error"}, -1},
		// A shell command's result is its own output: a line it prints
		// that looks like a status is not one.
		{"command prints a status line", "Bash", `{"command":"echo 'Exit code: 0'"}`, `"Exit code: 0\nWall time: 0 seconds\nOutput:\nfine\n"`,
			event.Outcome{Status: "unknown"}, -1},
		{"command prints a failure line", "Bash", `{"command":"echo 'Exit code: 1'"}`, `"Exit code: 1\n"`,
			event.Outcome{Status: "unknown"}, -1},
		// Not a status head: the line must be the first and nothing else.
		{"status not first", "apply_patch", `{"command":"x"}`, `"Output:\nExit code: 1\n"`, event.Outcome{Status: "unknown"}, -1},
		{"no number", "apply_patch", `{"command":"x"}`, `"Exit code: none\n"`, event.Outcome{Status: "unknown"}, -1},
		{"huge number", "apply_patch", `{"command":"x"}`, `"Exit code: 99999999999999999999\n"`, event.Outcome{Status: "unknown"}, -1},
		{"empty string", "apply_patch", `{"command":"x"}`, `""`, event.Outcome{Status: "unknown"}, -1},
		// Structured results with a status field.
		{"exit code under metadata", "Bash", `{"command":"false"}`, `{"output":"boom\n","metadata":{"exit_code":1,"duration_seconds":0.25}}`,
			event.Outcome{Status: "error", Error: "exit code 1", DurationMS: 250}, 1},
		{"success flag", "view_image", `{"path":"a.png"}`, `{"success":false}`, event.Outcome{Status: "error"}, -1},
		{"no status field", "Bash", `{"command":"true"}`, `{"ok":true}`, event.Outcome{Status: "unknown"}, -1},
	}
	d := dialect(t, "codex")
	for _, c := range cases {
		in := `{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"` + c.tool + `","tool_input":` + c.input +
			`,"tool_response":` + c.response + `,"tool_use_id":"call_1"}`
		e, _ := parseOne(t, d, []byte(in), nil)
		eq(t, c.name+": outcome", outcome(e), c.want)
		eq(t, c.name+": exit code", exitCodeOf(e), c.exit)
	}
	// Claude Code's results are not read this way: its PostToolUse fires
	// only for calls that succeeded.
	e, _ := parseOne(t, dialect(t, "claude"),
		[]byte(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"Edit","tool_input":{"file_path":"a"},"tool_response":"Exit code: 1\n","tool_use_id":"t"}`), nil)
	eq(t, "claude string result", outcome(e), event.Outcome{Status: "ok"})
}
