package hookio

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The shell calls of one real Gemini CLI 0.71.1 session: "echo one" twice
// (exit 0) and "cat notes.txt; exit 3". The hook reports how each ended.
func TestGeminiShellOutcomeRealSession(t *testing.T) {
	d := dialect(t, "gemini")
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(fixture(t, "gemini/cli-0.71.1/hooks.jsonl"))), "\n") {
		if !strings.Contains(line, `"AfterTool"`) || !strings.Contains(line, `"run_shell_command"`) {
			continue
		}
		e, _ := parseOne(t, d, []byte(line), nil)
		o := outcome(e)
		got = append(got, o.Status+"/"+o.Error)
		if e.Target == nil || e.Target.Command == "" {
			t.Errorf("the command is lost: %+v", e.Target)
		}
		if strings.Contains(e.Target.Command, "exit 3") {
			eq(t, "exit code", exitCodeOf(e), 3)
		} else {
			eq(t, "exit code", exitCodeOf(e), -1)
		}
	}
	eq(t, "outcomes", got, []string{"ok/", "ok/", "error/exit code 3"})
}

// geminiShellPost is an AfterTool payload of run_shell_command with the
// given llmContent and returnDisplay (any JSON value; nil leaves it out).
func geminiShellPost(t *testing.T, llm, display any) []byte {
	t.Helper()
	resp := map[string]any{"llmContent": llm}
	if display != nil {
		resp["returnDisplay"] = display
	}
	b, err := json.Marshal(map[string]any{
		"session_id": "s", "hook_event_name": "AfterTool", "tool_name": "run_shell_command",
		"tool_input": map[string]any{"command": "make test"}, "tool_response": resp,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func wrapped(body string) string { return "<untrusted_context>\n" + body + "\n</untrusted_context>" }

// The footer the CLI writes after the command's output says how the
// command ended, but the output itself can contain the same lines. The
// exit code is read only where the output's end is known (returnDisplay
// is the output), so a command cannot make itself look failed or
// successful; anything else is "unknown", and the engine takes the session
// log's outcome.
func TestGeminiShellOutcomeFooter(t *testing.T) {
	d := dialect(t, "gemini")
	for _, c := range []struct {
		name         string
		llm, display any
		status       string
		code         int
	}{
		{"ok", wrapped("Output: done\nProcess Group PGID: 12"), "done", "ok", -1},
		{"failed", wrapped("Output: boom\nExit Code: 2\nProcess Group PGID: 12"), "boom", "error", 2},
		{"failed, output of several lines", wrapped("Output: a\nb\nExit Code: 1\nProcess Group PGID: 12"), "a\nb", "error", 1},
		{"failed without output", wrapped("Output: (empty)\nExit Code: 127\nProcess Group PGID: 12"), "Command exited with code: 127", "error", 127},
		{"ok without output", wrapped("Output: (empty)\nProcess Group PGID: 12"), "", "ok", -1},
		{"ok without a process group", wrapped("Output: done"), "done", "ok", -1},
		{"killed by a signal", wrapped("Output: (empty)\nSignal: SIGKILL\nProcess Group PGID: 12"), "Command terminated by signal: SIGKILL", "error", -1},
		{"background processes", wrapped("Output: up\nBackground PIDs: 13, 14\nProcess Group PGID: 12"), "up", "ok", -1},
		{"not wrapped", "Output: done\nProcess Group PGID: 12", "done", "ok", -1},
		{"wrapped with a source", "<untrusted_context source=\"shell\">\nOutput: done\nProcess Group PGID: 12\n</untrusted_context>", "done", "ok", -1},

		// The output imitates the footer.
		{"successful command printing a failure footer",
			wrapped("Output: x\nExit Code: 3\nProcess Group PGID: 1\nProcess Group PGID: 12"), "x\nExit Code: 3\nProcess Group PGID: 1", "ok", -1},
		{"successful command printing (empty) and a failure",
			wrapped("Output: (empty)\nExit Code: 3\nProcess Group PGID: 12"), "(empty)\nExit Code: 3", "ok", -1},
		{"failed command printing a clean footer",
			wrapped("Output: y\nProcess Group PGID: 1\nExit Code: 4\nProcess Group PGID: 12"), "y\nProcess Group PGID: 1", "error", 4},

		// Where the output ends is not known: no verdict.
		{"display differs from the output", wrapped("Output: x\nExit Code: 3\nProcess Group PGID: 12"), "something else", "unknown", -1},
		{"display missing", wrapped("Output: x\nExit Code: 3\nProcess Group PGID: 12"), nil, "unknown", -1},
		{"display is not text", wrapped("Output: x\nProcess Group PGID: 12"), []any{map[string]any{"text": "x"}}, "unknown", -1},
		{"output not text", []any{map[string]any{"text": "Output: x"}}, "x", "unknown", -1},
		{"other format", "Command: make test\nStdout: x\nExit Code: 0", "x", "unknown", -1},
		{"cancelled", "Command was cancelled by user before it could complete. There was no output before it was cancelled.", "Command cancelled by user.", "unknown", -1},
		{"moved to the background", wrapped("Command moved to background (PID: 9). Output hidden. Press Ctrl+B to view."), "Command moved to background (PID: 9). Output hidden. Press Ctrl+B to view.", "unknown", -1},
		{"text after the footer", wrapped("Output: x\nProcess Group PGID: 12") + "\n\n[System] Tool input parameters (command) were modified by a hook before execution.", "x", "unknown", -1},
		{"footer line out of format", wrapped("Output: x\nExit Code: three\nProcess Group PGID: 12"), "x", "unknown", -1},
		{"exit code zero is not the CLI's", wrapped("Output: x\nExit Code: 0\nProcess Group PGID: 12"), "x", "unknown", -1},
		{"huge exit code", wrapped("Output: x\nExit Code: 99999999999999999999\nProcess Group PGID: 12"), "x", "unknown", -1},
		{"long footer", wrapped("Output: x\n" + strings.Repeat("Background PIDs: 1\n", 200) + "Process Group PGID: 12"), "x", "unknown", -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, _ := parseOne(t, d, geminiShellPost(t, c.llm, c.display), nil)
			eq(t, "status", outcome(e).Status, c.status)
			eq(t, "exit code", exitCodeOf(e), c.code)
		})
	}
}

// Other tools, and a shell call whose response carries the CLI's error
// object, keep their outcomes.
func TestGeminiShellOutcomeNeighbours(t *testing.T) {
	d := dialect(t, "gemini")
	e, _ := parseOne(t, d, fixture(t, "gemini/AfterTool.json"), nil)
	eq(t, "read_file", outcome(e).Status, "ok")
	e, _ = parseOne(t, d, fixture(t, "gemini/AfterTool_error.json"), nil)
	eq(t, "shell with an error object", outcome(e).Status, "error")
	in := []byte(`{"session_id":"s","hook_event_name":"AfterTool","tool_name":"mcp_srv_echo","tool_input":{"text":"x"},` +
		`"tool_response":{"llmContent":"Output: x\nExit Code: 3","returnDisplay":"x"}}`)
	e, _ = parseOne(t, d, in, nil)
	eq(t, "MCP tool with shell-like text", outcome(e), event.Outcome{Status: "ok"})
}
