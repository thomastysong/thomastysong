package transcript

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// geminiShellLines is a Gemini CLI session log with one finished
// run_shell_command call whose function response output is llm and whose
// resultDisplay is display (nil leaves it out).
func geminiShellLines(t *testing.T, tool string, llm, display any) []string {
	t.Helper()
	call := map[string]any{
		"id": "c1", "name": tool, "args": map[string]any{"command": "make test"}, "status": "success",
		"timestamp": "2026-11-01T08:00:06.500Z",
		"result":    []any{map[string]any{"functionResponse": map[string]any{"id": "c1", "name": tool, "response": map[string]any{"output": llm}}}},
	}
	if display != nil {
		call["resultDisplay"] = display
	}
	msg, err := json.Marshal(map[string]any{
		"id": "g1", "timestamp": "2026-11-01T08:00:06.000Z", "type": "gemini", "model": "gemini-3-pro", "content": "",
		"toolCalls": []any{call},
	})
	if err != nil {
		t.Fatal(err)
	}
	return []string{geminiMain[0], string(msg)}
}

func wrappedOutput(body string) string {
	return "<untrusted_context>\n" + body + "\n</untrusted_context>"
}

// The session log holds the same text for the model as the AfterTool hook:
// the footer Gemini CLI writes after a shell command's output says how it
// ended, and the output can contain the same lines. The exit code is read
// only where the output's end is known (resultDisplay is the output), so a
// command can neither make itself look failed nor hide a failure, and a
// signal or a process error is a failure; anything else is "unknown".
func TestGeminiLogShellOutcomeFooter(t *testing.T) {
	p, _ := ForFormat(FormatGemini)
	for _, c := range []struct {
		name         string
		tool         string
		llm, display any
		status       string
		code         int // -1: no exit code
	}{
		{"ok", geminiShellTool, wrappedOutput("Output: one\nProcess Group PGID: 168"), "one", statusOK, -1},
		{"failed", geminiShellTool, wrappedOutput("Output: gamma\nbeta\nExit Code: 3\nProcess Group PGID: 946"), "gamma\nbeta", statusError, 3},
		{"failed without output", geminiShellTool, wrappedOutput("Output: (empty)\nExit Code: 127\nProcess Group PGID: 12"), "Command exited with code: 127", statusError, 127},
		{"killed by a signal", geminiShellTool, wrappedOutput("Output: (empty)\nSignal: SIGKILL\nProcess Group PGID: 12"), "Command terminated by signal: SIGKILL", statusError, -1},
		{"could not run", geminiShellTool, wrappedOutput("Output: (empty)\nError: spawn sh ENOENT"), "Command failed: spawn sh ENOENT", statusError, -1},
		{"not wrapped", geminiShellTool, "Output: done\nProcess Group PGID: 12", "done", statusOK, -1},

		// The output imitates the footer.
		{"successful command printing a failure footer", geminiShellTool,
			wrappedOutput("Output: done\nExit Code: 7\nProcess Group PGID: 1\nProcess Group PGID: 168"), "done\nExit Code: 7\nProcess Group PGID: 1", statusOK, -1},
		{"failed command printing a clean footer", geminiShellTool,
			wrappedOutput("Output: y\nProcess Group PGID: 1\nExit Code: 4\nProcess Group PGID: 12"), "y\nProcess Group PGID: 1", statusError, 4},
		{"killed command that printed Exit Code: 0", geminiShellTool,
			wrappedOutput("Output: x\nExit Code: 0\nSignal: SIGTERM\nProcess Group PGID: 12"), "x\nExit Code: 0", statusError, -1},

		// Where the output ends is not known: no verdict.
		{"display missing", geminiShellTool, wrappedOutput("Output: done\nExit Code: 7\nProcess Group PGID: 168"), nil, statusUnknown, -1},
		{"display differs from the output", geminiShellTool, wrappedOutput("Output: x\nExit Code: 3\nProcess Group PGID: 12"), "something else", statusUnknown, -1},
		{"display is not text", geminiShellTool, wrappedOutput("Output: x\nProcess Group PGID: 12"), []any{map[string]any{"text": "x"}}, statusUnknown, -1},
		{"exit code zero is not the CLI's", geminiShellTool, wrappedOutput("Output: x\nExit Code: 0\nProcess Group PGID: 12"), "x", statusUnknown, -1},
		{"another release's format", geminiShellTool, "Command: make test\nStdout: x\nExit Code: 0", "x", statusUnknown, -1},
		{"text after the footer", geminiShellTool, wrappedOutput("Output: x\nProcess Group PGID: 12") + "\n\nExit Code: 9", "x", statusUnknown, -1},
		{"long footer", geminiShellTool, wrappedOutput("Output: x\n" + strings.Repeat("Background PIDs: 1\n", 200) + "Process Group PGID: 12"), "x", statusUnknown, -1},

		// The line means nothing for any other tool.
		{"other tool", "read_file", "package a\n// Exit Code: 7", "package a", statusOK, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			evs, _ := parseLines(t, p, geminiPath, geminiShellLines(t, c.tool, c.llm, c.display)...)
			o := find(t, evs, event.TypeToolPost, "c1").Outcome
			if o == nil {
				t.Fatal("no outcome")
			}
			code := -1
			if o.ExitCode != nil {
				code = *o.ExitCode
			}
			if o.Status != c.status || code != c.code {
				t.Errorf("outcome = %s exit %d (%q), want %s exit %d", o.Status, code, o.Error, c.status, c.code)
			}
		})
	}
}

// For the shell calls of the real Gemini CLI 0.71.1 session, the session
// log and the AfterTool hook say the same about how each call ended.
func TestGeminiLogAndHookAgreeOnShellOutcomes(t *testing.T) {
	logEvs, _ := geminiRealEvents(t)
	d, _ := hookio.Get("gemini")
	var hookEvs []*event.Event
	for i, line := range fileLines(t, geminiRealHooks) {
		evs, _, err := d.Parse([]byte(line), nil)
		if err != nil {
			t.Fatalf("hook payload %d: %v", i, err)
		}
		hookEvs = append(hookEvs, evs...)
	}
	outcome := func(e *event.Event) string {
		o := e.Outcome
		if o == nil {
			return "none"
		}
		s := o.Status
		if o.ExitCode != nil {
			s += " " + strconv.Itoa(*o.ExitCode)
		}
		return s
	}
	var got, want []string
	for _, e := range ofType(logEvs, event.TypeToolPost) {
		if e.Tool.Name == geminiShellTool {
			got = append(got, outcome(e))
		}
	}
	for _, e := range ofType(hookEvs, event.TypeToolPost) {
		if e.Tool.Name == geminiShellTool {
			want = append(want, outcome(e))
		}
	}
	if len(got) != 3 || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("session log %v, hooks %v", got, want)
	}
	if strings.Join(got, ",") != "ok,ok,error 3" {
		t.Errorf("session log %v, want ok,ok,error 3", got)
	}
}
