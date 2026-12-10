package features

// A shell tool call whose command is an argv (Codex's shell tool) names its
// shell just as an observed process's argv does: the script must be read in
// that shell's dialect, with the same facts as the process event.

import (
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
)

func toolArgvEvent(argv []string, input map[string]any) *event.Event {
	return &event.Event{
		Type:    event.TypeToolPre,
		Host:    &event.Host{OS: argvOS(argv)},
		Agent:   &event.Agent{ID: "codex"},
		Tool:    &event.Tool{Kind: event.ToolShell, Name: "shell"},
		Content: &event.Content{ToolInput: input},
		Target:  toolmap.Target("codex", "shell", event.ToolShell, input),
	}
}

func TestArgvDialectToolCall(t *testing.T) {
	for _, c := range argvCases() {
		t.Run(c.id, func(t *testing.T) {
			av := make([]any, len(c.argv))
			for i, a := range c.argv {
				av[i] = a
			}
			// The tool input as the hook and the session log give it.
			e := toolArgvEvent(c.argv, map[string]any{"command": av})
			Compute(e, Context{})
			checkArgvFeatures(t, c, "tool argv", e.Feat)
			// The rendered line alone, as a parser that keeps only the
			// command line hands it on: the wrapper still names the
			// dialect.
			line := toolmap.CommandFromArgv(c.argv)
			e = toolArgvEvent(c.argv, map[string]any{"command": line})
			Compute(e, Context{})
			checkArgvFeatures(t, c, "rendered line", e.Feat)
		})
	}
}

// The dialect named by the argv is used only for the line rendered from
// that argv: a string command keeps its guessed dialect, and so does a
// target that does not match the tool input.
func TestArgvDialectToolCallOnlyForItsLine(t *testing.T) {
	ps := []any{"powershell.exe", "-Command", "Get-ChildItem"}
	for _, c := range []struct {
		name  string
		input map[string]any
		cmd   string
		want  string
	}{
		{"argv", map[string]any{"command": ps}, "powershell.exe -Command 'Get-ChildItem'", "powershell"},
		{"string input", map[string]any{"command": "ls -la /tmp"}, "ls -la /tmp", "posix"},
		{"string input that looks like PowerShell", map[string]any{"command": "Get-ChildItem -Recurse"}, "Get-ChildItem -Recurse", "powershell"},
		{"target from elsewhere", map[string]any{"command": ps}, "ls -la /tmp", "posix"},
	} {
		e := &event.Event{
			Type:    event.TypeToolPre,
			Agent:   &event.Agent{ID: "codex"},
			Tool:    &event.Tool{Kind: event.ToolShell, Name: "shell"},
			Content: &event.Content{ToolInput: c.input},
			Target:  &event.Target{Command: c.cmd},
		}
		Compute(e, Context{})
		if got := e.Feat["shell.dialect"]; got != c.want {
			t.Errorf("%s: shell.dialect = %v, want %v", c.name, got, c.want)
		}
	}
	// A bash -lc script is POSIX whatever it looks like.
	looksPS := "Get-ChildItem $env:HOME | Remove-Item -Recurse -Force"
	e := toolArgvEvent([]string{"bash"}, map[string]any{"command": []any{"bash", "-lc", looksPS}})
	Compute(e, Context{})
	if got := e.Feat["shell.dialect"]; got != "posix" {
		t.Errorf("bash -lc script read as %v", got)
	}
}
