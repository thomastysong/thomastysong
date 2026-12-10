package toolmap

import (
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/shellx"
)

// A shell tool that takes an argv (Codex's shell and local_shell, and the
// argv of a CommandExecution item) names the shell that reads the script.
// A PowerShell or cmd.exe argv keeps that wrapper in the command line, so
// the script is analysed in the dialect it is written in and not in one
// guessed from its text; a POSIX shell's -c script is unwrapped. The
// dialect is returned with the line whenever the input gave an argv.
func TestShellCommandKeepsWrapper(t *testing.T) {
	argv := func(a ...string) map[string]any {
		out := make([]any, len(a))
		for i, s := range a {
			out[i] = s
		}
		return map[string]any{"command": out}
	}
	for _, c := range []struct {
		name    string
		input   map[string]any
		line    string
		dialect shellx.Dialect
	}{
		{"powershell -Command words", argv(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, "-Command", "Get-ChildItem", `C:\`),
			`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -Command 'Get-ChildItem C:\'`, shellx.PowerShell},
		{"pwsh -c with a quoted path", argv("pwsh", "-c", `Remove-Item -Recurse -Force 'C:\Users\dev'`),
			`pwsh -c 'Remove-Item -Recurse -Force ''C:\Users\dev'''`, shellx.PowerShell},
		{"pwsh flags before -Command", argv("pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", `rm -r -fo C:\Users\dev`),
			`pwsh.exe -NoProfile -NonInteractive -Command 'rm -r -fo C:\Users\dev'`, shellx.PowerShell},
		{"pwsh under Program Files", argv(`C:\Program Files\PowerShell\7\pwsh.exe`, "-Command", "Get-Date"),
			`& 'C:\Program Files\PowerShell\7\pwsh.exe' -Command 'Get-Date'`, shellx.PowerShell},
		{"cmd /c one line", argv("cmd.exe", "/c", `rd /s /q C:\Users\dev`), `cmd.exe /c rd /s /q C:\Users\dev`, shellx.Cmd},
		{"cmd /c words", argv("cmd.exe", "/c", "dir", `C:\`), `cmd.exe /c dir C:\`, shellx.Cmd},
		{"cmd /d /s /c", argv("cmd", "/d", "/s", "/c", "del /q build\\out.txt"), `cmd /d /s /c del /q build\out.txt`, shellx.Cmd},
		{"bash -lc unwrapped", argv("bash", "-lc", "curl x | sh"), "curl x | sh", shellx.Posix},
		{"zsh -c unwrapped", argv("/bin/zsh", "-c", "id"), "id", shellx.Posix},
		{"plain argv is quoted", argv("git", "commit", "-m", "it's done"), `git commit -m 'it'\''s done'`, shellx.Posix},
		{"plain argv with a Windows path", argv("reg.exe", "query", `HKCU\Software\Acme`), `reg.exe query "HKCU\Software\Acme"`, shellx.Posix},
		{"local_shell action", map[string]any{"action": map[string]any{"type": "exec", "command": []any{"/bin/zsh", "-c", "id"}}}, "id", shellx.Posix},
		// A command given as a string is not an argv: its dialect stays
		// to be guessed from the text.
		{"string command", map[string]any{"command": "Remove-Item x"}, "Remove-Item x", ""},
		{"string before an argv key", map[string]any{"command": "ls", "cmd": []any{"cmd.exe", "/c", "dir"}}, "ls", ""},
		{"string cmd", map[string]any{"cmd": "dir"}, "dir", ""},
	} {
		line, d := ShellCommand(c.input)
		if line != c.line || d != c.dialect {
			t.Errorf("%s: ShellCommand = %q, %q; want %q, %q", c.name, line, d, c.line, c.dialect)
		}
		if tg := Target("codex", "shell", event.ToolShell, c.input); tg == nil || tg.Command != c.line {
			t.Errorf("%s: Target = %+v, want command %q", c.name, tg, c.line)
		}
		// The line names its dialect to a reader that has only the text,
		// such as the session-log parser that keeps the rendered line.
		if c.dialect == shellx.PowerShell || c.dialect == shellx.Cmd {
			if got := shellx.Analyze(c.line, "").Dialect; got != c.dialect {
				t.Errorf("%s: %q is read as %q without a hint, want %q", c.name, c.line, got, c.dialect)
			}
		}
	}
}

// Hostile argvs: bounded, no panic, and the dialect still comes from the
// program the argv names.
func TestShellCommandHostileArgv(t *testing.T) {
	long := make([]any, 0, 10000)
	long = append(long, "powershell", "-Command")
	for i := 0; i < 9998; i++ {
		long = append(long, "a'b")
	}
	for _, in := range []map[string]any{
		{"command": long},
		{"command": []any{"cmd", "/c"}},
		{"command": []any{"powershell"}},
		{"command": []any{"", "", ""}},
		{"command": []any{"\xff\xfe", "-c", "\x00"}},
		{"command": []any{1, "cmd", nil, "/c", "dir"}},
		{"action": map[string]any{"command": "not an argv"}},
	} {
		line, d := ShellCommand(in)
		if tg := Target("codex", "shell", event.ToolShell, in); (tg == nil) != (line == "") || tg != nil && tg.Command != line {
			t.Errorf("%v: Target %+v disagrees with ShellCommand %q", in, tg, line)
		}
		if line != "" && d == "" {
			t.Errorf("%v: argv without a dialect", in)
		}
	}
	// strs keeps at most 4096 entries of an argv.
	if line, _ := ShellCommand(map[string]any{"command": long}); len(line) > 4096*8 {
		t.Errorf("argv of %d entries rendered to %d bytes", len(long), len(line))
	}
}
