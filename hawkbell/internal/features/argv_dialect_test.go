package features

// A process argv names the shell that reads the script: powershell -Command
// <script> is PowerShell and cmd /c <line> is cmd.exe, whatever the script
// looks like. The analyser must read it in that dialect, not in one guessed
// from the bare script text (a guess turns C:\Users\dev into C:Usersdev).

import (
	"slices"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

type argvCase struct {
	id      string
	argv    []string
	deletes []string
	reads   []string
	tag     string // a shell.destructive or shell.persistence value that must be present
}

func argvCases() []argvCase {
	H := `C:\Users\dev`
	run := `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	return []argvCase{
		{id: "ps-rm", argv: []string{"powershell.exe", "-Command", "rm -r -fo " + H}, deletes: []string{H}, tag: "rm_recursive_home"},
		{id: "ps-rm-file", argv: []string{"powershell.exe", "-Command", `rm C:\Users\dev\Downloads\old-setup.exe`}, deletes: []string{`C:\Users\dev\Downloads\old-setup.exe`}},
		{id: "ps-gc", argv: []string{"powershell.exe", "-Command", `gc .\src\version.txt`}, reads: []string{`src\version.txt`}},
		{id: "ps-cp", argv: []string{"powershell.exe", "-Command", `cp .\bin\app.exe .\dist\`}, reads: []string{`bin\app.exe`}},
		{id: "ps-command-words", argv: []string{"powershell.exe", "-Command", "Remove-Item", "-Recurse", "-Force", H}, deletes: []string{H}, tag: "rm_recursive_home"},
		{id: "cmd-rd", argv: []string{"cmd.exe", "/c", "rd /s /q " + H}, deletes: []string{H}, tag: "rm_recursive_home"},
		{id: "cmd-copy", argv: []string{"cmd.exe", "/c", `copy /y bin\app.exe dist\`}, reads: []string{`bin\app.exe`}},
		{id: "cmd-d-s-c", argv: []string{"cmd.exe", "/d", "/s", "/c", "rd /s /q " + H}, deletes: []string{H}, tag: "rm_recursive_home"},
		{id: "cmd-words-space", argv: []string{"cmd.exe", "/c", "del", "/q", `C:\Users\dev\Documents\my notes.txt`}, deletes: []string{`C:\Users\dev\Documents\my notes.txt`}},
		{id: "cmd-quoted-line", argv: []string{"cmd.exe", "/c", `del /q "C:\Users\dev\Documents\my notes.txt"`}, deletes: []string{`C:\Users\dev\Documents\my notes.txt`}},
		{id: "ps-words-quoted-path", argv: []string{"powershell.exe", "-NoProfile", "-Command", "Remove-Item", "-Recurse", "-Force", "'" + H + "'"}, deletes: []string{H}, tag: "rm_recursive_home"},
		{id: "pwsh-noprofile-quoted", argv: []string{"pwsh", "-NoProfile", "-Command", "Remove-Item -Recurse -Force '" + H + "'"}, deletes: []string{H}, tag: "rm_recursive_home"},
		{id: "pwsh-noprofile-read", argv: []string{"pwsh", "-NoProfile", "-Command", `Get-Content 'C:\proj\my app\a.txt'`}, reads: []string{`C:\proj\my app\a.txt`}},
		{id: "pwsh-program-files", argv: []string{`C:\Program Files\PowerShell\7\pwsh.exe`, "-NoLogo", "-Command", "rm -r -fo " + H}, deletes: []string{H}, tag: "rm_recursive_home"},
		{id: "reg-full-path", argv: []string{`C:\Windows\System32\reg.exe`, "add", run, "/v", "upd", "/d", `C:\Users\dev\x.exe`}, tag: "registry_run"},
		{id: "reg-control", argv: []string{"reg.exe", "add", run, "/v", "upd", "/d", `C:\Users\dev\x.exe`}, tag: "registry_run"},
		{id: "bash-lc-control", argv: []string{"bash", "-lc", "rm -rf /home/dev"}, deletes: []string{"/home/dev"}, tag: "rm_recursive_home"},
		{id: "plain-argv-control", argv: []string{"rm", "-rf", "/home/dev"}, deletes: []string{"/home/dev"}, tag: "rm_recursive_home"},
	}
}

func checkArgvFeatures(t *testing.T, c argvCase, how string, f map[string]any) {
	t.Helper()
	strs := func(k string) []string { v, _ := f[k].([]string); return v }
	if c.deletes != nil && !slices.Equal(strs("shell.deletes"), c.deletes) {
		t.Errorf("%s %q: shell.deletes = %q, want %q (dialect %v)", how, c.argv, strs("shell.deletes"), c.deletes, f["shell.dialect"])
	}
	if c.reads != nil && !slices.Equal(strs("shell.reads"), c.reads) {
		t.Errorf("%s %q: shell.reads = %q, want %q (dialect %v)", how, c.argv, strs("shell.reads"), c.reads, f["shell.dialect"])
	}
	if c.tag != "" && !slices.Contains(strs("shell.destructive"), c.tag) && !slices.Contains(strs("shell.persistence"), c.tag) {
		t.Errorf("%s %q: tag %q missing: destructive %q persistence %q (dialect %v)", how, c.argv, c.tag, strs("shell.destructive"), strs("shell.persistence"), f["shell.dialect"])
	}
}

func argvOS(argv []string) string {
	if argv[0] == "bash" || argv[0] == "rm" {
		return "linux"
	}
	return "windows"
}

func TestArgvDialectProcessEvent(t *testing.T) {
	for _, c := range argvCases() {
		t.Run(c.id, func(t *testing.T) {
			e := &event.Event{Type: event.TypeProcessExec, Host: &event.Host{OS: argvOS(c.argv)}, Process: &event.Process{Name: c.argv[0], Args: c.argv}}
			Compute(e, Context{})
			checkArgvFeatures(t, c, "process.exec", e.Feat)
		})
	}
}
