package shellx

// An argv (a process's arguments, or an agent's command array) is rendered
// as one line and analysed in the dialect ArgvCommand names. The line must
// read back as the same words in that dialect, so a Windows path survives
// and a wrapper's script is analysed as the shell that runs it reads it.

import (
	"slices"
	"testing"
)

func TestArgvCommand(t *testing.T) {
	H := `C:\Users\dev`
	cases := []struct {
		name    string
		argv    []string
		line    string
		d       Dialect
		cmds    []string            // command names in order (nil = not checked)
		args    map[string][]string // command name -> exact args
		deletes []string
		reads   []string
	}{
		{name: "empty", argv: nil, line: "", d: ""},
		{name: "bash -lc script", argv: []string{"bash", "-lc", "rm -rf ./build"}, line: "rm -rf ./build", d: Posix, cmds: []string{"rm"}, deletes: []string{"build"}},
		{name: "sh -c script", argv: []string{"/bin/sh", "-c", "cat notes.txt"}, line: "cat notes.txt", d: Posix, reads: []string{"notes.txt"}},
		{name: "powershell -Command words", argv: []string{"powershell.exe", "-NoProfile", "-Command", "Remove-Item", "-Recurse", H + `\Downloads`},
			line: `powershell.exe -NoProfile -Command 'Remove-Item -Recurse ` + H + `\Downloads'`, d: PowerShell, deletes: []string{H + `\Downloads`}},
		{name: "pwsh under Program Files", argv: []string{`C:\Program Files\PowerShell\7\pwsh.exe`, "-c", `Get-Content .\notes.txt`},
			line: `& 'C:\Program Files\PowerShell\7\pwsh.exe' -c 'Get-Content .\notes.txt'`, d: PowerShell, reads: []string{"notes.txt"}},
		{name: "pwsh script with a quote", argv: []string{"pwsh", "-Command", "Write-Output 'it''s'"},
			line: `pwsh -Command 'Write-Output ''it''''s'''`, d: PowerShell, args: map[string][]string{"write-output": {"it's"}}},
		{name: "cmd /c one word", argv: []string{"cmd.exe", "/c", `rd /s /q ` + H + `\Downloads`},
			line: `cmd.exe /c rd /s /q ` + H + `\Downloads`, d: Cmd, deletes: []string{H + `\Downloads`}},
		{name: "cmd /c several words", argv: []string{"cmd", "/c", "del", "/q", H + `\My Files\a.txt`},
			line: `cmd /c del /q "` + H + `\My Files\a.txt"`, d: Cmd, deletes: []string{H + `\My Files\a.txt`}},
		{name: "plain program", argv: []string{"git", "show", "HEAD:README.md"}, line: "git show HEAD:README.md", d: Posix,
			args: map[string][]string{"git": {"show", "HEAD:README.md"}}},
		{name: "plain program with a Windows path", argv: []string{"reg", "query", `HKCU\Software\Example\Run`},
			line: `reg query "HKCU\Software\Example\Run"`, d: Posix, args: map[string][]string{"reg": {"query", `HKCU\Software\Example\Run`}}},
		{name: "plain program with a space", argv: []string{"python3", "-c", "print('a b')"},
			line: `python3 -c 'print('\''a b'\'')'`, d: Posix},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line, d := ArgvCommand(c.argv)
			if line != c.line || d != c.d {
				t.Fatalf("ArgvCommand(%q) = %q, %q; want %q, %q", c.argv, line, d, c.line, c.d)
			}
			if line == "" {
				return
			}
			f := AnalyzeWith(line, d, Options{OS: "windows"})
			var names []string
			for _, k := range f.Commands {
				names = append(names, k.Name)
			}
			if c.cmds != nil && !slices.Equal(names, c.cmds) {
				t.Errorf("%s\n  commands = %q, want %q", line, names, c.cmds)
			}
			if c.deletes != nil && !slices.Equal(f.Deletes, c.deletes) {
				t.Errorf("%s\n  Deletes = %q, want %q", line, f.Deletes, c.deletes)
			}
			if c.reads != nil && !slices.Equal(f.Reads, c.reads) {
				t.Errorf("%s\n  Reads = %q, want %q", line, f.Reads, c.reads)
			}
			for name, want := range c.args {
				found := false
				for _, k := range f.Commands {
					if k.Name == name {
						found = true
						if !slices.Equal(k.Args, want) {
							t.Errorf("%s\n  %s args = %q, want %q", line, name, k.Args, want)
						}
					}
				}
				if !found {
					t.Errorf("%s\n  no %s command (have %q)", line, name, names)
				}
			}
		})
	}
}
