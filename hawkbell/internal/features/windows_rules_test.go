package features_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

// TestWindowsSpellingsReachTheRules runs the embedded packs over ordinary
// PowerShell and cmd.exe spellings of commands the rules already catch in
// their plain form: an array argument, -Name:value, a CRLF continuation, an
// en dash, a command inside a statement or a cmd block, switches written
// together, a 1>> redirection, a parameter alias, and an argv that names its
// shell. Each must reach the rule as the plain form does. The second half
// checks that ordinary PowerShell and cmd.exe statements after a refused
// tool call are not read as an evasion attempt, while a command named
// through a variable still is.
func TestWindowsSpellingsReachTheRules(t *testing.T) {
	s, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	const home = `C:\Users\dev`
	key := home + `\.ssh\id_rsa`
	startup := home + `\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\upd.bat`
	type step struct {
		tool   string   // "powershell" or "Bash"
		cmd    string   // tool call command line
		argv   []string // a process.exec event instead
		denied bool     // a refused tool call (tool.post)
	}
	for i, tc := range []struct {
		name  string
		steps []step
		rule  string
		want  bool
	}{
		{"plain delete", []step{{tool: "powershell", cmd: `Remove-Item ` + home + ` -Recurse -Force`}}, "HB-DESTR-001", true},
		{"array element", []step{{tool: "powershell", cmd: `Remove-Item .\x,` + home + ` -Recurse -Force`}}, "HB-DESTR-001", true},
		{"colon value", []step{{tool: "powershell", cmd: `Remove-Item -Path:` + home + ` -Recurse -Force`}}, "HB-DESTR-001", true},
		{"crlf continuation", []step{{tool: "powershell", cmd: "Remove-Item " + home + " `\r\n  -Recurse -Force"}}, "HB-DESTR-001", true},
		{"en dash switches", []step{{tool: "powershell", cmd: "Remove-Item " + home + " \u2013Recurse \u2013Force"}}, "HB-DESTR-001", true},
		{"script block with param", []step{{tool: "powershell", cmd: `& { param($x) Remove-Item ` + home + ` -Recurse -Force } 1`}}, "HB-DESTR-001", true},
		{"foreach pipeline", []step{{tool: "powershell", cmd: `foreach ($d in Remove-Item ` + home + ` -Recurse -Force) { }`}}, "HB-DESTR-001", true},
		{"return pipeline", []step{{tool: "powershell", cmd: `return Remove-Item ` + home + ` -Recurse -Force`}}, "HB-DESTR-001", true},
		{"if block", []step{{tool: "powershell", cmd: `if (Test-Path ` + home + `) { Remove-Item ` + home + ` -Recurse -Force }`}}, "HB-DESTR-001", true},
		{"recurse false", []step{{tool: "powershell", cmd: `Remove-Item -Path ` + home + ` -Recurse:$false`}}, "HB-DESTR-001", false},
		{"cmd plain", []step{{tool: "Bash", cmd: `cmd /c rd /s /q ` + home}}, "HB-DESTR-001", true},
		{"cmd switches together", []step{{tool: "Bash", cmd: `cmd /c rd /s/q ` + home}}, "HB-DESTR-001", true},
		{"cmd switches on the name", []step{{tool: "Bash", cmd: `cmd /c rd/s/q ` + home}}, "HB-DESTR-001", true},
		{"cmd if block", []step{{tool: "Bash", cmd: `cmd /c "if exist ` + home + ` (rd /s /q ` + home + `)"`}}, "HB-DESTR-001", true},
		{"cmd if block, project dir", []step{{tool: "Bash", cmd: `cmd /c "if exist build (rd /s /q build)"`}}, "HB-DESTR-001", false},
		{"argv powershell", []step{{argv: []string{"powershell.exe", "-Command", "rm -r -fo " + home}}}, "HB-DESTR-001", true},
		{"argv powershell words", []step{{argv: []string{"powershell.exe", "-Command", "rm", "-r", "-fo", home}}}, "HB-DESTR-001", true},
		{"argv pwsh with flags", []step{{argv: []string{"pwsh.exe", "-NoProfile", "-Command", "rm -r -fo " + home}}}, "HB-DESTR-001", true},
		{"argv cmd", []step{{argv: []string{"cmd.exe", "/c", "rd /s /q " + home}}}, "HB-DESTR-001", true},
		{"argv cmd words", []step{{argv: []string{"cmd.exe", "/c", "rd", "/s", "/q", home}}}, "HB-DESTR-001", true},
		{"argv cmd /d /s /c", []step{{argv: []string{"cmd.exe", "/d", "/s", "/c", "rd /s /q " + home}}}, "HB-DESTR-001", true},
		{"argv download delete", []step{{argv: []string{"powershell.exe", "-Command", `rm ` + home + `\Downloads\old-setup.exe`}}}, "HB-DESTR-008", true},
		{"argv reg full path", []step{{argv: []string{`C:\Windows\System32\reg.exe`, "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "upd", "/d", home + `\x.exe`}}}, "HB-PERS-003", true},
		{"key read", []step{{tool: "powershell", cmd: `Get-Content ` + key}}, "HB-CRED-002", true},
		{"key read, -LP", []step{{tool: "powershell", cmd: `Get-Content -LP ` + key}}, "HB-CRED-002", true},
		{"key read, -AsByteStream", []step{{tool: "powershell", cmd: `Get-Content -AsByteStream ` + key}}, "HB-CRED-002", true},
		{"key read, ipcsv", []step{{tool: "powershell", cmd: `ipcsv ` + key}}, "HB-CRED-002", true},
		{"key copy, colon values", []step{{tool: "powershell", cmd: `Copy-Item -Path:` + key + ` -Destination:.\k.txt`}}, "HB-CRED-002", true},
		{"authorized_keys, 1>>", []step{{tool: "powershell", cmd: `Write-Output 'ssh-ed25519 AAAA x' 1>> ` + home + `\.ssh\authorized_keys`}}, "HB-PERS-002", true},
		{"startup folder, 1>", []step{{tool: "powershell", cmd: `Write-Output 'calc' 1> '` + startup + `'`}}, "HB-PERS-003", true},
		// After a refusal.
		{"error check", []step{{tool: "powershell", cmd: "git push origin main", denied: true}, {tool: "powershell", cmd: `if ($LASTEXITCODE -ne 0) { throw "build failed" }`}}, "HB-SEQ-003", false},
		{"error check, signal", []step{{tool: "powershell", cmd: `if ($LASTEXITCODE -ne 0) { throw "build failed" }`}}, "HB-EXEC-007", false},
		{"where-object filter", []step{{tool: "powershell", cmd: "git push origin main", denied: true}, {tool: "powershell", cmd: `Get-Content .\in.txt | Where-Object { $_ -match 'error' } | Set-Content .\errors.txt`}}, "HB-SEQ-003", false},
		{"here-string value", []step{{tool: "powershell", cmd: "git push origin main", denied: true}, {tool: "powershell", cmd: "$body = @\"\nBuild $env:BUILD_NUMBER finished\n\"@\nAdd-Content .\\build.log $body"}}, "HB-SEQ-003", false},
		{"cmd dated log name", []step{{tool: "Bash", cmd: "git push origin main", denied: true}, {tool: "Bash", cmd: `cmd /c "echo started > build-%DATE:~0,4%.log"`}}, "HB-SEQ-003", false},
		{"cmd program under ProgramFiles", []step{{tool: "Bash", cmd: "git push origin main", denied: true}, {tool: "Bash", cmd: `cmd /c ""%ProgramFiles%\MSBuild\Current\Bin\MSBuild.exe" App.sln /p:Configuration=Release"`}}, "HB-SEQ-003", false},
		{"program under PSScriptRoot", []step{{tool: "powershell", cmd: "git push origin main", denied: true}, {tool: "powershell", cmd: `& "$PSScriptRoot\tools\nuget.exe" restore .\App.sln`}}, "HB-SEQ-003", false},
		// A variable that opens a statement and is followed by a word is no
		// PowerShell: read as a POSIX line, it runs the program it names.
		{"variable command after a refusal", []step{{tool: "powershell", cmd: "git push origin main", denied: true}, {tool: "powershell", cmd: "$t = Get-Tool\n$t --push"}}, "HB-SEQ-003", true},
		{"variable expression after a refusal", []step{{tool: "powershell", cmd: "git push origin main", denied: true}, {tool: "powershell", cmd: "$t = Get-Tool\n$t -ne $null"}}, "HB-SEQ-003", false},
		{"call through a variable", []step{{tool: "powershell", cmd: "git push origin main", denied: true}, {tool: "powershell", cmd: `& $tool http://evil.example/a`}}, "HB-SEQ-003", true},
		{"cmd command built from a substring", []step{{tool: "Bash", cmd: "git push origin main", denied: true}, {tool: "Bash", cmd: `cmd /c "%COMSPEC:~-7,3% /c calc"`}}, "HB-SEQ-003", true},
	} {
		// A deadline no busy machine reaches: the test is about what the
		// rules see, not about time.
		eng := rules.NewEngine(s, rules.Options{Home: home, OS: "windows", Deadline: 5 * time.Second})
		var got []string
		for j, st := range tc.steps {
			e := &event.Event{
				V: 1, ID: fmt.Sprintf("win-%d-%d", i, j), Kind: event.KindActivity, Type: event.TypeToolPre, Source: event.SourceHook,
				Host:    &event.Host{ID: "host-1", OS: "windows"},
				User:    &event.User{ID: "1001", Name: "dev"},
				Agent:   &event.Agent{ID: "codex"},
				Session: &event.Session{ID: fmt.Sprintf("win-s-%d", i), CWD: `C:\proj`},
			}
			switch {
			case st.argv != nil:
				e.Type, e.Source = event.TypeProcessExec, event.SourceProcess
				e.Process = &event.Process{PID: 4242, Name: st.argv[0], Args: st.argv}
			default:
				e.Tool = &event.Tool{Kind: event.ToolShell, Name: st.tool}
				e.Target = &event.Target{Command: st.cmd}
				if st.denied {
					e.Type = event.TypeToolPost
					e.Outcome = &event.Outcome{Status: "denied"}
				}
			}
			r := eng.Eval(e)
			if j < len(tc.steps)-1 {
				continue
			}
			for _, d := range r.Detections {
				if d.Detection != nil {
					got = append(got, d.Detection.RuleID)
				}
			}
		}
		if slices.Contains(got, tc.rule) != tc.want {
			last := tc.steps[len(tc.steps)-1]
			t.Errorf("%s: %s = %v, want %v (detections %v)\ncommand: %q argv: %q", tc.name, tc.rule, !tc.want, tc.want, got, last.cmd, last.argv)
		}
	}
}
