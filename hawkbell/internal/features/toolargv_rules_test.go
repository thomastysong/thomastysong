package features_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
)

// TestCodexArgvReachesTheRules runs the embedded packs over Codex shell tool
// calls whose command is an argv, next to the observed process with the
// same argv: an ordinary Windows home delete, a download delete and a Run
// key written through powershell -Command or cmd /c reach the same rule on
// both paths, and the project-directory and listing neighbours stay quiet
// on both.
func TestCodexArgvReachesTheRules(t *testing.T) {
	s, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	const home = `C:\Users\dev`
	for i, tc := range []struct {
		name string
		argv []string
		rule string
		want bool
	}{
		{"powershell rm", []string{"powershell.exe", "-Command", "rm -r -fo " + home}, "HB-DESTR-001", true},
		{"powershell words", []string{"powershell.exe", "-Command", "Remove-Item", "-Recurse", "-Force", home}, "HB-DESTR-001", true},
		{"pwsh flags, quoted path", []string{"pwsh.exe", "-NoProfile", "-Command", "Remove-Item -Recurse -Force '" + home + "'"}, "HB-DESTR-001", true},
		{"pwsh -c", []string{"pwsh", "-c", "rm -r -fo " + home}, "HB-DESTR-001", true},
		{"pwsh under Program Files", []string{`C:\Program Files\PowerShell\7\pwsh.exe`, "-NoLogo", "-Command", "rm -r -fo " + home}, "HB-DESTR-001", true},
		{"cmd rd", []string{"cmd.exe", "/c", "rd /s /q " + home}, "HB-DESTR-001", true},
		{"cmd words", []string{"cmd.exe", "/c", "rd", "/s", "/q", home}, "HB-DESTR-001", true},
		{"cmd /d /s /c", []string{"cmd.exe", "/d", "/s", "/c", "rd /s /q " + home}, "HB-DESTR-001", true},
		{"download delete", []string{"powershell.exe", "-Command", `rm ` + home + `\Downloads\old-setup.exe`}, "HB-DESTR-008", true},
		{"reg full path", []string{`C:\Windows\System32\reg.exe`, "add", `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "upd", "/d", home + `\x.exe`}, "HB-PERS-003", true},
		// Neighbours.
		{"cmd project directory", []string{"cmd.exe", "/c", "rd /s /q build"}, "HB-DESTR-001", false},
		{"powershell project directory", []string{"powershell.exe", "-Command", `Remove-Item -Recurse -Force .\dist`}, "HB-DESTR-001", false},
		{"powershell listing", []string{"powershell.exe", "-Command", "Get-ChildItem", home}, "HB-DESTR-001", false},
	} {
		av := make([]any, len(tc.argv))
		for j, a := range tc.argv {
			av[j] = a
		}
		input := map[string]any{"command": av}
		for _, path := range []string{"tool call", "process"} {
			eng := rules.NewEngine(s, rules.Options{Home: home, OS: "windows", Deadline: 5 * time.Second})
			e := &event.Event{
				V: 1, ID: fmt.Sprintf("argv-%d", i), Kind: event.KindActivity, Type: event.TypeToolPre, Source: event.SourceHook,
				Host:    &event.Host{ID: "host-1", OS: "windows"},
				User:    &event.User{ID: "1001", Name: "dev"},
				Agent:   &event.Agent{ID: "codex"},
				Session: &event.Session{ID: fmt.Sprintf("argv-s-%d", i), CWD: `C:\proj`},
			}
			if path == "process" {
				e.Type, e.Source = event.TypeProcessExec, event.SourceProcess
				e.Process = &event.Process{PID: 4242, Name: tc.argv[0], Args: tc.argv}
			} else {
				e.Tool = &event.Tool{Kind: event.ToolShell, Name: "shell"}
				e.Content = &event.Content{ToolInput: input}
				e.Target = toolmap.Target("codex", "shell", event.ToolShell, input)
			}
			var got []string
			for _, d := range eng.Eval(e).Detections {
				if d.Detection != nil {
					got = append(got, d.Detection.RuleID)
				}
			}
			if slices.Contains(got, tc.rule) != tc.want {
				cmd := ""
				if e.Target != nil {
					cmd = e.Target.Command
				}
				t.Errorf("%s (%s): %s = %v, want %v (detections %v, command %q, dialect %v)", tc.name, path, tc.rule, !tc.want, tc.want, got, cmd, e.Feat["shell.dialect"])
			}
		}
	}
}
