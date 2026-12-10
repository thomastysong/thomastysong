package geminishell

import (
	"strings"
	"testing"
)

func wrapped(body string) string { return "<untrusted_context>\n" + body + "\n</untrusted_context>" }

func TestRead(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	for _, c := range []struct {
		name, llm, display string
		ok                 bool
		want               Ending
	}{
		{"ok", wrapped("Output: done\nProcess Group PGID: 12"), "done", true, Ending{}},
		{"ok, nothing after the output", "Output: done", "done", true, Ending{}},
		{"exit code", wrapped("Output: boom\nExit Code: 2\nProcess Group PGID: 12"), "boom", true, Ending{Failure: FailExitCode, ExitCode: 2}},
		{"negative exit code", wrapped("Output: boom\nExit Code: -1"), "boom", true, Ending{Failure: FailExitCode, ExitCode: -1}},
		{"signal", wrapped("Output: (empty)\nSignal: SIGKILL\nProcess Group PGID: 12"), "Command terminated by signal: SIGKILL", true, Ending{Failure: FailSignal}},
		{"error", wrapped("Output: (empty)\nError: spawn ENOENT"), "Command failed: spawn ENOENT", true, Ending{Failure: FailError}},
		{"error and signal: the first", wrapped("Output: (empty)\nError: e\nSignal: SIGTERM"), "", true, Ending{Failure: FailError}},
		{"exit code wins", wrapped("Output: x\nSignal: SIGTERM\nExit Code: 143"), "x", true, Ending{Failure: FailExitCode, ExitCode: 143}},
		{"a source on the wrapper", "<untrusted_context source=\"shell\">\nOutput: done\n</untrusted_context>", "done", true, Ending{}},
		{"a large output", wrapped("Output: " + big + "\nExit Code: 1"), big, true, Ending{Failure: FailExitCode, ExitCode: 1}},

		// The output imitates the footer: the footer is what follows it.
		{"imitated failure", wrapped("Output: x\nExit Code: 3\nProcess Group PGID: 12"), "x\nExit Code: 3", true, Ending{}},
		{"imitated success", wrapped("Output: x\nProcess Group PGID: 1\nExit Code: 4"), "x\nProcess Group PGID: 1", true, Ending{Failure: FailExitCode, ExitCode: 4}},
		{"(empty) printed by the command", wrapped("Output: (empty)\nExit Code: 3"), "(empty)\nExit Code: 3", true, Ending{}},

		// Not anchored.
		{"display differs", wrapped("Output: x\nExit Code: 3"), "y", false, Ending{}},
		{"display empty but output not", wrapped("Output: x\nExit Code: 3"), "", false, Ending{}},
		{"(empty) with a multi-line display", wrapped("Output: (empty)\nExit Code: 3"), "Command failed: a\nb", false, Ending{}},
		{"no Output line", wrapped("Command moved to background (PID: 9)."), "Command moved to background (PID: 9).", false, Ending{}},
		{"text glued to the output", wrapped("Output: xy\nExit Code: 3"), "x", false, Ending{}},
		{"unknown footer line", wrapped("Output: x\nNote: hi"), "x", false, Ending{}},
		{"footer line without a value", wrapped("Output: x\nExit Code: "), "x", false, Ending{}},
		{"exit code 0", wrapped("Output: x\nExit Code: 0"), "x", false, Ending{}},
		{"exit code twice", wrapped("Output: x\nExit Code: 1\nExit Code: 2"), "x", false, Ending{}},
		{"exit code too large", wrapped("Output: x\nExit Code: 4294967296"), "x", false, Ending{}},
		{"carriage return", wrapped("Output: x\r\nExit Code: 1"), "x", false, Ending{}},
		{"footer too long", wrapped("Output: x\n" + strings.Repeat("Background PIDs: 1\n", 40) + "Exit Code: 1"), "x", false, Ending{}},
		{"two wrappers", wrapped(wrapped("Output: x\nExit Code: 1")), "x", false, Ending{}},
		{"unclosed wrapper", "<untrusted_context>\nOutput: x\nExit Code: 1", "x", false, Ending{}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := Read(c.llm, c.display)
			if ok != c.ok || got != c.want {
				t.Errorf("Read = %+v, %v; want %+v, %v", got, ok, c.want, c.ok)
			}
		})
	}
}

func FuzzRead(f *testing.F) {
	f.Add(wrapped("Output: x\nExit Code: 3\nProcess Group PGID: 12"), "x")
	f.Add(wrapped("Output: (empty)\nSignal: SIGKILL"), "Command terminated by signal: SIGKILL")
	f.Add("<untrusted_context a>\n\n</untrusted_context>", "")
	f.Fuzz(func(t *testing.T, llm, display string) {
		e, ok := Read(llm, display)
		if !ok && e != (Ending{}) {
			t.Fatalf("not read, but %+v", e)
		}
		if e.Failure == FailExitCode && e.ExitCode == 0 {
			t.Fatal("exit code 0 reported as a failure")
		}
		if e.Failure != FailExitCode && e.ExitCode != 0 {
			t.Fatalf("exit code without the failure: %+v", e)
		}
	})
}
