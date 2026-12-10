// Package geminishell reads how a Gemini CLI run_shell_command call ended
// from the text the CLI gives the model, the same way for the AfterTool
// hook payload (internal/hookio: tool_response.llmContent and
// returnDisplay) and for the session log (internal/transcript: the
// function response's output and the call's resultDisplay), which hold the
// same two texts.
//
// Gemini CLI (0.71.1) states the end of a command only in that text, as a
// footer of fixed lines after the command's output:
//
//	Output: <output, or "(empty)">
//	Error: <message>              a process-level error
//	Exit Code: <n>                only when not 0
//	Signal: <name>                when killed by a signal
//	Background PIDs: <pids>
//	Process Group PGID: <n>
//
// all wrapped in <untrusted_context>. The output can hold the same lines, so
// the footer is read only where the output's end is known: the display
// text is the output itself (or, when there was none, the CLI's own short
// text and "(empty)" in the footer). A command that prints "Exit Code: 3"
// can then neither look failed nor hide a real failure. Every other shape
// (a cancelled or backgrounded command, a summarised or truncated output,
// output shown as ANSI tokens, another release's format) is not read.
//
// Nothing here allocates at package initialisation: the hook path imports
// it.
package geminishell

import (
	"strconv"
	"strings"
)

// Tool is Gemini CLI's shell tool.
const Tool = "run_shell_command"

// MaxFooter bounds the footer read after a command's output: a handful of
// short lines in the CLI's own format.
const MaxFooter = 512

// How a command failed, in Ending.Failure.
const (
	FailExitCode = "exit_code" // a non-zero exit code (Ending.ExitCode)
	FailSignal   = "signal"    // killed by a signal
	FailError    = "error"     // the command could not run
)

// Ending is how a command ended, as its footer says.
type Ending struct {
	// Failure is "" for a command that ended normally with exit code 0,
	// else FailExitCode, FailSignal or FailError. An exit code wins over
	// the other two; between those, the line that comes first.
	Failure string
	// ExitCode is set with FailExitCode, and is never 0.
	ExitCode int
}

// Read returns how the command ended, given the text for the model
// (llmContent) and the display text, and false when the footer cannot be
// told apart from the command's own output.
func Read(llmContent, display string) (Ending, bool) {
	body := Unwrap(llmContent)
	var rest string
	switch {
	case strings.HasPrefix(body, "Output: (empty)") && emptyOutputDisplay(display):
		rest = body[len("Output: (empty)"):]
	case display != "" && strings.HasPrefix(body, "Output: ") && strings.HasPrefix(body[len("Output: "):], display):
		rest = body[len("Output: ")+len(display):]
	default:
		return Ending{}, false
	}
	var e Ending
	if rest == "" {
		return e, true
	}
	if len(rest) > MaxFooter || rest[0] != '\n' {
		return Ending{}, false
	}
	exit := false
	for _, line := range strings.Split(rest[1:], "\n") {
		key, val, found := strings.Cut(line, ": ")
		if !found || val == "" {
			return Ending{}, false
		}
		switch key {
		case "Exit Code":
			n, err := strconv.ParseInt(val, 10, 32)
			if err != nil || n == 0 || exit {
				return Ending{}, false
			}
			exit = true
			e.Failure, e.ExitCode = FailExitCode, int(n)
		case "Signal":
			if e.Failure == "" {
				e.Failure = FailSignal
			}
		case "Error":
			if e.Failure == "" {
				e.Failure = FailError
			}
		case "Background PIDs", "Process Group PGID":
		default:
			return Ending{}, false
		}
	}
	return e, true
}

// emptyOutputDisplay reports whether the display text is what the CLI
// shows for a command with no output: nothing, or one of its own one-line
// messages. A command that printed something has its output there
// instead, so its "(empty)" cannot be confused with this case.
func emptyOutputDisplay(s string) bool {
	if s == "" {
		return true
	}
	for _, p := range []string{"Command exited with code: ", "Command terminated by signal: ", "Command failed: "} {
		if strings.HasPrefix(s, p) && !strings.Contains(s, "\n") {
			return true
		}
	}
	return false
}

// Unwrap removes the <untrusted_context ...> wrapper Gemini CLI puts around
// tool output for the model; text without one is returned as it is. The
// CLI escapes a closing tag inside the text, so the last one is its own.
func Unwrap(s string) string {
	const open, closing = "<untrusted_context", "\n</untrusted_context>"
	if !strings.HasPrefix(s, open) || !strings.HasSuffix(s, closing) {
		return s
	}
	i := strings.Index(s, ">\n")
	if i < 0 || i+2 > len(s)-len(closing) || strings.ContainsAny(s[len(open):i], "<>\n") {
		return s
	}
	return s[i+2 : len(s)-len(closing)]
}
