package hookio

import (
	"strconv"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// geminiShellTool is Gemini CLI's shell tool.
const geminiShellTool = "run_shell_command"

// maxShellFooter bounds the footer read after a shell command's output: a
// handful of short lines in the CLI's own format.
const maxShellFooter = 512

// geminiShellOutcome reads how a run_shell_command call ended. Gemini CLI
// (0.71.1) puts it only in the text for the model, as a footer of fixed
// lines after the command's output:
//
//	Output: <output, or "(empty)">
//	Error: <message>              a process-level error
//	Exit Code: <n>                only when not 0
//	Signal: <name>                when killed by a signal
//	Background PIDs: <pids>
//	Process Group PGID: <n>
//
// all wrapped in <untrusted_context>. The output can hold the same lines, so
// the footer is read only where the output's end is known: returnDisplay
// is the output itself (or, when there was none, the CLI's own short text
// and "(empty)" in the footer). A command that prints "Exit Code: 3" can
// then neither look failed nor hide a real failure. Every other shape (a
// cancelled or backgrounded command, a summarised or truncated output,
// output shown as ANSI tokens, another release's format) is "unknown", and
// the engine takes the session log's outcome.
func geminiShellOutcome(resp obj) *event.Outcome {
	unknown := &event.Outcome{Status: "unknown"}
	body, ok := resp["llmContent"].(string)
	if !ok {
		return unknown
	}
	display, ok := resp["returnDisplay"].(string)
	if !ok {
		return unknown
	}
	body = unwrapUntrusted(body)
	var rest string
	switch {
	case strings.HasPrefix(body, "Output: (empty)") && emptyOutputDisplay(display):
		rest = body[len("Output: (empty)"):]
	case display != "" && strings.HasPrefix(body, "Output: ") && strings.HasPrefix(body[len("Output: "):], display):
		rest = body[len("Output: ")+len(display):]
	default:
		return unknown
	}
	if rest == "" {
		return &event.Outcome{Status: "ok"}
	}
	if len(rest) > maxShellFooter || rest[0] != '\n' {
		return unknown
	}
	out := &event.Outcome{Status: "ok"}
	for _, line := range strings.Split(rest[1:], "\n") {
		key, val, found := strings.Cut(line, ": ")
		if !found || val == "" {
			return unknown
		}
		switch key {
		case "Exit Code":
			n, err := strconv.ParseInt(val, 10, 32)
			if err != nil || n == 0 || out.ExitCode != nil {
				return unknown
			}
			code := int(n)
			out.Status, out.ExitCode, out.Error = "error", &code, "exit code "+strconv.Itoa(code)
		case "Signal":
			out.Status = "error"
			if out.Error == "" {
				out.Error = "terminated by a signal"
			}
		case "Error":
			out.Status = "error"
			if out.Error == "" {
				out.Error = "the command could not run"
			}
		case "Background PIDs", "Process Group PGID":
		default:
			return unknown
		}
	}
	return out
}

// emptyOutputDisplay reports whether returnDisplay is what the CLI shows for
// a command with no output: nothing, or one of its own one-line messages.
// A command that printed something has its output there instead, so its
// "(empty)" cannot be confused with this case.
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

// unwrapUntrusted removes the <untrusted_context ...> wrapper Gemini CLI puts
// around tool output for the model; text without one is returned as it is.
// The CLI escapes a closing tag inside the text, so the last one is its own.
func unwrapUntrusted(s string) string {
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
