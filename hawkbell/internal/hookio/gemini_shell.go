package hookio

import (
	"strconv"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/geminishell"
)

// geminiShellTool is Gemini CLI's shell tool.
const geminiShellTool = geminishell.Tool

// geminiShellOutcome reads how a run_shell_command call ended from the
// footer Gemini CLI writes after the command's output in llmContent,
// anchored to returnDisplay (internal/geminishell, which the session-log
// parser uses too, so both surfaces read a call alike). A shape where the
// footer cannot be told apart from the output is "unknown", and the engine
// takes the session log's outcome.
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
	end, ok := geminishell.Read(body, display)
	if !ok {
		return unknown
	}
	switch end.Failure {
	case geminishell.FailExitCode:
		code := end.ExitCode
		return &event.Outcome{Status: "error", ExitCode: &code, Error: "exit code " + strconv.Itoa(code)}
	case geminishell.FailSignal:
		return &event.Outcome{Status: "error", Error: "terminated by a signal"}
	case geminishell.FailError:
		return &event.Outcome{Status: "error", Error: "the command could not run"}
	}
	return &event.Outcome{Status: "ok"}
}
