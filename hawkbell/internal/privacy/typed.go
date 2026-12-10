package privacy

import (
	"strconv"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
)

// Text typed into a running process.
//
// Some agents write to the standard input of a process an earlier call
// started (Codex write_stdin). A session-log parser hands those lines to
// the rules as target.command, labelled command_via=stdin, because the
// process may be a shell and the lines are then what it runs. The sensor
// cannot tell: the same call types a passphrase at a prompt, a name into
// an installer, a statement with data into a database client or a prompt
// into another agent. Command redaction knows where a command line keeps
// its credentials; it has nothing to say about a sentence.
//
// So typed text is tool input, which leaves only in the full profile.
// Outside it the record keeps a marker with the size bucket in place of
// the text: on the activity stream, in the local ring and as detection
// context. The one exception is a finding about the line itself: one
// whose rule names the command, or something read from it, as evidence.
// The rule matched the line as a command there, and the finding shows it
// redacted as a command line, as it shows any other command it is about.
// A finding a rule raised on the same record for another reason (the
// session's permission mode, what the process printed) keeps the marker.
// Rules have run on the complete text either way.
//
// In the full profile the text ships, as target.command and as the
// "chars" member of the tool input, both redacted as a command line. One
// kind of line is withheld even there: a line that is a single bare word.
// That is what an answer to a password prompt looks like, and the parser
// leaves such lines out of target.command for the same reason.

// typedText reports a record whose target.command is text typed into a
// running process. The parser's label says so; the agent and tool are
// checked as well, because a finding copies the record's tool and target
// but not its labels.
func typedText(e *event.Event) bool {
	if e == nil || e.Target == nil || e.Target.Command == "" {
		return false
	}
	return e.Labels[toolmap.LabelCommandVia] == "stdin" || typedTool(e)
}

// commandIsEvidence reports a finding whose rule names the command line,
// or a feature computed from it, among its evidence fields.
func commandIsEvidence(d *event.Detection) bool {
	if d == nil {
		return false
	}
	for name := range d.Evidence {
		if name == "target.command" || strings.HasPrefix(name, "shell.") {
			return true
		}
	}
	return false
}

// typedTool reports a record of a tool that writes to a running process;
// its input holds the typed text under "chars".
func typedTool(e *event.Event) bool {
	return e != nil && e.Agent != nil && e.Tool != nil && toolmap.TypedInput(e.Agent.ID, e.Tool.Name)
}

// typedMarker replaces typed text of n bytes.
func (r *run) typedMarker(n int) string {
	return "[WITHHELD:stdin:" + strconv.Itoa(r.length(n)) + "B]"
}

// typedAnswer replaces a one-word line of typed text in the full profile.
// It carries no size: lengths are exact in full, and this would be the
// length of a password.
const typedAnswer = "[WITHHELD:stdin]"

// typedChars renders the text of a typed-input tool's input for the full
// profile: one-word lines replaced, the rest redacted as a command line.
// Which lines count as one word is the parser's decision (toolmap.Target
// gives no command for such a line), so the two cannot drift apart. At
// most maxCommandScan bytes are read; the rest is cut and noted.
func (r *run) typedChars(text string) string {
	text = r.clean(text)
	rest := 0
	if len(text) > maxCommandScan {
		cut := safeCut(text, maxCommandScan)
		rest, text = len(text)-cut, text[:cut]
	}
	agent, tool := r.src.Agent.ID, r.src.Tool.Name
	var b strings.Builder
	b.Grow(len(text))
	for len(text) > 0 {
		line, end := text, ""
		if i := strings.IndexAny(text, "\r\n"); i >= 0 {
			line, end, text = text[:i], text[i:i+1], text[i+1:]
		} else {
			text = ""
		}
		if printable(line) && toolmap.Target(agent, tool, event.ToolShell, map[string]any{"chars": line}) == nil {
			line = typedAnswer
		}
		b.WriteString(line)
		b.WriteString(end)
	}
	red, _ := redactCommand(b.String(), r.dialectHint())
	if rest > 0 {
		red += truncMarker(rest)
		r.note("tool.input.chars")
	}
	return red
}

// printable reports a line with something on it besides blanks and
// control characters (an interrupt or an empty poll is not an answer).
func printable(line string) bool {
	for i := 0; i < len(line); i++ {
		if c := line[i]; c > ' ' && c != 0x7f {
			return true
		}
	}
	return false
}
