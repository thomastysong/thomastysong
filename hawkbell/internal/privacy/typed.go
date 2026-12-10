package privacy

import (
	"strconv"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/shellx"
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
// kind of line is withheld even there, and in a finding about the line
// too: a line of one word that does nothing detection looks for. That is
// what an answer to a password prompt looks like, whatever characters the
// password holds ("$", ";", "(" or a leading "/" make it no less one), and
// the parser leaves the plainest such lines out of target.command for the
// same reason.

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
// profile: answers replaced (withholdAnswers), the rest redacted as a
// command line. At most maxCommandScan bytes are read; the rest is cut and
// noted.
func (r *run) typedChars(text string) string {
	text = r.clean(text)
	rest := 0
	if len(text) > maxCommandScan {
		cut := safeCut(text, maxCommandScan)
		rest, text = len(text)-cut, text[:cut]
	}
	red, _ := redactCommand(r.withholdAnswers(text), r.dialectHint())
	if rest > 0 {
		red += truncMarker(rest)
		r.note("tool.input.chars")
	}
	return red
}

// typedCommandStr renders the target.command of a typed record where it
// ships (the full profile, a finding about the line): answers replaced,
// the rest redacted as a command line.
func (r *run) typedCommandStr(s, name string, max int) string {
	if len(s) > maxCommandScan {
		s = s[:safeCut(s, maxCommandScan)]
		r.note(name)
	}
	return r.commandStr(r.withholdAnswers(s), name, max)
}

// maxAnswerChecks bounds the one-word lines of one text that are parsed
// to tell a command from an answer; past it every one-word line is
// withheld.
const maxAnswerChecks = 64

// withholdAnswers replaces every line of typed text that is an answer
// rather than a command with typedAnswer. An answer is a line of one word
// (no blank or tab inside) that does nothing detection looks for; this is
// decided here, not by the parser, whose test for a bare word is about
// finding commands and keeps any word with a shell character in it.
func (r *run) withholdAnswers(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	checks := 0
	for len(text) > 0 {
		line, end := text, ""
		if i := strings.IndexAny(text, "\r\n"); i >= 0 {
			line, end, text = text[:i], text[i:i+1], text[i+1:]
		} else {
			text = ""
		}
		if w := strings.Trim(line, " \t"); printable(w) && !strings.ContainsAny(w, " \t") {
			checks++
			if checks > maxAnswerChecks || !oneWordCommand(w, r.dialectHint()) {
				line = typedAnswer
			}
		}
		b.WriteString(line)
		b.WriteString(end)
	}
	return b.String()
}

// oneWordCommand reports a line of one word that is a command detection
// looks for: shell analysis finds a download, a pipe into an interpreter,
// inline or decoded code, an install, or anything of its semantic
// categories (destructive, persistence, defense evasion, credential
// access, exfiltration, network tools, reconnaissance, privilege, git),
// or the word runs a program by a relative or home path ("./x", "../x",
// "~/x") or by an absolute path of more than one part ("/opt/x/run").
// Variable expansions and separators alone do not make a command: a
// password holds them as often.
func oneWordCommand(w string, hint shellx.Dialect) bool {
	if strings.HasPrefix(w, "./") || strings.HasPrefix(w, "../") || strings.HasPrefix(w, "~/") ||
		len(w) > 1 && w[0] == '/' && strings.IndexByte(w[1:], '/') > 0 {
		return true
	}
	f := shellx.Analyze(w, hint)
	return f.Downloads || f.PipeToInterpreter || f.DownloadAndExecute || f.Eval || f.Sudo ||
		len(f.URLs)+len(f.Interpreters)+len(f.Inline)+len(f.Decoded)+len(f.Installs) > 0 ||
		len(f.Destructive)+len(f.Persistence)+len(f.DefenseEvasion)+len(f.CredAccess)+len(f.Exfil) > 0 ||
		len(f.NetTools)+len(f.Recon)+len(f.Privilege)+len(f.GitOps) > 0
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
