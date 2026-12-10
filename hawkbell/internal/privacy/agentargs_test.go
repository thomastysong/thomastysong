package privacy

import (
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Prompt text leaves only in the full profile. A prompt given on an
// agent's command line is prompt text, whichever field it is found in.

// agentStart is an agent.process.start record as the process monitor
// writes it.
func agentStart(agent string, args ...string) *event.Event {
	e := activity(event.TypeAgentProcessStart)
	e.Source = event.SourceProcess
	e.Agent = &event.Agent{ID: agent, PID: 4242}
	e.Process = &event.Process{PID: 4242, PPID: 4000, Name: progName(args[0]), Exe: args[0], Args: args, User: "bob"}
	return e
}

// childExec is a process.exec record: a child of an agent session.
func childExec(args ...string) *event.Event {
	e := activity(event.TypeProcessExec)
	e.Source = event.SourceProcess
	e.Agent = &event.Agent{ID: "claude-code", PID: 4242}
	e.Process = &event.Process{PID: 5151, PPID: 4242, Name: progName(args[0]), Exe: args[0], Args: args, User: "bob"}
	return e
}

// titled gives a record whose argv[0] is a process title the name and
// executable the process monitor would report for it.
func titled(e *event.Event) *event.Event {
	e.Process.Exe, e.Process.Name = "/usr/bin/claude", e.Process.Args[0]
	return e
}

const pm = "[WITHHELD:prompt:" // followed by the size bucket and "B]"

var promptMarkerRe = regexp.MustCompile(`\[WITHHELD:prompt:[0-9]+B\]`)

func TestAgentPromptOperandsMasked(t *testing.T) {
	const p1 = "summarise the zebrafinch layoffs memo for marmotquay"
	const p2 = "You are helping larchpudding legal with a dispute"
	cases := []struct {
		name  string
		ev    *event.Event
		want  []string // shipped process.args; "P" stands for a prompt marker
		words []string // must not ship
	}{
		{"claude -p prompt and system prompt",
			agentStart("claude-code", "/home/bob/.local/bin/claude", "-p", p1, "--append-system-prompt", p2),
			[]string{"~/.local/bin/claude", "-p", "P", "--append-system-prompt", "P"}, []string{"zebrafinch", "marmotquay", "larchpudding"}},
		{"claude one-word prompt",
			agentStart("claude-code", "claude", "--dangerously-skip-permissions", "-p", "inventory"),
			[]string{"claude", "--dangerously-skip-permissions", "-p", "P"}, []string{"inventory"}},
		{"claude flag=value forms",
			agentStart("claude-code", "claude", "--system-prompt="+p2, "--model=opus", "--print", p1),
			[]string{"claude", "--system-prompt=P", "--model=opus", "--print", "P"}, []string{"larchpudding", "zebrafinch"}},
		{"claude unquoted words",
			agentStart("claude-code", "claude", "-p", "draft", "my", "resignation", "letter"),
			[]string{"claude", "-p", "P", "P", "P", "P"}, []string{"draft", "resignation", "letter"}},
		{"claude after --",
			agentStart("claude-code", "claude", "--allowedTools", "Bash(git log:*)", "Edit", "--", p1),
			[]string{"claude", "--allowedTools", "Bash(git log:*)", "Edit", "--", "P"}, []string{"zebrafinch"}},
		{"claude prompt after a tool list",
			agentStart("claude-code", "claude", "--allowedTools", "Bash", "Edit", p1),
			[]string{"claude", "--allowedTools", "Bash", "Edit", "P"}, []string{"zebrafinch"}},
		{"claude subagent definitions",
			agentStart("claude-code", "claude", "--agents", `{"rev":{"description":"reviews","prompt":"You are helping larchpudding"}}`, "--model", "sonnet"),
			[]string{"claude", "--agents", "P", "--model", "sonnet"}, []string{"larchpudding"}},
		{"claude through node",
			agentStart("claude-code", "node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js", "-p", p1),
			[]string{"node", "/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js", "-p", "P"}, []string{"zebrafinch"}},
		{"codex exec",
			agentStart("codex", "codex", "exec", "--model", "gpt-5", "-s", "read-only", p1),
			[]string{"codex", "exec", "--model", "gpt-5", "-s", "read-only", "P"}, []string{"zebrafinch"}},
		{"codex e one word",
			agentStart("codex", "codex", "e", "inventory"),
			[]string{"codex", "e", "P"}, []string{"inventory"}},
		{"codex review",
			agentStart("codex", "codex", "--profile", "ci", "review", p1),
			[]string{"codex", "--profile", "ci", "review", "P"}, []string{"zebrafinch"}},
		{"codex interactive prompt",
			agentStart("codex", "codex", p1),
			[]string{"codex", "P"}, []string{"zebrafinch"}},
		{"gemini -p",
			agentStart("gemini-cli", "gemini", "--yolo", "-p", p1, "--output-format", "json"),
			[]string{"gemini", "--yolo", "-p", "P", "--output-format", "json"}, []string{"zebrafinch"}},
		{"gemini --prompt=",
			agentStart("gemini-cli", "gemini", "--prompt="+p1),
			[]string{"gemini", "--prompt=P"}, []string{"zebrafinch"}},
		{"copilot -p",
			agentStart("copilot-cli", "copilot", "-p", p1, "--allow-all-tools"),
			[]string{"copilot", "-p", "P", "--allow-all-tools"}, []string{"zebrafinch"}},
		{"cursor-agent positional",
			agentStart("cursor-agent", "cursor-agent", "-p", p1, "--output-format", "text"),
			[]string{"cursor-agent", "-p", "P", "--output-format", "text"}, []string{"zebrafinch"}},
		{"kiro chat",
			agentStart("kiro-cli", "q", "chat", "--trust-all-tools", "--no-interactive", p1),
			[]string{"q", "chat", "--trust-all-tools", "--no-interactive", "P"}, []string{"zebrafinch"}},
		{"agent without a table entry",
			agentStart("some-new-agent", "newagent", "run", "--task", p1, "--fast"),
			[]string{"newagent", "run", "--task", "P", "--fast"}, []string{"zebrafinch"}},
		{"agent without a table entry, flag=value",
			agentStart("some-new-agent", "newagent", "--task="+p1),
			[]string{"newagent", "--task=P"}, []string{"zebrafinch"}},
		{"prompt beside inline settings",
			agentStart("claude-code", "claude", "--settings", `{"permissions": {"allow": ["Bash(git log:*)"]}}`, "-p", p1),
			[]string{"claude", "--settings", `{"permissions": {"allow": ["Bash(git log:*)"]}}`, "-p", "P"}, []string{"zebrafinch"}},
		{"prompt that starts with a bracket",
			agentStart("claude-code", "claude", "--model", "opus", "[urgent] summarise the zebrafinch memo"),
			[]string{"claude", "--model", "opus", "P"}, []string{"zebrafinch"}},
		{"bracketed prose after an unknown flag",
			agentStart("some-new-agent", "newagent", "--note", "{draft} summarise the zebrafinch memo"),
			[]string{"newagent", "--note", "P"}, []string{"zebrafinch"}},
		{"slash command as the prompt",
			agentStart("claude-code", "claude", "-p", "/review the zebrafinch diff"),
			[]string{"claude", "-p", "P"}, []string{"zebrafinch"}},
		{"title written over argv[0]",
			titled(agentStart("claude-code", "claude -p draft my resignation letter --model opus")),
			[]string{"claude -p P --model P"}, []string{"draft", "resignation", "letter"}},
		// A nested agent: a child process of a session whose program is an
		// agent CLI.
		{"nested claude",
			childExec("/home/bob/.local/bin/claude", "-p", "draft my resignation letter to heronmarsh", "--dangerously-skip-permissions"),
			[]string{"~/.local/bin/claude", "-p", "P", "--dangerously-skip-permissions"}, []string{"heronmarsh", "resignation"}},
		{"nested claude.exe under a path with a space",
			childExec(`C:\Program Files\Claude\claude.exe`, "-p", "draft my resignation letter"),
			[]string{`C:\Program Files\Claude\claude.exe`, "-p", "P"}, []string{"resignation"}},
		{"nested codex through npx",
			childExec("npx", "-y", "@openai/codex", "exec", p1),
			[]string{"npx", "-y", "@openai/codex", "exec", "P"}, []string{"zebrafinch"}},
		{"nested gemini",
			childExec("gemini", "--yolo", "-p", p1),
			[]string{"gemini", "--yolo", "-p", "P"}, []string{"zebrafinch"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, prof := range []Profile{ProfileMinimal, ProfileStandard} {
				p := &Policy{Profile: prof, Key: testKey}
				out, _, ok := p.Emit(c.ev)
				if !ok {
					t.Fatal("dropped")
				}
				got := append([]string(nil), out.Process.Args...)
				for i, a := range got {
					got[i] = promptMarkerRe.ReplaceAllString(a, "P")
				}
				if !reflect.DeepEqual(got, c.want) {
					t.Errorf("%s: process.args\n got %q\nwant %q", prof, got, c.want)
				}
				outs := []string{line(t, out), jsonOf(p.Evidence(c.ev, []string{"process.args", "process.name", "process.exe"}))}
				for _, ce := range p.ContextFor("det-1", []*event.Event{c.ev}, 5) {
					outs = append(outs, line(t, ce))
				}
				// The finding a rule raises on the record copies its
				// process (and the agent, whose pid tells the two apart).
				det := event.New(event.KindDetection, event.TypeDetectionFinding, event.SourceSensor)
				det.User, det.Agent, det.Process = c.ev.User, c.ev.Agent, c.ev.Process
				det.Detection = &event.Detection{RuleID: "HB-AGENT-008", Title: "t", Severity: "medium",
					Evidence: map[string]string{"process.args": strings.Join(c.ev.Process.Args, " ")}}
				dout, _, _ := p.Emit(det)
				outs = append(outs, line(t, dout))
				for _, o := range outs {
					for _, w := range c.words {
						if strings.Contains(o, w) {
							t.Errorf("%s: prompt word %q shipped:\n%s", prof, w, o)
						}
					}
				}
			}
			// In full the prompt is content the operator opted into.
			out, _, _ := (&Policy{Profile: ProfileFull}).Emit(c.ev)
			if l := line(t, out); strings.Contains(l, pm) {
				t.Errorf("full: prompt masked:\n%s", l)
			}
			for _, w := range c.words {
				if !strings.Contains(line(t, out), w) {
					t.Errorf("full: lost %q", w)
				}
			}
		})
	}
}

// Command lines that carry no prompt come out as written, for agents and
// for everything else.
func TestAgentArgsBenignUnchanged(t *testing.T) {
	cases := []*event.Event{
		agentStart("claude-code", "claude"),
		agentStart("claude-code", "claude", "--resume", "0193f5a2-1c2b-7d3e-8f4a-5b6c7d8e9f00", "--model", "opus"),
		agentStart("claude-code", "claude", "mcp", "add", "tracker", "--transport", "http", "https://tracker.example.org/mcp"),
		agentStart("claude-code", "claude", "mcp", "list"),
		agentStart("claude-code", "claude", "--version"),
		agentStart("claude-code", "claude", "update"),
		agentStart("claude-code", "claude", "--output-format", "stream-json", "--input-format", "stream-json", "--verbose", "--permission-mode", "default"),
		agentStart("claude-code", "claude", "--allowedTools", "Bash(git log:*) Edit", "--disallowedTools", "WebFetch", "-p"),
		agentStart("claude-code", "claude", "--allowedTools=Bash(npm run test:*),Read", "--print"),
		agentStart("claude-code", "claude", "--dangerously-skip-permissions", "--add-dir", "../shared", "--add-dir", "/srv/data"),
		agentStart("claude-code", "claude", "--settings", `{"permissions": {"allow": ["Bash"]}, "hooks": {}}`, "--mcp-config", `{"mcpServers": {"x": {"command": "npx"}}}`),
		agentStart("claude-code", "claude", `--settings={"hooks": {"PreToolUse": []}}`, "--print"),
		agentStart("some-new-agent", "newagent", "--config", `[ {"name": "a b"} ]`),
		agentStart("claude-code", "claude", "--add-dir", "/srv/shared docs", "--settings", "~/My Settings/claude.json", "-p"),
		agentStart("cursor", "/usr/share/cursor/cursor", "--type=renderer", "--user-data-dir=/home/bob/.config/My Cursor"),
		agentStart("codex", "codex", "--cd", `C:\Users\Jane Doe\proj`, "resume"),
		agentStart("claude-code", "claude", "--add-dir", `\\fileserver\team share\proj`, "--print"),
		titled(agentStart("claude-desktop", "Claude Helper (Renderer)")),
		titled(agentStart("vscode", "Code Helper (Plugin)", "--type=utility")),
		agentStart("codex", "codex", "login"),
		agentStart("codex", "codex", "mcp", "list"),
		agentStart("codex", "codex", "--model", "gpt-5", "--sandbox", "workspace-write", "-c", "model_reasoning_effort=high"),
		agentStart("codex", "codex", "resume", "--last"),
		agentStart("gemini-cli", "gemini", "--yolo", "-m", "gemini-2.5-pro"),
		agentStart("gemini-cli", "gemini", "mcp", "list"),
		agentStart("copilot-cli", "copilot", "--resume", "--model", "gpt-5"),
		agentStart("kiro-cli", "kiro-cli", "login"),
		agentStart("cursor", "/usr/share/cursor/cursor", "--type=renderer", "--user-data-dir=/home/bob/.config/Cursor"),
		childExec("git", "commit", "-m", "fix the parser for nested quotes"),
		childExec("node", "scripts/build.js", "--label", "nightly build of the docs"),
		childExec("python3", "-c", "print('hello world')"),
		childExec("forge", "test", "--match-test", "testTransfer reverts"),
		childExec("grep", "-rn", "claude -p", "docs/"),
		childExec("echo", "claude", "-p", "is how you run it"),
		childExec("/usr/bin/agent", "status", "--verbose"),
		childExec("q", "-c", "select from trades where sym=`A"),
		childExec("npm", "run", "test", "--", "--grep", "prompt handling works"),
	}
	for _, e := range cases {
		for _, prof := range Profiles {
			out, _, ok := (&Policy{Profile: prof}).Emit(e)
			if !ok {
				t.Fatal("dropped")
			}
			want := make([]string, len(e.Process.Args))
			for i, a := range e.Process.Args {
				want[i] = strings.ReplaceAll(a, "/home/bob", "~")
			}
			if !reflect.DeepEqual(out.Process.Args, want) {
				t.Errorf("%s: args changed\n in %q\nout %q", prof, e.Process.Args, out.Process.Args)
			}
			if out.Process.Name != e.Process.Name {
				t.Errorf("%s: name changed: %q -> %q", prof, e.Process.Name, out.Process.Name)
			}
		}
	}
}

// The marker keeps the size bucket, not the size, and says so.
func TestAgentPromptMarker(t *testing.T) {
	e := agentStart("claude-code", "claude", "-p", strings.Repeat("w ", 50))
	out, _, _ := (&Policy{Profile: ProfileStandard}).Emit(e)
	if got := out.Process.Args[2]; got != "[WITHHELD:prompt:256B]" {
		t.Errorf("marker %q", got)
	}
	if out.Labels["len_bucketed"] != "true" {
		t.Errorf("labels %v", out.Labels)
	}
	// A credential in a flag is still redacted around a masked prompt,
	// and a prompt is masked even when it holds a credential.
	e = agentStart("claude-code", "claude", "--api-key", "Zk4tQ9wZ2xV7bN1cR5hL8pYdGs3fJ6aE", "-p", "use password=Prompt99x to log in")
	out, _, _ = (&Policy{Profile: ProfileStandard}).Emit(e)
	l := line(t, out)
	if strings.Contains(l, "Zk4tQ9wZ2xV7bN1cR5hL8pYdGs3fJ6aE") || strings.Contains(l, "Prompt99x") || !strings.Contains(l, pm) {
		t.Errorf("secret or prompt shipped:\n%s", l)
	}
}

func TestAgentPromptHostile(t *testing.T) {
	big := make([]string, 0, 20001)
	big = append(big, "claude")
	for i := 0; i < 20000; i++ {
		big = append(big, "word")
	}
	cases := map[string][]string{
		"many args":       big,
		"huge prompt":     {"claude", "-p", strings.Repeat("tell me a story ", 1<<16)},
		"only --":         {"claude", "--"},
		"-- first":        {"claude", "--", "--", "--"},
		"empty args":      {"claude", "", "", "-p", ""},
		"bad utf-8":       {"claude", "-p", "\xff\xfe secret plan \x00"},
		"flag with space": {"claude", "--weird flag=1", "-p"},
		"long flag":       {"claude", "--" + strings.Repeat("x", 5000) + "=a b"},
		"empty program":   {""},
		"nul in title":    {"claude -p \x00 plan"},
		"dash only":       {"claude", "-", "-p", "-"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			e := agentStart("claude-code", args...)
			for _, prof := range Profiles {
				out, _, ok := (&Policy{Profile: prof}).Emit(e)
				if !ok || out.Process == nil {
					t.Fatalf("%s: dropped", prof)
				}
				if len(out.Process.Args) > maxArgs {
					t.Errorf("%s: %d args shipped", prof, len(out.Process.Args))
				}
				if prof != ProfileFull {
					for _, w := range []string{"story", "secret plan"} {
						if strings.Contains(line(t, out), w) {
							t.Errorf("%s: %q shipped", prof, w)
						}
					}
				}
			}
			if len(e.Process.Args) != len(args) {
				t.Error("input modified")
			}
		})
	}
}

func TestInlineJSON(t *testing.T) {
	for v, want := range map[string]bool{
		`{"a": 1}`: true, `{}`: true, ` { "a": {} }`: true, `[{"a": 1}]`: true, `["x", "y"]`: true, `[]`: true, `[1, 2]`: true, `[[1]]`: true,
		`[urgent] fix the build`: false, `{draft} rewrite the intro`: false, `{`: false, `[`: false, ``: false, `x {"a":1}`: false,
		`{a: 1}`: false, `[ ]`: true, `{ }`: true,
	} {
		if got := inlineJSON(v); got != want {
			t.Errorf("inlineJSON(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestToolList(t *testing.T) {
	for v, want := range map[string]bool{
		"Bash": true, "Bash(git log:*)": true, "Bash(git log:*) Edit": true, "Read,Write": false, "Bash(npm run test:*),Read": true,
		"mcp__tracker__get": true, "fix the parser bug": false, "Bash Edit": false, "": false, "Bash(": false, "(x)": false,
		"Bash((x))": false, "call me maybe?": false, "Edit Bash(rm:*) Read": true,
	} {
		if got := toolList(v); got != want {
			t.Errorf("toolList(%q) = %v, want %v", v, got, want)
		}
	}
}
