package privacy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// An agent installed by npm or pip is a script: /proc/<pid>/cmdline shows
// the interpreter first ("node /usr/local/bin/codex exec ...", "python3
// ~/.local/bin/aider --message ..."), a module run shows "python3 -m
// aider", and a package runner shows "uvx llm ...". Each is an agent's
// command line, and its prompt operands are masked like those of the
// agent started by name. Prompt words are built at run time.

// execOf is a process.exec record of a process that is not the session's
// agent itself (a nested agent, or a child of the session).
func execOf(args ...string) *event.Event {
	e := activity(event.TypeProcessExec)
	e.Source = event.SourceProcess
	e.Agent = &event.Agent{ID: "claude-code", PID: 4242}
	e.Process = &event.Process{PID: 5151, PPID: 4242, Name: progName(args[0]), Exe: args[0], Args: args, User: "bob"}
	return e
}

func maskedArgs(t *testing.T, p *Policy, e *event.Event) ([]string, string) {
	t.Helper()
	out, _, ok := p.Emit(e)
	if !ok || out.Process == nil {
		t.Fatal("dropped")
	}
	got := append([]string(nil), out.Process.Args...)
	for i, a := range got {
		got[i] = promptMarkerRe.ReplaceAllString(a, "P")
	}
	return got, line(t, out)
}

func TestAgentPromptLaunchedThroughInterpreterOrRunner(t *testing.T) {
	en := "Pq" + "fix the login page and push to main"
	one := "Pq" + "inventory"
	cases := []struct {
		name string
		ev   *event.Event
		want []string
	}{
		{"node + npm bin claude", execOf("node", "/usr/local/bin/claude", "-p", en), []string{"node", "/usr/local/bin/claude", "-p", "P"}},
		{"node + npm bin claude, one word", execOf("node", "/usr/local/bin/claude", "-p", one), []string{"node", "/usr/local/bin/claude", "-p", "P"}},
		{"node + npm bin codex", execOf("node", "/usr/local/bin/codex", "exec", en), []string{"node", "/usr/local/bin/codex", "exec", "P"}},
		{"node + npm bin gemini", execOf("/opt/node22/bin/node", "/home/bob/.npm-global/bin/gemini", "-p", en),
			[]string{"/opt/node22/bin/node", "~/.npm-global/bin/gemini", "-p", "P"}},
		{"node options before the script", execOf("node", "--max-old-space-size=4096", "-r", "./trace.js", "/usr/local/bin/claude", "-p", en),
			[]string{"node", "--max-old-space-size=4096", "-r", "./trace.js", "/usr/local/bin/claude", "-p", "P"}},
		{"bun + script", execOf("bun", "/usr/local/bin/codex.js", "exec", en), []string{"bun", "/usr/local/bin/codex.js", "exec", "P"}},
		{"python console script aider", execOf("/usr/bin/python3", "/home/bob/.local/bin/aider", "--message", en),
			[]string{"/usr/bin/python3", "~/.local/bin/aider", "--message", "P"}},
		{"pipx venv python aider", execOf("/home/bob/.local/pipx/venvs/aider-chat/bin/python", "/home/bob/.local/bin/aider", "--message", en),
			[]string{"~/.local/pipx/venvs/aider-chat/bin/python", "~/.local/bin/aider", "--message", "P"}},
		{"python console script llm", execOf("python3.12", "/home/bob/.local/bin/llm", en), []string{"python3.12", "~/.local/bin/llm", "P"}},
		{"python console script gptme", execOf("python3", "/home/bob/.local/bin/gptme", en), []string{"python3", "~/.local/bin/gptme", "P"}},
		{"python -m aider --message", execOf("python3", "-m", "aider", "--message", en), []string{"python3", "-m", "aider", "--message", "P"}},
		{"python -u -m aider -m", execOf("python3", "-u", "-m", "aider", "-m", en), []string{"python3", "-u", "-m", "aider", "-m", "P"}},
		{"uvx llm", execOf("uvx", "llm", en), []string{"uvx", "llm", "P"}},
		{"uvx llm with a version", execOf("uvx", "llm@0.19", one), []string{"uvx", "llm@0.19", "P"}},
		{"uvx --from aider-chat aider", execOf("uvx", "--from", "aider-chat", "aider", "--message", en),
			[]string{"uvx", "--from", "aider-chat", "aider", "--message", "P"}},
		{"uv tool run llm", execOf("uv", "tool", "run", "llm", en), []string{"uv", "tool", "run", "llm", "P"}},
		{"pipx run aider-chat", execOf("pipx", "run", "aider-chat", "--message", en), []string{"pipx", "run", "aider-chat", "--message", "P"}},
		{"npx gemini-cli", execOf("npx", "-y", "@google/gemini-cli@latest", "-p", en), []string{"npx", "-y", "@google/gemini-cli@latest", "-p", "P"}},
		{"pnpm dlx opencode", execOf("pnpm", "dlx", "opencode-ai", "run", en), []string{"pnpm", "dlx", "opencode-ai", "run", "P"}},
		{"bunx auggie", execOf("bunx", "@augmentcode/auggie", "--print", en), []string{"bunx", "@augmentcode/auggie", "--print", "P"}},
		// The record says the process is the agent: the module pair is
		// still not the prompt.
		{"agent start through python -m", agentStart("aider", "python3", "-m", "aider", "-m", en), []string{"python3", "-m", "aider", "-m", "P"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, prof := range []Profile{ProfileMinimal, ProfileStandard} {
				p := &Policy{Profile: prof, Key: testKey}
				got, l := maskedArgs(t, p, c.ev)
				if !reflect.DeepEqual(got, c.want) {
					t.Errorf("%s: process.args\n got %q\nwant %q", prof, got, c.want)
				}
				if strings.Contains(l, "Pq") {
					t.Errorf("%s: prompt shipped:\n%s", prof, l)
				}
				ev := jsonOf(p.Evidence(c.ev, []string{"process.args", "process.name"}))
				if strings.Contains(ev, "Pq") {
					t.Errorf("%s: prompt shipped in evidence: %s", prof, ev)
				}
			}
			out, _, _ := (&Policy{Profile: ProfileFull}).Emit(c.ev)
			if l := line(t, out); strings.Contains(l, pm) || !strings.Contains(l, "Pq") {
				t.Errorf("full: prompt masked or lost:\n%s", l)
			}
		})
	}
}

// Prose with no ASCII white space: Chinese and Japanese prompts, or words
// joined by a no-break or ideographic space. An agent without a table
// entry cannot say which operand is the prompt; an operand with a run of
// several non-ASCII letters is prose, like one with a space in it.
func TestAgentPromptWithoutASCIISpaces(t *testing.T) {
	cjk := "修复登录页面" + "Pq" + "的错误并提交到主分支"
	ja := "ログインページの" + "Pq" + "バグを直して"
	nbsp := strings.ReplaceAll("Pq"+"fix the login page", " ", " ")
	ideo := strings.ReplaceAll("Pq"+"fix the login page", " ", "　")
	cases := []struct {
		name string
		ev   *event.Event
		want []string
	}{
		{"gptme cjk", execOf("gptme", cjk), []string{"gptme", "P"}},
		{"auggie --print cjk", execOf("auggie", "--print", cjk), []string{"auggie", "--print", "P"}},
		{"codebuff japanese", execOf("codebuff", ja), []string{"codebuff", "P"}},
		{"untabled flag=value cjk", agentStart("some-new-agent", "newagent", "--task="+cjk), []string{"newagent", "--task=P"}},
		{"untabled later operand cjk", agentStart("some-new-agent", "newagent", "run", "fast", cjk), []string{"newagent", "run", "fast", "P"}},
		{"untabled no-break spaces", agentStart("some-new-agent", "newagent", "run", nbsp), []string{"newagent", "run", "P"}},
		{"tabled ideographic spaces", agentStart("codex", "codex", "--model", "gpt-5", "resume", ideo), []string{"codex", "--model", "gpt-5", "resume", "P"}},
		{"tabled prose after a tool list", agentStart("claude-code", "claude", "--allowedTools", "Bash", cjk), []string{"claude", "--allowedTools", "Bash", "P"}},
		{"nested claude cjk", execOf("claude", "-p", cjk), []string{"claude", "-p", "P"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, prof := range []Profile{ProfileMinimal, ProfileStandard} {
				got, l := maskedArgs(t, &Policy{Profile: prof, Key: testKey}, c.ev)
				if !reflect.DeepEqual(got, c.want) {
					t.Errorf("%s: process.args\n got %q\nwant %q", prof, got, c.want)
				}
				if strings.Contains(l, "Pq") {
					t.Errorf("%s: prompt shipped:\n%s", prof, l)
				}
			}
		})
	}
}

// A title written over argv[0] that starts with the agent's own name is
// the agent's command line, with or without a switch in it.
func TestAgentTitleWithoutSwitch(t *testing.T) {
	en := "Pq" + "fix the login page and push to main"
	for _, e := range []*event.Event{
		titled(execOf("claude " + en)),
		titled(agentStart("claude-code", "claude "+en)),
		titled(execOf("codex exec " + en)),
		titled(execOf("claude fix src/" + "Pq" + "parser.go")),
	} {
		for _, prof := range []Profile{ProfileMinimal, ProfileStandard} {
			p := &Policy{Profile: prof, Key: testKey}
			out, _, _ := p.Emit(e)
			l := line(t, out)
			if strings.Contains(l, "Pq") || !strings.Contains(out.Process.Name, pm) || !strings.Contains(out.Process.Args[0], pm) {
				t.Errorf("%s: %q: title not masked:\n%s", prof, e.Process.Args[0], l)
			}
			if ev := jsonOf(p.Evidence(e, []string{"process.args", "process.name"})); strings.Contains(ev, "Pq") {
				t.Errorf("%s: %q: prompt in evidence: %s", prof, e.Process.Args[0], ev)
			}
		}
	}
}

// What only looks like these stays as written: a script or module that is
// not an agent, inline code, runners of other packages, a title that is a
// program name, a plain subcommand, a path or name in another script.
func TestAgentLaunchBenignUnchanged(t *testing.T) {
	cases := []*event.Event{
		execOf("git", "commit", "-m", "fix the parser for nested quotes"),
		execOf("python3", "-m", "pytest", "-k", "test login page", "tests/"),
		execOf("python3", "/home/bob/proj/manage.py", "shell", "-c", "print('a b')"),
		execOf("node", "-e", "console.log('claude -p is how you run it')"),
		execOf("node", "--require", "claude", "server.js", "--title", "my server"),
		execOf("npx", "prettier", "--write", "my notes.md"),
		execOf("npx", "-c", "codex exec hello world"),
		execOf("uvx", "ruff", "check", "src dir"),
		execOf("uv", "run", "pytest", "-k", "a b"),
		execOf("pipx", "install", "aider-chat"),
		execOf("npm", "exec", "--", "eslint", "my file.js"),
		execOf("bun", "run", "build", "--outdir", "my dist"),
		execOf("deno", "run", "-A", "main.ts", "hello world"),
		execOf("cat", "修复登录页面的错误并提交到主分支.txt"),
		execOf("python3", "/home/bob/.local/bin/aider-like", "--message", "a b"),
		agentStart("claude-code", "claude", "--add-dir", "/srv/项目/文档资料", "-p"),
		agentStart("claude-code", "claude", "mcp", "add", "服务器名称", "--transport", "http", "https://tracker.example.org/mcp"),
		titled(agentStart("claude-code", "claude mcp list")),
		titled(agentStart("claude-desktop", "Claude Helper (Renderer)")),
		titled(execOf("Claude Code Helper")),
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

func TestAgentLaunchHostile(t *testing.T) {
	many := []string{"node"}
	for i := 0; i < 20000; i++ {
		many = append(many, "-r", "x")
	}
	many = append(many, "/usr/local/bin/claude", "-p", "Pq secret plan")
	cases := map[string][]string{
		"many interpreter options": many,
		"module at the end":        {"python3", "-m"},
		"runner flag at the end":   {"npx", "-p"},
		"uv without run":           {"uv", "tool"},
		"pipx alone":               {"pipx"},
		"runner then --":           {"uvx", "--"},
		"huge cjk":                 {"gptme", strings.Repeat("修复登录页面", 1<<14)},
		"huge script path":         {"node", strings.Repeat("/a", 1<<16) + "/claude", "-p", "Pq secret plan"},
		"bad utf-8":                {"gptme", "\xe4\xbf\xae\xe5\xa4\x8d\xff\xfe\xe7\x99\xbb"},
		"title of spaces":          {"claude      "},
		"nbsp only":                {"gptme", "  "},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			e := execOf(args...)
			for _, prof := range Profiles {
				out, _, ok := (&Policy{Profile: prof}).Emit(e)
				if !ok || out.Process == nil {
					t.Fatalf("%s: dropped", prof)
				}
				if len(out.Process.Args) > maxArgs {
					t.Errorf("%s: %d args shipped", prof, len(out.Process.Args))
				}
			}
			if len(e.Process.Args) != len(args) {
				t.Error("input modified")
			}
		})
	}
}
