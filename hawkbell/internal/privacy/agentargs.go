package privacy

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Prompt text on an agent's command line.
//
// A headless run hands the agent its prompt as an argument ("claude -p
// '<prompt>'", "codex exec '<prompt>'", "gemini -p '<prompt>'"), and an
// agent that starts another agent does the same. The process monitor
// records the argument vector, so without this pass the prompt would ship
// in process.args: with every agent.process.start in the standard profile,
// and inside any finding raised on such a process in minimal. Prompt text
// leaves only in the full profile, so outside it the prompt operands of an
// agent's command line are replaced by a marker that keeps their size
// bucket. Rules have already run on the complete vector by then.
//
// Three layers, most specific first:
//
//   - per agent, the flags whose value is the prompt, the subcommands that
//     take one, and whether a bare first operand is one (agentCLIs);
//   - for every agent, the value of a flag named like a prompt, and
//     everything after "--";
//   - for every agent, any other operand or flag value that contains white
//     space (Unicode white space included: no-break and ideographic
//     spaces). A prompt is prose; subcommands, model names, paths and
//     switches almost never contain a space. The price is a path with a
//     space in it, which is masked on agent command lines. For an agent
//     without a table entry, an operand with a run of several non-ASCII
//     letters and no path separator is prose too: Chinese and Japanese
//     are written without spaces.
//
// An agent's command line is recognised by the record (the process is the
// agent), by the program's name, by an agent's package path among the
// leading arguments, and through an interpreter or a package runner: the
// script an interpreter runs ("node /usr/local/bin/codex", "python3
// ~/.local/bin/aider"), the module after "python -m", and the package a
// runner runs ("npx @google/gemini-cli", "uvx llm", "pipx run
// aider-chat"). The launcher's own words up to and including the agent's
// are never masked ("-m aider" is not aider's "-m <message>"). A title
// written over argv[0] counts when it has a switch in it or starts with an
// agent's own program name ("claude fix the parser").
//
// What is not covered: a one-word prompt of an agent without a table entry
// ("someagent run inventory"), a script whose name is not the agent's
// ("node ~/tools/run.js"), and prompts inside a shell command line ("sh -c
// 'claude -p ...'"), which is a command line and is redacted as one.

// agentCLI says how one agent's command line carries prompt text. The
// flag and subcommand names for claude-code, codex, gemini-cli, copilot-cli,
// cursor-agent and kiro-cli follow the sources cited in
// internal/procmon/traits.go; the other entries are from each tool's help
// text as remembered, not re-read, which is why nothing below depends on
// them being complete.
type agentCLI struct {
	promptFlags []string // flags whose value is prompt text
	keepFlags   []string // flags whose value is kept: model, mode, session, tool lists
	listFlags   []string // keep flags that take every operand up to the next flag
	positional  bool     // a bare first operand is the prompt
	promptSubs  []string // subcommands whose operands are the prompt
	plainSubs   []string // subcommands whose operands are not prompts
}

// commonPromptFlags carry prompt text whatever the agent.
var commonPromptFlags = []string{
	"--prompt", "--prompt-interactive", "--system-prompt", "--append-system-prompt",
	"--message", "--instructions", "--system",
}

var agentCLIs = map[string]agentCLI{
	"claude-code": {
		promptFlags: []string{"--agents"}, // JSON that defines subagents, prompts included
		keepFlags: []string{"--model", "--permission-mode", "--output-format", "--input-format", "--allowedTools", "--allowed-tools",
			"--disallowedTools", "--disallowed-tools", "--tools", "--add-dir", "-r", "--resume", "--session-id", "--plugin-dir",
			"--fallback-model", "--max-turns", "--setting-sources", "--permission-prompt-tool", "--settings", "--mcp-config",
			"--system-prompt-file", "--append-system-prompt-file"},
		listFlags: []string{"--allowedTools", "--allowed-tools", "--disallowedTools", "--disallowed-tools", "--tools", "--add-dir",
			"--mcp-config", "--plugin-dir"},
		positional: true,
		plainSubs: []string{"mcp", "config", "update", "doctor", "install", "plugin", "plugins", "setup-token", "agents",
			"auto-mode", "migrate-installer", "remote-control", "completion", "help"},
	},
	"codex": {
		keepFlags: []string{"-c", "--config", "-m", "--model", "-p", "--profile", "-C", "--cd", "-s", "--sandbox",
			"-a", "--ask-for-approval", "-i", "--image", "--enable", "--disable", "--local-provider", "--add-dir",
			"--output-schema", "-o", "--output-last-message", "--color"},
		positional: true,
		promptSubs: []string{"exec", "e", "review"},
		plainSubs: []string{"login", "logout", "mcp", "mcp-server", "app-server", "completion", "sandbox", "debug", "apply", "a",
			"resume", "fork", "cloud", "features", "help"},
	},
	"gemini-cli": {
		promptFlags: []string{"-p", "-i"},
		keepFlags:   []string{"-m", "--model", "--output-format", "-o", "--approval-mode", "--allowed-tools", "--allowed-mcp-server-names", "-e", "--extensions", "--include-directories"},
		listFlags:   []string{"--allowed-tools", "--allowed-mcp-server-names", "-e", "--extensions", "--include-directories"},
		positional:  true,
		plainSubs:   []string{"mcp", "extensions", "extension", "skills", "hooks", "update", "help"},
	},
	"qwen-code": {
		promptFlags: []string{"-p", "-i"},
		keepFlags:   []string{"-m", "--model", "--output-format", "--approval-mode", "--allowed-tools"},
		positional:  true,
		plainSubs:   []string{"mcp", "extensions", "help"},
	},
	"copilot-cli": {
		promptFlags: []string{"-p", "-i", "--interactive"},
		keepFlags:   []string{"--model", "--allow-tool", "--deny-tool", "--add-dir", "--resume", "--log-level", "--agent"},
	},
	"cursor-agent": {
		keepFlags:  []string{"--model", "-m", "--output-format", "--resume"},
		positional: true,
		plainSubs:  []string{"login", "logout", "status", "update", "mcp", "ls", "resume", "help", "whoami", "models", "about"},
	},
	"kiro-cli": {
		keepFlags:  []string{"--agent", "--model", "--trust-tools"},
		promptSubs: []string{"chat"},
		plainSubs:  []string{"login", "logout", "doctor", "settings", "mcp", "update", "whoami", "agent", "help"},
	},
	"opencode": {
		promptFlags: []string{"-p"},
		keepFlags:   []string{"-m", "--model", "--agent", "-s", "--session", "--format", "--port", "--hostname"},
		promptSubs:  []string{"run"},
		plainSubs:   []string{"auth", "serve", "web", "models", "upgrade", "agent", "mcp", "github", "stats", "export", "import", "attach", "acp", "session"},
	},
	"amp":   {promptFlags: []string{"-x", "--execute"}},
	"goose": {promptFlags: []string{"-t", "--text"}},
	"aider": {promptFlags: []string{"-m", "--msg"}, keepFlags: []string{"--model", "--edit-format", "--weak-model", "--editor-model"}},
	"llm-cli": {
		promptFlags: []string{"-s"},
		keepFlags:   []string{"-m", "--model", "-o", "--option", "-t", "--template", "-c", "--cid", "--conversation"},
		positional:  true,
		plainSubs: []string{"models", "keys", "logs", "templates", "aliases", "install", "uninstall", "plugins", "embed",
			"embed-multi", "embed-models", "collections", "similar", "tools", "schemas", "fragments", "chat", "help"},
	},
}

// agentByBinary maps a program name to its agent, for a process that is an
// agent CLI started by another program (a nested agent): its record names
// the session it was started from, not what it is. Only names that are
// not also ordinary tools are listed ("agent", "q", "forge", "pi" are
// not): masking is by white space for these, and "forge test --match-test
// 'a b'" must stay as written.
var agentByBinary = map[string]string{
	"claude": "claude-code", "codex": "codex", "gemini": "gemini-cli", "qwen": "qwen-code", "copilot": "copilot-cli",
	"cursor-agent": "cursor-agent", "kiro-cli": "kiro-cli", "kiro-cli-chat": "kiro-cli", "opencode": "opencode",
	"goose": "goose", "aider": "aider", "amp": "amp", "llm": "llm-cli", "cline": "cline-cli", "kilo": "kilo-cli",
	"kilocode": "kilo-cli", "auggie": "auggie", "gptme": "gptme", "openhands": "openhands", "codebuff": "codebuff",
	"agy": "antigravity-cli",
}

// agentPackagePaths mark an agent started through an interpreter or a
// package runner ("node .../@anthropic-ai/claude-code/cli.js", "npx
// @openai/codex"); separators are compared as "/".
var agentPackagePaths = map[string]string{
	"@anthropic-ai/claude-code":        "claude-code",
	"claude_agent_sdk/_bundled/claude": "claude-code",
	"@openai/codex":                    "codex",
	"@google/gemini-cli":               "gemini-cli",
	"@github/copilot":                  "copilot-cli",
	"@qwen-code/qwen-code":             "qwen-code",
}

// agentRunnerPackages are the npm and PyPI packages of the agents above,
// as a package runner names them ("uvx llm", "pipx run aider-chat", "npx
// opencode-ai"), from the packages lists in
// internal/catalog/data/agents.yaml. Scoped npm names in agentPackagePaths
// count as well.
var agentRunnerPackages = map[string]string{
	"@anthropic-ai/claude-code": "claude-code", "@openai/codex": "codex", "@google/gemini-cli": "gemini-cli",
	"@github/copilot": "copilot-cli", "@qwen-code/qwen-code": "qwen-code", "opencode-ai": "opencode",
	"@opencode/cli": "opencode", "@kilocode/cli": "kilo-cli", "cline": "cline-cli", "@ampcode/cli": "amp",
	"@sourcegraph/amp": "amp", "@augmentcode/auggie": "auggie", "aider-chat": "aider", "openhands": "openhands",
	"openhands-ai": "openhands", "@openhands/agent-canvas": "openhands", "codebuff": "codebuff", "gptme": "gptme",
	"llm": "llm-cli",
}

// launchInterpreters run a script or a module named by an operand; the
// names follow the catalog's builtinInterpreters
// (internal/catalog/vocab.go), versioned Pythons ("python3.12") included.
var launchInterpreters = map[string]bool{
	"node": true, "nodejs": true, "bun": true, "deno": true, "tsx": true, "ts-node": true,
	"python": true, "python2": true, "python3": true, "pythonw": true, "py": true, "pypy": true, "pypy3": true,
}

// launchRunners run a package by name after these subcommand words (the
// catalog's launchers, internal/catalog/vocab.go, without containers).
var launchRunners = map[string][][]string{
	"npx": {nil}, "bunx": {nil}, "pnpx": {nil}, "uvx": {nil}, "pipx": {{"run"}},
	"uv": {{"tool", "run"}, {"run"}}, "pnpm": {{"dlx"}}, "yarn": {{"dlx"}}, "npm": {{"exec"}}, "bun": {{"x"}},
}

var (
	// interpreter options that take the next argument
	interpValueFlags = map[string]bool{"-r": true, "--require": true, "--import": true, "--loader": true,
		"--experimental-loader": true, "-C": true, "--conditions": true, "--title": true, "--env-file": true,
		"-W": true, "-X": true}
	// interpreter options after which the code is inline: there is no script
	interpCodeFlags = map[string]bool{"-e": true, "--eval": true, "-p": true, "--print": true, "-c": true}
	// runner options that take the next argument; the starred ones name
	// the package explicitly
	runnerValueFlags = map[string]bool{"-p": true, "--package": true, "--from": true, "--spec": true, "--with": true,
		"--python": true, "--index-url": true, "--extra-index-url": true, "--registry": true, "--cache": true}
	runnerPackageFlags = map[string]bool{"-p": true, "--package": true, "--from": true, "--spec": true}
	runnerCodeFlags    = map[string]bool{"-c": true, "--call": true}
)

// maxLaunchScan bounds the arguments read for a launcher's own words.
const maxLaunchScan = 16

// maxPromptScan bounds the arguments read for prompt operands; argsStr
// keeps no more than maxArgs anyway.
const maxPromptScan = maxArgs + 1

// promptMarker replaces a prompt operand of n bytes.
func (r *run) promptMarker(n int) string {
	return "[WITHHELD:prompt:" + strconv.Itoa(r.length(n)) + "B]"
}

// agentOfProcess returns the agent whose command line args is, and whether
// it is one. The record says so when the process is the agent itself (an
// agent.process.start, or any record whose agent pid is the process's
// own, which survives the copy into a finding); otherwise the program
// name or an agent's package path among the leading arguments does.
func agentOfProcess(e *event.Event, args []string) (string, bool) {
	id, _, ok := agentLaunch(e, args)
	return id, ok
}

// agentLaunch is agentOfProcess that also returns the index of the first
// argument the agent itself reads: past an interpreter's or a runner's own
// words and the agent's script, module or package name.
func agentLaunch(e *event.Event, args []string) (string, int, bool) {
	if e == nil || len(args) == 0 {
		return "", 1, false
	}
	launchID, start, launched := launchedAgent(args)
	if !launched {
		start = 1
	}
	if e.Agent != nil && e.Process != nil {
		if e.Type == event.TypeAgentProcessStart || (e.Agent.PID != 0 && e.Agent.PID == e.Process.PID) {
			return e.Agent.ID, start, true
		}
	}
	prog := args[0]
	if isTitle(prog) {
		prog = prog[:strings.IndexAny(prog, " \t")]
	}
	if id, ok := agentByBinary[progName(prog)]; ok {
		return id, 1, true
	}
	if launched {
		return launchID, start, true
	}
	for i := 0; i < len(args) && i < 4; i++ {
		if a := args[i]; len(a) <= 4096 && strings.ContainsAny(a, `/\`) {
			norm := strings.ReplaceAll(a, `\`, "/")
			for p, id := range agentPackagePaths {
				if strings.Contains(norm, p) {
					return id, 1, true
				}
			}
		}
	}
	return "", 1, false
}

// launchedAgent recognises an agent started through an interpreter or a
// package runner, and returns the index of the argument after the
// agent's script, module or package. It reads at most maxLaunchScan
// arguments.
func launchedAgent(args []string) (string, int, bool) {
	if len(args) < 2 {
		return "", 0, false
	}
	prog := progName(args[0])
	for _, sub := range launchRunners[prog] {
		if id, next, ok := runnerAgent(args, sub); ok {
			return id, next, true
		}
	}
	if launchInterpreters[prog] || (strings.HasPrefix(prog, "python") && versionSuffix(prog[len("python"):])) {
		return scriptAgent(args, prog)
	}
	return "", 0, false
}

func versionSuffix(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(s[i] >= '0' && s[i] <= '9') && s[i] != '.' {
			return false
		}
	}
	return true
}

// scriptAgent reads an interpreter's command line: its options, then the
// script ("node /usr/local/bin/codex"), or the module after -m ("python3 -m
// aider"). Inline code (-e, -c) has no script.
func scriptAgent(args []string, prog string) (string, int, bool) {
	sub := false
	for i := 1; i < len(args) && i <= maxLaunchScan; i++ {
		a := args[i]
		switch {
		case a == "":
			continue
		case a == "-m" && prog != "node" && prog != "nodejs" && prog != "bun" && prog != "deno":
			if i+1 >= len(args) {
				return "", 0, false
			}
			mod := strings.ToLower(args[i+1])
			if j := strings.IndexByte(mod, '.'); j > 0 {
				mod = mod[:j]
			}
			id, ok := agentByBinary[mod]
			return id, i + 2, ok
		case a == "--":
			if i+1 >= len(args) {
				return "", 0, false
			}
			id, ok := scriptName(args[i+1])
			return id, i + 2, ok
		case strings.HasPrefix(a, "-"):
			flag, _, hasVal := strings.Cut(a, "=")
			if interpCodeFlags[flag] {
				return "", 0, false
			}
			if !hasVal && interpValueFlags[flag] {
				i++
			}
			continue
		case !sub && a == "run" && (prog == "deno" || prog == "bun"):
			sub = true
			continue
		}
		id, ok := scriptName(a)
		return id, i + 1, ok
	}
	return "", 0, false
}

// scriptName names the agent a script path is: the program name with a
// script extension stripped, or an agent's package path.
func scriptName(a string) (string, bool) {
	if len(a) > 4096 {
		return "", false
	}
	name := progName(a)
	for _, ext := range []string{".js", ".mjs", ".cjs", ".ts", ".py", ".pyw"} {
		name = strings.TrimSuffix(name, ext)
	}
	if id, ok := agentByBinary[name]; ok {
		return id, true
	}
	norm := strings.ReplaceAll(a, `\`, "/")
	for p, id := range agentPackagePaths {
		if strings.Contains(norm, p) {
			return id, true
		}
	}
	return "", false
}

// runnerAgent reads a package runner's command line after the subcommand
// words sub: its options, then the package ("npx -y @openai/codex", "uvx
// llm@0.19"). A package named by --from, -p or --spec is the agent's when
// the operand after it is its command ("uvx --from aider-chat aider").
func runnerAgent(args []string, sub []string) (string, int, bool) {
	rest := 1
	for _, word := range sub {
		j := rest
		for j < len(args) && j-rest < 8 && strings.HasPrefix(args[j], "-") {
			j++
		}
		if j >= len(args) || args[j] != word {
			return "", 0, false
		}
		rest = j + 1
	}
	named := ""
	for i := rest; i < len(args) && i-rest < maxLaunchScan; i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				if id, ok := packageAgent(args[i+1]); ok {
					return id, i + 2, true
				}
				if named != "" {
					return named, i + 2, true
				}
			}
			return "", 0, false
		}
		if strings.HasPrefix(a, "-") {
			flag, val, hasVal := strings.Cut(a, "=")
			if runnerCodeFlags[flag] {
				return "", 0, false
			}
			if !hasVal && runnerValueFlags[flag] && i+1 < len(args) {
				val, hasVal = args[i+1], true
				i++
			}
			if hasVal && runnerPackageFlags[flag] {
				if id, ok := packageAgent(val); ok {
					named = id
				}
			}
			continue
		}
		if id, ok := packageAgent(a); ok {
			return id, i + 1, true
		}
		if named != "" {
			return named, i + 1, true
		}
		return "", 0, false
	}
	return "", 0, false
}

// packageAgent names the agent a package spec is: "@scope/pkg@1.2.3",
// "pkg@latest", "pkg==1.0", "pkg[extra]>=2".
func packageAgent(spec string) (string, bool) {
	if len(spec) > 256 {
		return "", false
	}
	name := spec
	if strings.HasPrefix(name, "@") {
		if i := strings.LastIndexByte(name, '@'); i > 0 {
			name = name[:i]
		}
	} else if i := strings.IndexAny(name, "=<>!~[@ ;"); i > 0 {
		name = name[:i]
	}
	id, ok := agentRunnerPackages[strings.ToLower(name)]
	return id, ok
}

// maskAgentPrompts returns args with the prompt operands of an agent's
// command line replaced by markers, or args itself when the record's
// process is not an agent or nothing needs masking. args is not modified.
func (r *run) maskAgentPrompts(e *event.Event, args []string) []string {
	id, start, ok := agentLaunch(e, args)
	if !ok {
		return args
	}
	spec, tabled := agentCLIs[id]
	n := len(args)
	if n > maxPromptScan {
		n = maxPromptScan
	}
	var out []string
	set := func(i int, v string) {
		if out == nil {
			out = append([]string(nil), args...)
		}
		out[i] = v
	}
	mask := func(i int) {
		if args[i] != "" {
			set(i, r.promptMarker(len(args[i])))
		}
	}
	// A runtime that writes its title over argv[0] leaves the whole
	// command line there, quotes gone: keep the program and the switches.
	if isTitle(args[0]) {
		set(0, r.maskTitle(args[0]))
	}
	var (
		firstDone bool   // the first bare operand has been seen
		inPrompt  bool   // the prompt's position was reached: bare operands from here on are its words
		keepFlag  string // the keep flag whose value comes next
		afterFlag bool   // the argument before this one was a flag without "=value"
	)
	for i := start; i < n; i++ {
		a := args[i]
		if a == "--" {
			for j := i + 1; j < n; j++ {
				mask(j)
			}
			break
		}
		if flag, val, hasVal := strings.Cut(a, "="); len(flag) > 1 && len(flag) <= 64 && flag[0] == '-' && !hasSpace(flag) {
			keepFlag, afterFlag = "", !hasVal
			switch {
			case isPromptFlag(spec, flag):
				if hasVal {
					if val != "" {
						set(i, flag+"="+r.promptMarker(len(val)))
					}
				} else if i+1 < n && !looksLikeFlag(args[i+1]) {
					mask(i + 1)
					i++
					afterFlag = false
				}
			case hasVal:
				if (hasSpace(val) || !tabled && nonASCIIProse(val)) && !inlineJSON(val) && !pathValue(val) && !(containsStr(spec.keepFlags, flag) && toolList(val)) {
					set(i, flag+"="+r.promptMarker(len(val)))
				}
			case containsStr(spec.keepFlags, flag):
				keepFlag = flag
			}
			continue
		}
		wasFlag := afterFlag
		afterFlag = false
		if wasFlag && inlineJSON(a) {
			// Configuration given inline (--settings '{..}', --mcp-config
			// '{..}'): not a prompt, and what a reviewer of the process
			// needs to see. Credentials in it are redacted like any other
			// argument.
			if !containsStr(spec.listFlags, keepFlag) {
				keepFlag = ""
			}
			continue
		}
		if keepFlag != "" {
			// The value of a keep flag; for a flag that takes a list,
			// every operand up to the next flag. Prose is masked even
			// here: a prompt written after "--allowedTools Bash" is read
			// by the CLI as one more tool, and is a prompt all the same.
			list := containsStr(spec.listFlags, keepFlag)
			if !list {
				keepFlag = ""
			}
			if (hasSpace(a) || (list || !tabled) && nonASCIIProse(a)) && !toolList(a) && !pathValue(a) {
				mask(i)
			}
			continue
		}
		switch {
		case hasSpace(a) || inPrompt:
			mask(i)
		case !tabled && nonASCIIProse(a) && !pathLike(a):
			// Prose without spaces (Chinese, Japanese), for an agent
			// whose table entry cannot say where its prompt is.
			firstDone = true
			mask(i)
		case firstDone || pathLike(a) || isAgentWord(a):
			// Not the prompt: a later operand, a script or package path,
			// the agent's own name behind a package runner.
		case containsStr(spec.promptSubs, a):
			firstDone, inPrompt = true, true
		case containsStr(spec.plainSubs, a):
			firstDone = true
		case spec.positional:
			firstDone, inPrompt = true, true
			mask(i)
		default:
			firstDone = true
		}
	}
	if out == nil {
		return args
	}
	return out
}

// isTitle reports a command line written over argv[0] ("claude -p fix the
// parser"), as opposed to a program path or name with a space in it
// ("C:\Program Files\...", "/Applications/Some App.app/...", "Code Helper
// (Renderer)"): white space, and either a first word that is an agent's
// own program name, written as the agent writes it ("claude fix the
// parser"; "Claude Helper" is not), or no path separator after it and a
// switch among the words.
func isTitle(a string) bool {
	i := strings.IndexAny(a, " \t")
	if i <= 0 {
		return false
	}
	if _, ok := agentByBinary[a[:i]]; ok && strings.TrimLeft(a[i:], " \t") != "" {
		return true
	}
	if strings.ContainsAny(a[i:], `/\`) {
		return false
	}
	return strings.Contains(a[i:], " -") || strings.Contains(a[i:], "\t-")
}

// isAgentLine reports a command line, as one string, whose program is an
// agent CLI.
func isAgentLine(s string) bool {
	if !isTitle(s) {
		return false
	}
	_, ok := agentByBinary[progName(s[:strings.IndexAny(s, " \t")])]
	return ok
}

// maskTitle masks a command line found in argv[0]: the program and every
// word that starts with "-" are kept, each run of other words becomes one
// marker.
func (r *run) maskTitle(title string) string {
	fields := strings.Fields(title)
	if len(fields) > maxPromptScan {
		fields = fields[:maxPromptScan]
	}
	if len(fields) > 1 {
		// "claude mcp list": a subcommand that takes no prompt.
		if id, ok := agentByBinary[progName(fields[0])]; ok && containsStr(agentCLIs[id].plainSubs, fields[1]) {
			return title
		}
	}
	var b strings.Builder
	run := 0
	flush := func() {
		if run > 0 {
			b.WriteByte(' ')
			b.WriteString(r.promptMarker(run))
			run = 0
		}
	}
	for i, f := range fields {
		switch {
		case i == 0:
			b.WriteString(f)
		case strings.HasPrefix(f, "-"):
			flush()
			b.WriteByte(' ')
			b.WriteString(f)
		default:
			run += len(f) + 1
		}
	}
	flush()
	return b.String()
}

func isPromptFlag(spec agentCLI, flag string) bool {
	return containsStr(spec.promptFlags, flag) || containsStr(commonPromptFlags, flag)
}

func containsStr(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

// hasSpace reports white space, Unicode spaces included ("a\u00a0b",
// "a\u3000b").
func hasSpace(s string) bool {
	if strings.ContainsAny(s, " \t\r\n") {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return strings.IndexFunc(s[i:], unicode.IsSpace) >= 0
		}
	}
	return false
}

// minProseRun is the run of non-ASCII letters that reads as prose.
const minProseRun = 4

// nonASCIIProse reports a run of at least minProseRun non-ASCII letters:
// a sentence in a script written without spaces, or a word of one.
func nonASCIIProse(s string) bool {
	run := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			run = 0
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r != utf8.RuneError && unicode.IsLetter(r) {
			if run++; run >= minProseRun {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// looksLikeFlag reports a one-word "-x" / "--name" argument: the next
// switch, not the value of the flag before it.
func looksLikeFlag(a string) bool {
	return len(a) > 1 && a[0] == '-' && !hasSpace(a)
}

func pathLike(a string) bool { return strings.ContainsAny(a, `/\`) }

// pathValue reports a flag value that is a path with a space in it
// ("--add-dir '/srv/shared docs'", "--user-data-dir=C:\\Users\\Jane
// Doe\\..."). Only the value of a flag is ever tested: a bare operand
// that starts with "/" can be a slash command, which is a prompt.
func pathValue(v string) bool {
	if strings.ContainsAny(v, "\r\n") || len(v) < 2 {
		return false
	}
	switch {
	case v[0] == '/', strings.HasPrefix(v, "~/"), strings.HasPrefix(v, "./"), strings.HasPrefix(v, "../"), strings.HasPrefix(v, `\\`):
		return true
	case len(v) > 2 && v[1] == ':' && (v[2] == '\\' || v[2] == '/'):
		return v[0] >= 'a' && v[0] <= 'z' || v[0] >= 'A' && v[0] <= 'Z'
	}
	return false
}

// inlineJSON reports a flag value that is a JSON object or array: "{"
// then a member name or "}", "[" then a value or "]". A prompt that
// merely starts with a bracket ("[urgent] fix the build") is not.
func inlineJSON(v string) bool {
	v = strings.TrimLeft(v, " \t\r\n")
	if len(v) < 2 {
		return false
	}
	next := strings.TrimLeft(v[1:], " \t\r\n")
	if next == "" {
		return false
	}
	c := next[0]
	switch v[0] {
	case '{':
		return c == '"' || c == '}'
	case '[':
		return c == '{' || c == '"' || c == ']' || c == '[' || c >= '0' && c <= '9'
	}
	return false
}

// isAgentWord reports the bare name of an agent CLI ("npx claude ...").
func isAgentWord(a string) bool {
	_, ok := agentByBinary[strings.ToLower(a)]
	return ok
}

// toolList reports a value made only of tool names and tool rules, as the
// permission flags take them: "Bash(git log:*) Edit", "Read,Write". Each
// item is a word, optionally followed by one parenthesised pattern.
func toolList(v string) bool {
	if v == "" || len(v) > 4096 {
		return false
	}
	depth, word, items := 0, 0, 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case depth > 0:
			if c == '(' {
				return false
			}
			if c == ')' {
				depth--
			}
		case c == '(':
			if word == 0 {
				return false
			}
			depth++
		case c == ' ' || c == ',' || c == '\t':
			if word > 0 {
				items++
			}
			word = 0
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '*' || c == ':' || c == '.':
			word++
		default:
			return false
		}
	}
	if word > 0 {
		items++
	}
	// Words alone are prose ("fix the parser bug"): a list of several
	// items counts only when at least one of them is a rule with a pattern.
	return depth == 0 && items > 0 && (items == 1 || strings.Contains(v, "("))
}
