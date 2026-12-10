package discovery

import (
	"sort"
	"strconv"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall/hookline"
)

// hookHandler is one hook entry found in an agent configuration.
type hookHandler struct {
	event, matcher, typ string
	command             string   // command text as the agent would run it (local only)
	argv                []string // exec-form arguments, when declared
	url                 string
	async               bool
	index               int // position within (event, matcher): part of the identity
	hawkbell            bool
	hawkbellAgent       string
	// name is the handler's own "name" member, when it has one. Gemini CLI
	// identifies a hook by it in hooksConfig.disabled.
	name string
}

const (
	maxHandlers   = 1024
	maxHookWalk   = 6
	maxCommandLen = 64 << 10
)

// extractHooks reads hook declarations in the shapes the hook-capable
// agents use:
//
//	claude, gemini, codex:  {"hooks": {Event: [{"matcher": m, "hooks": [handler...]}]}}
//	copilot, cursor:        {"version": 1, "hooks": {event: [handler...]}}
//	codex TOML:             [[hooks.Event]] matcher = ...  [[hooks.Event.hooks]] ...
//
// and, when fallback is set (dedicated hook files of agents without a
// dialect: Windsurf, Kiro, Antigravity), any object below the document that
// carries a command. Settings files never use the fallback: their MCP
// server entries also carry a "command".
func extractHooks(doc any, fallback bool) []hookHandler {
	var out []hookHandler
	if hooks, ok := getPath(doc, "hooks"); ok {
		if hm, ok := asMap(hooks); ok {
			for _, ev := range sortedKeys(hm) {
				counts := map[string]int{}
				for _, el := range asList(hm[ev]) {
					em, ok := asMap(el)
					if !ok {
						continue
					}
					matcher := scalarString(em["matcher"])
					if inner, ok := em["hooks"]; ok {
						for _, h := range asList(inner) {
							if hmap, ok := asMap(h); ok {
								if hh, ok := handlerOf(ev, matcher, hmap, counts); ok {
									out = append(out, hh)
								}
							}
						}
						continue
					}
					if hh, ok := handlerOf(ev, matcher, em, counts); ok {
						out = append(out, hh)
					}
				}
				if len(out) >= maxHandlers {
					return out[:maxHandlers]
				}
			}
			return out
		}
	}
	if !fallback {
		return out
	}
	// Fallback: walk for command-bearing objects.
	counts := map[string]int{}
	var walk func(v any, path []string, depth int)
	walk = func(v any, path []string, depth int) {
		if depth > maxHookWalk || len(out) >= maxHandlers {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			if hasCommand(t) {
				ev := strings.Join(path, ".")
				if ev == "" {
					ev = "hook"
				}
				if w, ok := getPath(t, "when", "type"); ok {
					if s, ok := w.(string); ok {
						ev = s
					}
				}
				if hh, ok := handlerOf(ev, scalarString(t["matcher"]), t, counts); ok {
					out = append(out, hh)
				}
				return
			}
			for _, k := range sortedKeys(t) {
				walk(t[k], append(path, k), depth+1)
			}
		case []any:
			for _, x := range t {
				walk(x, path, depth+1)
			}
		}
	}
	walk(doc, nil, 0)
	return out
}

func hasCommand(m map[string]any) bool {
	for _, k := range []string{"command", "bash", "powershell", "commandWindows"} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func handlerOf(ev, matcher string, h map[string]any, counts map[string]int) (hookHandler, bool) {
	out := hookHandler{event: safeText(ev, 128), matcher: matcher, typ: scalarString(h["type"])}
	if out.typ == "" {
		out.typ = "command"
	}
	// sp collects whether every way this handler can run is hawkbell's own
	// invocation (for one agent). A handler that also runs anything else is
	// not hawkbell's, whatever else it carries.
	sp := hawkbellCheck{}
	var parts []string
	var args []string
	argsOK := true
	argList, hasArgs := h["args"].([]any)
	for _, x := range argList {
		if s, ok := x.(string); ok {
			args = append(args, s)
		} else {
			argsOK = false
		}
	}
	// "command" (and Copilot's "exec") is a shell string, or with "args"
	// the executable of an exec form; opencode writes an argv list.
	for _, k := range []string{"command", "exec"} {
		switch c := h[k].(type) {
		case string:
			if hasArgs {
				out.argv = append(out.argv, args...)
				parts = append(parts, strings.TrimSpace(c+" "+joinArgv(args)))
				sp.add(hawkbellArgv(append([]string{c}, args...)))
				if !argsOK {
					sp.fail()
				}
			} else {
				parts = append(parts, c)
				sp.add(hawkbellHook(c))
			}
		case []any:
			var argv []string
			ok := true
			for _, x := range c {
				if s, isStr := x.(string); isStr {
					argv = append(argv, s)
				} else {
					ok = false
				}
			}
			argv = append(argv, args...)
			out.argv = append(out.argv, argv...)
			parts = append(parts, joinArgv(argv))
			sp.add(hawkbellArgv(argv))
			if !ok || !argsOK {
				sp.fail()
			}
		}
	}
	for _, k := range []string{"bash", "powershell", "commandWindows", "windows", "linux", "osx"} {
		if s, ok := h[k].(string); ok && s != "" {
			parts = append(parts, s)
			sp.add(hawkbellHook(s))
		}
	}
	if s, ok := h["url"].(string); ok {
		out.url = s
		sp.fail()
	}
	if b, ok := asBool(h["async"]); ok {
		out.async = b
	}
	if n, ok := h["name"].(string); ok && len(n) <= maxCommandLen {
		out.name = n
	}
	if then, ok := asMap(h["then"]); ok { // Kiro: {"then": {"type": "runCommand", "command": ...}}
		if s, ok := then["command"].(string); ok {
			parts = append(parts, s)
			sp.add(hawkbellHook(s))
		}
	}
	out.command = strings.Join(parts, "\n")
	if len(out.command) > maxCommandLen {
		out.command = out.command[:maxCommandLen]
	}
	if out.command == "" && out.url == "" {
		if s, ok := h["prompt"].(string); ok && s != "" {
			out.typ = "prompt"
		} else {
			return out, false
		}
	}
	key := out.event + "\x00" + out.matcher
	out.index = counts[key]
	counts[key]++
	out.hawkbell, out.hawkbellAgent = sp.result()
	return out, true
}

// hawkbellCheck accumulates hawkbell recognition over a handler's commands.
type hawkbellCheck struct {
	seen, bad bool
	agent     string
}

// fail records a way to run the handler that is not hawkbell's.
func (c *hawkbellCheck) fail() { c.seen, c.bad = true, true }

func (c *hawkbellCheck) add(ok bool, agent string) {
	c.seen = true
	switch {
	case !ok:
		c.bad = true
	case c.agent == "":
		c.agent = agent
	case c.agent != agent:
		c.bad = true
	}
}

func (c *hawkbellCheck) result() (bool, string) {
	if !c.seen || c.bad || c.agent == "" {
		return false, ""
	}
	return true, c.agent
}

// hawkbellBinaries are the file names of the hawkbell executable. A hook is
// hawkbell's own only when it runs one of them, with exactly the arguments
// hookinstall registers.
var hawkbellBinaries = []string{"hawkbell", "hawkbell.exe"}

func isHawkbellBinary(p string) bool {
	if p == "" || len(p) > 4096 || strings.ContainsAny(p, "\x00\n") {
		return false
	}
	base := p
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		base = p[i+1:]
	}
	for _, b := range hawkbellBinaries {
		if strings.EqualFold(base, b) {
			return true
		}
	}
	return false
}

// validAgentID is the shape of an agent id hookinstall puts in a command
// line: lower-case letters and digits, then also '.', '_' and '-'.
func validAgentID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '.' || c == '_' || c == '-') && i > 0:
		default:
			return false
		}
	}
	return true
}

// hawkbellArgv recognises the exec form: the hawkbell binary, then exactly
// "hook", "--agent", <id>.
func hawkbellArgv(argv []string) (bool, string) {
	if len(argv) != 4 || !isHawkbellBinary(argv[0]) || argv[1] != "hook" || argv[2] != "--agent" || !validAgentID(argv[3]) {
		return false, ""
	}
	return true, argv[3]
}

// hawkbellHook recognises hawkbell's own registration in shell text. Every
// non-blank line must be one hawkbell invocation, "<hawkbell binary> hook
// --agent <id>", in one of the shapes hookinstall writes: a POSIX
// single-quoted path ('/opt/O'\”Brien/hawkbell'), a double-quoted path, the
// PowerShell call operator (& 'C:\x\hawkbell.exe'), a bare path, or one of
// the two lines that first check that the binary is there (see hawkbellLine).
// Hook scripts (one file per event) may add a shebang, comments and a
// leading "exec". Words such as " hook --agent " elsewhere in a command
// prove nothing: anything can carry them.
func hawkbellHook(cmd string) (bool, string) {
	c := hawkbellCheck{}
	for _, line := range strings.Split(cmd, "\n") {
		line = shellTrim(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		c.add(hawkbellLine(line))
	}
	return c.result()
}

// hawkbellLine reads one command line. The guarded forms,
//
//	[ -x '<bin>' ] || exit 0; exec '<bin>' hook --agent <id>
//	if (Test-Path -LiteralPath '<bin>' -PathType Leaf) { & '<bin>' hook --agent <id>; exit $LASTEXITCODE } else { exit 0 }
//
// are parsed by the package that renders them for hookinstall, so the
// inventory cannot fall behind what install writes. They count only in
// exactly that shape, with the checked and the run path the same file: a
// line that checks one path and runs another never reaches hawkbell when
// the first is missing.
func hawkbellLine(line string) (bool, string) {
	line = shellTrim(line)
	if exe, args, ok := hookline.Guarded(line); ok {
		// The text after the run path must be what hookinstall renders,
		// " hook --agent <id>" with single ASCII spaces: hookinstall's own
		// recogniser asks the same, and any other text runs another file
		// or argv.
		id, ok := strings.CutPrefix(args, " hook --agent ")
		if !ok {
			return false, ""
		}
		return hawkbellArgv([]string{exe, "hook", "--agent", id})
	}
	if rest, ok := strings.CutPrefix(line, "exec "); ok {
		line = shellTrim(rest)
	}
	var exe, rest string
	var ok bool
	switch {
	case strings.HasPrefix(line, "& "):
		exe, rest, ok = pwshQuoted(strings.TrimSpace(line[2:]))
	case strings.HasPrefix(line, "'"), strings.HasPrefix(line, `"`):
		exe, rest, ok = posixWord(line)
	default:
		exe, rest, _ = strings.Cut(line, " ")
		ok = plainPath(exe)
	}
	if !ok {
		return false, ""
	}
	return hawkbellArgv(append([]string{exe}, shellFields(rest)...))
}

// shellTrim drops the blanks a shell drops around a command line: space
// and tab only. A Unicode space is part of the word next to it.
func shellTrim(s string) string { return strings.Trim(s, " \t") }

// shellFields splits words the way a shell does without quotes, on spaces
// and tabs only: strings.Fields would also split on Unicode spaces, which
// no shell does, and so accept an argv the shell never passes.
func shellFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' })
}

// plainPath accepts an unquoted path that no shell would expand or split.
func plainPath(p string) bool {
	if p == "" {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '/' || c == '\\' || c == ':' || c == '.' || c == '_' || c == '-' || c == '+' || c == '@':
		default:
			return false
		}
	}
	return true
}

// posixWord reads one quoted shell word (single quotes, double quotes
// without expansions, backslash escapes between them) and returns it and
// the text after it. A word that would expand anything is refused.
func posixWord(s string) (word, rest string, ok bool) {
	var b strings.Builder
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			return b.String(), s[i:], b.Len() > 0
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", "", false
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 2
		case c == '"':
			i++
			for {
				if i >= len(s) {
					return "", "", false
				}
				d := s[i]
				if d == '"' {
					i++
					break
				}
				if d == '$' || d == '`' {
					return "", "", false
				}
				if d == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0 {
					i++
					d = s[i]
				}
				b.WriteByte(d)
				i++
			}
		case c == '\\' && i+1 < len(s):
			b.WriteByte(s[i+1])
			i += 2
		case plainPath(string(c)):
			b.WriteByte(c)
			i++
		default:
			return "", "", false
		}
	}
	return b.String(), "", b.Len() > 0
}

// pwshQuoted reads a PowerShell single-quoted string (a quote character is
// written twice to stand for itself; PowerShell treats the typographic
// single quotes as delimiters too) and returns it and the text after it.
func pwshQuoted(s string) (word, rest string, ok bool) {
	isQ := func(r rune) bool {
		return r == '\'' || r == '\u2018' || r == '\u2019' || r == '\u201a' || r == '\u201b'
	}
	rs := []rune(s)
	if len(rs) < 2 || !isQ(rs[0]) {
		return "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(rs); i++ {
		if isQ(rs[i]) {
			if i+1 < len(rs) && isQ(rs[i+1]) {
				b.WriteRune(rs[i])
				i++
				continue
			}
			rest = string(rs[i+1:])
			if rest != "" && rest[0] != ' ' && rest[0] != '\t' {
				return "", "", false
			}
			return b.String(), rest, true
		}
		b.WriteRune(rs[i])
	}
	return "", "", false
}

func joinArgv(a []string) string {
	q := make([]string, len(a))
	for i, s := range a {
		if s == "" || strings.ContainsAny(s, " \t\"'\\$`;&|<>()") {
			q[i] = strconv.Quote(s)
		} else {
			q[i] = s
		}
	}
	return strings.Join(q, " ")
}

// scalarString renders a scalar for identity purposes; non-scalars give "".
func scalarString(v any) string {
	switch t := v.(type) {
	case string:
		return safeText(t, 256)
	case bool:
		return strconv.FormatBool(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return strconv.FormatFloat(t, 'g', -1, 64)
	}
	return ""
}

// definitionHash identifies a hook's behaviour: what runs, on which event
// and matcher, and whether the agent waits for it.
func (h hookHandler) definitionHash() string {
	return digestParts("hook/v1", h.event, h.matcher, h.typ, h.command, h.url, strconv.FormatBool(h.async))
}

func sortHandlers(hs []hookHandler) {
	sort.SliceStable(hs, func(i, j int) bool {
		if hs[i].event != hs[j].event {
			return hs[i].event < hs[j].event
		}
		return hs[i].matcher < hs[j].matcher
	})
}
