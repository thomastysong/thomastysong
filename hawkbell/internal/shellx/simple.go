package shellx

import (
	"hash/fnv"
	"strings"
	"unicode/utf8"
)

// handler derives facts from one simple command. out is the stream the
// command writes to its stdout; handlers that know the content set it.
type handler func(a *analyzer, c *simple, in flow, out *flow)

// Wrapper outcomes.
const (
	wrapNone      = iota // not acting as a wrapper this time; run the normal handlers
	wrapDelegated        // an inner simple command ran in place of the wrapper
	wrapReparsed         // a command string was re-analysed; the wrapper's own redirects still apply
)

// wrapper unwraps commands that take another command (sudo, env, xargs ...).
type wrapper func(a *analyzer, c *simple, in flow) (flow, int)

// handlers and wrappers map a command name to what it implies. They are
// filled by the register* functions that buildTables (tables.go) runs on the
// first Analyze.
var (
	handlers map[string]handler
	wrappers map[string]wrapper
)

func register(h handler, names ...string) {
	for _, n := range names {
		handlers[n] = h
	}
}

func registerWrap(w wrapper, names ...string) {
	for _, n := range names {
		wrappers[n] = w
	}
}

// addCommand records c in Facts.Commands and returns its index, or -1 when
// it is not recorded. The first maxCommands commands are recorded whatever
// they are. After that only a command that is not an exact repeat of one
// already recorded is, up to twice as many: a run of identical no-ops (":;"
// two thousand times) must not push the command after it out of the list
// the rules iterate. A command that is not recorded is still analysed.
func (a *analyzer) addCommand(c *simple) int {
	if len(a.f.Commands) >= 2*maxCommands {
		a.f.Truncated = true
		return -1
	}
	cmd := Command{Name: c.name, Path: c.raw, Origin: c.origin, Dynamic: c.args[0].dyn || c.tail}
	if cmd.Path == "" {
		cmd.Path = c.args[0].s
	}
	rest := c.args[1:]
	if len(rest) > maxList*2 {
		rest = rest[:maxList*2]
		a.f.Truncated = true
	}
	if len(rest) > 0 {
		cmd.Args = make([]string, len(rest))
		for i := range rest {
			cmd.Args[i] = rest[i].s
			if rest[i].dyn {
				cmd.Dynamic = true
			}
		}
	}
	if len(a.f.Commands) >= maxCommands && a.repeated(cmd) {
		// The list no longer holds every command: Truncated, as before.
		a.f.Truncated = true
		return -1
	}
	a.f.Commands = append(a.f.Commands, cmd)
	return len(a.f.Commands) - 1
}

// repeated reports whether cmd is an exact repeat of a recorded command and
// otherwise remembers it. The set of recorded commands is built on the
// first call, which only happens past maxCommands.
func (a *analyzer) repeated(cmd Command) bool {
	if a.seen == nil {
		a.seen = make(map[uint64]struct{}, 2*maxCommands)
		for i := range a.f.Commands {
			a.seen[commandKey(&a.f.Commands[i])] = struct{}{}
		}
	}
	k := commandKey(&cmd)
	if _, ok := a.seen[k]; ok {
		return true
	}
	a.seen[k] = struct{}{}
	return false
}

// commandKey hashes everything a rule can read from a recorded command.
func commandKey(c *Command) uint64 {
	h := fnv.New64a()
	for _, s := range [...]string{c.Name, c.Path, c.Origin} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	if c.Dynamic {
		h.Write([]byte{1})
	}
	for _, s := range c.Args {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// runSimple records one simple command and everything it implies. in is the
// stream on its stdin when it is a pipeline stage.
func (a *analyzer) runSimple(c *simple, in flow) flow {
	if len(c.args) == 0 || !a.tick() {
		return noFlow()
	}
	head := c.args[0]
	c.name = commandName(head)
	prevDial, prevCur := a.dial, a.cur
	a.dial, a.cur = c.dialect, c
	defer func() { a.dial, a.cur = prevDial, prevCur }()
	// A command that is not recorded (idx -1) is still analysed: what it
	// does must not depend on how many commands came before it.
	c.idx = a.addCommand(c)
	// A stage downstream of a download or decoder stays tainted unless a
	// handler knows better: "curl x | tr -d '\r' | sh" is still download
	// and execute.
	out := flow{rep: c.idx, t: in.t}

	// A command name taken from a variable is ordinary scripting when the
	// variable holds a path ("OSQ=/opt/osquery/bin/osqueryd; $OSQ -S").
	// It hides the tool when the value is unknown, assembled, or a bare
	// tool name ("x=curl; $x http://... | sh"). A PowerShell variable path
	// with no & or . before it is no PowerShell at all, most likely a
	// POSIX line in the wrong dialect, so it is judged as one.
	if head.dyn && (head.bare() || !winVarDirProgram(c.dialect, head.s)) || (head.exp && (head.concat || !strings.ContainsAny(head.s, "/\\"))) {
		a.obf("var_indirection")
	}
	if head.concat {
		a.obf("char_concat")
	}
	a.obfTaint(head.t & tCoded)
	if head.t&tDownload != 0 {
		a.f.DownloadAndExecute = true
	}
	for i := range c.env {
		a.envAssign(c.env[i].name)
		a.assignFacts(c.env[i].name, c.env[i].val)
	}
	if c.bg {
		a.f.Background = true
	}
	if strings.ContainsAny(head.s, "/\\") {
		a.ranFile(head.s)
	}
	a.scanArgs(c)

	if w, ok := wrappers[c.name]; ok {
		if c.wraps >= maxWrapChain {
			a.f.Truncated = true
		} else {
			res, mode := w(a, c, in)
			switch mode {
			case wrapDelegated:
				if res.rep < 0 {
					res.rep = c.idx
				}
				return res
			case wrapReparsed:
				res.rep = c.idx
				a.tail(c, &res)
				return res
			}
		}
	}
	if d := interpFor(c.name); d != nil {
		if res, delegated := a.interp(c, d, in, &out); delegated {
			if res.rep < 0 {
				res.rep = c.idx
			}
			return res
		}
	}
	if h := pick(c); h != nil {
		h(a, c, in, &out)
	}
	a.tail(c, &out)
	return out
}

// catsItself reports a cat whose every operand is the file it appends to.
func (a *analyzer) catsItself(c *simple, target string) bool {
	if c.name != "cat" || len(c.args) < 2 {
		return false
	}
	to, _ := a.canon(target)
	for _, w := range c.args[1:] {
		if w.dyn || strings.HasPrefix(w.s, "-") {
			return false
		}
		if p, _ := a.canon(w.s); p != to {
			return false
		}
	}
	return true
}

// tail applies the command's stdout redirect to what the handlers decided
// the command writes.
func (a *analyzer) tail(c *simple, out *flow) {
	if !c.hasOut {
		return
	}
	target := c.outFile.s
	text := ""
	if out.static != nil {
		text = *out.static
	}
	mode := mWrite
	if c.outAppend {
		mode = mAppend
	}
	used := len(a.uses)
	a.useText(target, mode, text)
	if out.static != nil && *out.static == "" && !c.outAppend && !pseudoPath(target) {
		// ": > file", "cat /dev/null > file", "echo -n > file".
		a.emptiedBy(used)
	}
	if out.static != nil && *out.static == "" && c.outAppend || c.outAppend && a.catsItself(c, target) {
		// "true >> file" adds nothing to it, nor does "cat file >> file"
		// (cat refuses, or copies what is there: nothing once emptied).
		a.addsNothing(used)
	}
	if h, ok := devTCPHost(target); ok {
		if !isLoopback(cleanHost(h)) {
			a.exfil("netcat_out")
		}
	}
	if out.t&(tDownload|tCoded) != 0 {
		a.drop(target, out.t)
	}
	if out.static != nil {
		if out.t&tPayload != 0 {
			a.sinkDecoded(*out.static, c.depth)
		}
	}
	// Nothing flows on to the next pipeline stage.
	out.static = nil
	out.t = 0
}

// runInner runs args as the command a wrapper executes.
func (a *analyzer) runInner(c *simple, args []arg, in flow, keepIn, tail bool) flow {
	return a.runInnerEnv(c, args, nil, false, in, keepIn, tail)
}

// runInnerEnv is runInner for a wrapper that runs the command in this
// process's environment with env added (nice, timeout, env NAME=value):
// what the environment redirects, such as a package index, applies to it.
// clean: the command gets env alone (env -i).
func (a *analyzer) runInnerEnv(c *simple, args []arg, env []envKV, clean bool, in flow, keepIn, tail bool) flow {
	if len(args) == 0 {
		return noFlow()
	}
	if c.wraps >= maxWrapChain {
		a.f.Truncated = true
		return noFlow()
	}
	inner := &simple{
		args: args, raw: args[0].s, origin: OriginWrapper, depth: c.depth, wraps: c.wraps + 1,
		dialect: c.dialect, bg: c.bg, idx: -1, tail: tail,
		hasOut: c.hasOut, outFile: c.outFile, outAppend: c.outAppend,
		env: env, cleanEnv: clean,
		// What xargs appends to a wrapper reaches the command it runs.
		tailT: c.tailT,
	}
	in2 := noFlow()
	if keepIn {
		in2 = in
		inner.stdin, inner.stdinT, inner.inFile, inner.hasIn = c.stdin, c.stdinT, c.inFile, c.hasIn
	}
	return a.runSimple(inner, in2)
}

// sub analyses src as code of dialect d one nesting level down.
func (a *analyzer) sub(src string, d Dialect, origin string, depth int, in flow) flow {
	if depth > MaxDepth || a.subs >= maxSubAnalyses {
		a.f.Truncated = true
		return noFlow()
	}
	a.subs++
	if len(src) > maxAnalyzeText {
		src = clip(src, maxAnalyzeText)
		a.f.Truncated = true
	}
	if strings.TrimSpace(src) == "" {
		return noFlow()
	}
	// Code run by another process (sh -c, a substitution, a decoded
	// payload) starts in this directory and cannot change it.
	saved := a.saveCwd()
	defer a.restoreCwd(saved)
	switch d {
	case PowerShell:
		return a.powershell(src, origin, depth, in)
	case Cmd:
		return a.cmdexe(src, origin, depth, in)
	default:
		return a.posix(a.payParse(src), origin, depth, in)
	}
}

// payParse charges the parse of re-analysed POSIX text to the work budget
// and returns the text to parse. The parser reads all of a text before the
// walk spends a unit on it (the PowerShell and cmd.exe lexers tick as they
// go), so without the charge a 4 KB value evaluated 120 times cost more
// than half of a hook's 150 ms, and short values joined into 32 KB texts
// four times all of it, whatever the work budget said. Bytes above ampFree
// are paid like the walk, from the work left above the floor, so what the
// statements after this one hold back is not touched. A text the work left
// cannot pay for is cut to its head and tail: as long as half of that work
// pays for, or ampFree bytes free of charge, and the rest stays for the
// walk. Its first and last statements are still read, as the walk would
// have given them its work first, and between them there is less for the
// walk to pass. The cut sets Truncated. Text of ordinary length is never
// cut.
func (a *analyzer) payParse(src string) string {
	n := len(src) - ampFree
	if n <= 0 {
		return src
	}
	if left := a.work - a.floor; n > left {
		a.f.Truncated = true
		src = headTail(src, max(ampFree, left/2))
		n = len(src) - ampFree
	}
	if n > 0 {
		a.work -= n
	}
	return src
}

// headTail returns at most n bytes of s: its head and its tail, on lines
// of their own, without splitting a rune. Each is cut at a statement
// separator where it has one, so neither starts or ends inside a command:
// a tail that began with ";" would not parse.
func headTail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	head := clip(s, n/2)
	i := len(s) - max(n-len(head)-1, 0)
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	tail := s[i:]
	if k := strings.LastIndexAny(head, ";\n"); k >= 0 {
		head = head[:k+1]
	}
	if k := strings.IndexAny(tail, ";\n"); k >= 0 {
		tail = tail[k+1:]
	}
	return head + "\n" + tail
}

// addDecoded records recovered text. It reports false when the text is not
// worth keeping (binary, oversized) or was already recorded.
func (a *analyzer) addDecoded(s string) bool {
	if len(s) > MaxDecoded {
		a.f.Truncated = true
		return false
	}
	if !textual(s) {
		return false
	}
	if _, seen := a.decoded[s]; seen {
		return false
	}
	if a.decoded == nil {
		a.decoded = make(map[string]struct{})
	}
	if len(a.decoded) >= maxInline {
		return false
	}
	a.decoded[s] = struct{}{}
	a.f.Decoded = append(a.f.Decoded, s)
	return true
}

// sinkDecoded handles a decoded payload that no interpreter consumed on this
// command line: it is still analysed, because decoding a script and running
// it later is the same attack in two steps.
func (a *analyzer) sinkDecoded(s string, depth int) {
	s = strings.TrimRight(s, "\n")
	if !a.addDecoded(s) {
		return
	}
	a.sub(s, detectDialect(s), OriginDecoded, depth+1, noFlow())
}

// input returns what the command reads on stdin: a heredoc or here-string
// first, then the pipe, then a redirected file.
func (c *simple) input(a *analyzer, in flow) (static *string, t taint, has bool) {
	if c.stdin != nil {
		return c.stdin, c.stdinT, true
	}
	if in.piped {
		return in.static, in.t, true
	}
	if c.hasIn {
		t := c.inFile.t
		if _, ok := devTCPHost(c.inFile.s); ok {
			// "< /dev/tcp/host/port": the stream is whatever that host
			// sends, like the output of nc host port.
			t |= tDownload
		}
		if dt, ok := a.droppedTaint(c.inFile.s); ok {
			t |= dt
		}
		return nil, t, true
	}
	return nil, 0, false
}

// scanArgs collects the facts that do not depend on which command it is.
func (a *analyzer) scanArgs(c *simple) {
	for i := range c.args {
		s := c.args[i].s
		if len(s) < 6 {
			continue
		}
		if strings.Contains(s, "://") {
			a.scanURLs(s)
		}
		if len(s) >= longTokenBytes && !strings.ContainsAny(s, " \t\n") {
			a.obf("long_single_token")
		}
		if strings.Contains(s, "/dev/tcp/") || strings.Contains(s, "/dev/udp/") {
			a.scanDevTCP(s)
		}
		if setsDisableAllHooks(s) {
			a.evasion("agent_hook_tamper")
		}
	}
}

func (a *analyzer) scanDevTCP(s string) {
	for _, pre := range []string{"/dev/tcp/", "/dev/udp/"} {
		rest := s
		for n := 0; n < 4; n++ {
			i := strings.Index(rest, pre)
			if i < 0 {
				break
			}
			end := i
			for end < len(rest) && !isSpace(rest[end]) && rest[end] != '\'' && rest[end] != '"' && rest[end] != ';' {
				end++
			}
			if h, ok := devTCPHost(rest[i:end]); ok {
				a.host(h)
			}
			rest = rest[end:]
		}
	}
}

// setsDisableAllHooks reports text that turns agent hooks off:
// "disableAllHooks": true, disableAllHooks=true, .disableAllHooks = true.
func setsDisableAllHooks(s string) bool {
	rest := s
	for n := 0; n < 4; n++ {
		i := indexFold(rest, "disableallhooks")
		if i < 0 {
			return false
		}
		j := i + len("disableallhooks")
		for j < len(rest) && strings.IndexByte("\"' :=\\\t", rest[j]) >= 0 {
			j++
		}
		if hasPrefixFold(rest[j:], "true") || hasPrefixFold(rest[j:], "1") || hasPrefixFold(rest[j:], "$true") {
			return true
		}
		rest = rest[j:]
	}
	return false
}

// assignFacts derives facts from a variable assignment.
func (a *analyzer) assignFacts(name string, v arg) {
	switch name {
	case "HISTFILE":
		if !v.dyn && (v.s == "" || v.s == "/dev/null") {
			a.evasion("history_clear")
		}
	case "HISTSIZE", "HISTFILESIZE", "SAVEHIST":
		if v.s == "0" {
			a.evasion("history_clear")
		}
	}
}

// winVarDirProgram reports a cmd.exe or PowerShell command word that is a
// program path under the directory one variable names, written out to a
// static program name: "%ProgramFiles%\MSBuild\Current\Bin\MSBuild.exe",
// "$PSScriptRoot\tools\nuget.exe". The tool that runs is named in full;
// only its directory comes from the environment, so nothing is hidden.
// A variable glued to more text, a second variable or a substring
// modifier still hides the name.
func winVarDirProgram(d Dialect, s string) bool {
	if d != Cmd && d != PowerShell {
		return false
	}
	sep := strings.IndexAny(s, `\/`)
	if sep < 2 || strings.LastIndexAny(s, `\/`) == len(s)-1 || strings.ContainsAny(s[sep:], "%!$`") {
		return false
	}
	v := s[:sep]
	switch {
	case d == Cmd && len(v) > 2 && v[0] == '%' && v[len(v)-1] == '%':
		v = v[1 : len(v)-1]
	case d == PowerShell && v[0] == '$':
		v = v[1:]
		if len(v) > 4 && strings.EqualFold(v[:4], "env:") {
			v = v[4:]
		}
	default:
		return false
	}
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if !isIdentByte(v[i]) {
			return false
		}
	}
	return true
}
