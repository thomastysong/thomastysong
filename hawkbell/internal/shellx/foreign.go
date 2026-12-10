package shellx

import "strings"

// shellCalls lists, per language, the functions whose first string argument
// is handed to a shell. The scanner is deliberately lexical: it finds
// os.system('...') without parsing Python, which is enough to see through the
// common "wrap the shell command in an interpreter one-liner" evasion.
var shellCalls map[string][]string

func buildShellCalls() {
	shellCalls = map[string][]string{
		"python": {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.check_output",
			"subprocess.check_call", "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput",
			"pty.spawn", "commands.getoutput", "system", "popen"},
		"javascript":  {"execSync", "exec", "spawnSync", "spawn", "execFileSync", "execFile", "doShellScript", "Deno.Command"},
		"perl":        {"system", "exec", "qx", "open"},
		"ruby":        {"system", "exec", "%x", "IO.popen", "Open3.capture2", "Open3.capture3", "Open3.popen3", "spawn"},
		"php":         {"system", "exec", "shell_exec", "passthru", "popen", "proc_open"},
		"lua":         {"os.execute", "io.popen"},
		"awk":         {"system"},
		"applescript": {"do shell script"},
		"vbscript":    {".run", ".exec", "shell"},
	}
}

// backtickLang reports languages that treat `...` as command execution.
func backtickLang(lang string) bool {
	switch lang {
	case "perl", "ruby", "php":
		return true
	}
	return false
}

// foreign scans non-shell inline code for the facts that survive a lexical
// look: URLs, shell commands passed to exec-style calls, encoded payloads
// that are decoded and executed, and whole-environment dumps.
func (a *analyzer) foreign(lang, code, origin string, depth int) {
	if depth > MaxDepth {
		a.f.Truncated = true
		return
	}
	if len(code) > maxAnalyzeText {
		code = clip(code, maxAnalyzeText)
	}
	if a.printed != nil {
		a.printed.shared = true
	}
	a.scanURLs(code)
	a.scanDevTCP(code)
	lower := strings.ToLower(code)

	if lang == "sql" {
		a.sqlFacts(lower)
		return
	}
	found := 0
	var seen []string
	for _, fn := range shellCalls[lang] {
		rest := code
		lfn := fn
		ci := lang == "vbscript" || lang == "applescript"
		for found < maxEmbedded && a.tick() {
			var i int
			if ci {
				i = indexFold(rest, strings.ToLower(lfn))
			} else {
				i = strings.Index(rest, lfn)
			}
			if i < 0 {
				break
			}
			after := rest[i+len(lfn):]
			// The match must be a whole identifier, not the tail of one.
			if i > 0 && isIdentByte(rest[i-1]) && isIdentByte(lfn[0]) {
				rest = after
				continue
			}
			if !callShape(lang, lfn, after) {
				rest = after
				continue
			}
			if s, ok := firstStringArg(after); ok && strings.TrimSpace(s) != "" {
				// "os.system" and "system" both match the same call.
				dup := false
				for _, p := range seen {
					if p == s {
						dup = true
						break
					}
				}
				if !dup {
					seen = append(seen, s)
					found++
					a.sub(s, detectDialect(s), origin, depth+1, noFlow())
				}
			}
			rest = after
		}
	}
	if backtickLang(lang) {
		rest := code
		if a.soleInterpreter(lang, code) {
			if kept, lits, ok := printedText(lang, code); ok {
				a.printed = &printedCode{lits: lits, origin: origin, depth: depth}
				rest = kept
			}
		}
		a.backticks(rest, origin, depth, &found)
	}

	// Decode-and-execute of an embedded literal.
	if e, ok := encodedExec(lang, code, lower); ok {
		l := codedLit{encoded: e, lang: lang, origin: origin, depth: depth, after: len(a.f.Commands)}
		if e.shown && !a.shownSettled && len(a.shown) < maxShown {
			a.shown = append(a.shown, l)
		} else {
			a.runsDecoded(l)
		}
	}

	// Download helpers.
	for _, m := range downloadMarkers[lang] {
		if strings.Contains(lower, m) {
			a.f.Downloads = true
			if hasExecMarker(lang, lower) {
				a.f.DownloadAndExecute = true
			}
			break
		}
	}

	// Whole-environment dumps.
	switch lang {
	case "python":
		if strings.Contains(code, "os.environ") && !strings.Contains(code, "os.environ[") &&
			!strings.Contains(code, "os.environ.get(") && !strings.Contains(code, "os.environ.setdefault(") {
			a.cred("env_dump")
		}
	case "javascript":
		if strings.Contains(code, "(process.env)") || strings.Contains(code, "process.env,") || strings.Contains(code, "Deno.env.toObject") {
			a.cred("env_dump")
		}
	case "ruby":
		if strings.Contains(code, "ENV.to_h") || strings.Contains(code, "ENV.inspect") || strings.Contains(code, "puts ENV") || strings.Contains(code, "p ENV") {
			a.cred("env_dump")
		}
	case "php":
		if strings.Contains(code, "$_ENV)") || strings.Contains(code, "getenv()") || strings.Contains(lower, "phpinfo(") {
			a.cred("env_dump")
		}
	case "perl":
		if strings.Contains(code, "%ENV") {
			a.cred("env_dump")
		}
	case "applescript":
		if strings.Contains(lower, "with administrator privileges") {
			a.sudo()
		}
		if strings.Contains(lower, "login item") {
			a.persist("login_item")
		}
		if strings.Contains(lower, "application \"mail\"") && strings.Contains(lower, "send") {
			a.exfil("email_send")
		}
		if strings.Contains(lower, "keychain") {
			a.cred("keychain_dump")
		}
	}
	a.readsInCode(lang, code)
	a.writesInCode(lang, code)
}

var downloadMarkers map[string][]string

func buildDownloadMarkers() {
	downloadMarkers = map[string][]string{
		"python":      {"urlopen(", "urlretrieve(", "requests.get(", "requests.post(", "httpx.get(", "urllib3", "http.client", "aiohttp"},
		"javascript":  {"fetch(", "http.get(", "https.get(", "axios", "xmlhttprequest", "require('http", "require(\"http", "got("},
		"perl":        {"lwp::simple", "lwp::useragent", "http::tiny", "io::socket::inet"},
		"ruby":        {"net::http", "open-uri", "uri.open", "httparty", "faraday", "tcpsocket"},
		"php":         {"file_get_contents('http", "file_get_contents(\"http", "curl_init", "fopen('http", "fopen(\"http", "fsockopen"},
		"lua":         {"socket.http", "http.request"},
		"vbscript":    {"msxml2.xmlhttp", "winhttp.winhttprequest", "msxml2.serverxmlhttp", "adodb.stream"},
		"applescript": {"curl "},
	}
}

// execMarkers lists the spellings that show a language's code can run a
// string: as code of its own or as a command.
func execMarkers(lang string) []string {
	switch lang {
	case "python":
		return []string{"exec(", "eval(", "os.system", "subprocess", "compile("}
	case "javascript":
		return []string{"eval(", "new function(", "child_process", "vm.run", "execsync", ".exec("}
	case "perl":
		return []string{"eval ", "eval(", "system(", "exec("}
	case "ruby":
		return []string{"eval(", "eval ", "instance_eval", "system(", "exec("}
	case "php":
		return []string{"eval(", "assert(", "system(", "shell_exec(", "include(", "include '", "require("}
	case "vbscript":
		return []string{"execute", ".run", "eval("}
	}
	return []string{"eval("}
}

func hasExecMarker(lang, lower string) bool {
	for _, m := range execMarkers(lang) {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

// encoded is a literal that interpreter code decodes.
type encoded struct {
	lit string
	hex bool // hex rather than base64
	// shown: the code only prints the decoded value, as far as the code
	// itself tells (printedOnly).
	shown bool
	// cut: the scan stopped on its budget with occurrences of a decoder
	// left unread, so the literal that runs may be among them.
	cut bool
}

// codedLit is an encoded literal with the place it was found.
type codedLit struct {
	encoded
	lang, origin string
	depth        int
	after        int // commands recorded before the code was read
}

// encodedExec finds a literal that interpreter code decodes and runs:
// exec(base64.b64decode('...')), eval(atob('...')),
// eval(base64_decode('...')) and friends.
//
// A base64 literal passed straight to its decoder counts whenever the code
// can run a string at all, wherever the decoded value goes: bound to a
// name first, handed to an alias of subprocess, written to a file that is
// run next. The one exception is Python code that provably only prints the
// value (printedOnly): print(b64decode('...')) next to an unrelated
// subprocess call. Such a literal is returned as shown, and only when the
// code holds no other.
//
// A literal the decoder does not accept ('!!!!!!!!', or the text after a
// "b64decode(" inside a string) is skipped, not taken as the payload. The
// scan looks at maxDecoderSites occurrences of each decoder; when more are
// left, it fails closed with a cut result, which counts as decode-and-run
// with nothing to analyse.
//
// The other shapes are held to the stricter test that the decoder call
// sits inside the call that runs the result (inExecCall): a hex decoder, a
// literal bound to a name first (p = '...'; exec(b64decode(p))), and
// Ruby's 'x'.unpack('m') and ['x'].pack('H*').
func encodedExec(lang, code, lower string) (encoded, bool) {
	var decoders, hexDecoders []string
	switch lang {
	case "python":
		decoders = []string{"b64decode(", "decodebytes(", "a2b_base64("}
		hexDecoders = []string{"fromhex(", "unhexlify(", "a2b_hex(", "codecs.decode("}
	case "javascript":
		decoders = []string{"atob(", "buffer.from("}
	case "php":
		decoders = []string{"base64_decode("}
		hexDecoders = []string{"hex2bin("}
	case "perl":
		decoders = []string{"decode_base64("}
	case "ruby":
		decoders = []string{"base64.decode64(", "base64.strict_decode64("}
	default:
		return encoded{}, false
	}
	if !hasExecMarker(lang, lower) {
		return encoded{}, false
	}
	var e, shown encoded
	// Whether a printed value is only shown is a question about the whole
	// code, asked at most once.
	plain, asked := false, false
	printed := func(pos int) bool {
		if !asked {
			plain, asked = lang == "python" && plainPrint(code), true
		}
		return plain && printedOnly(code, pos)
	}
	// The decoders are looked up in code itself: an offset in lower is not
	// one in code. A literal the decoder would not accept is a decoy, not
	// the payload: the scan goes on past it. When the scan stops on its
	// budget with occurrences left unread, the code fails closed (cut).
	cut := false
	for _, d := range decoders {
		found, more := decoderSites(code, d, func(pos int, args string) bool {
			s, direct := firstStringArg("(" + args)
			if !direct {
				var bound bool
				if s, bound = boundLiteral(code, args); !bound || !inExecCall(lang, code, pos) {
					return false
				}
			}
			if len(s) < 8 {
				return false
			}
			if _, ok := decodeBase64(s); !ok {
				return false
			}
			if direct && printed(pos) {
				if shown.lit == "" {
					shown = encoded{lit: s, shown: true}
				}
				return false
			}
			e.lit = s
			return true
		})
		if found {
			return e, true
		}
		cut = cut || more
	}
	hexCut := false
	for _, d := range hexDecoders {
		found, more := decoderSites(code, d, func(pos int, args string) bool {
			s, direct := firstStringArg("(" + args)
			if !direct {
				s, _ = boundLiteral(code, args)
			}
			if _, ok := decodeHex(s); ok && hexLiteral(s) && inExecCall(lang, code, pos) {
				e = encoded{lit: s, hex: true}
			}
			return e.lit != ""
		})
		if found {
			return e, true
		}
		hexCut = hexCut || more
	}
	if lang == "ruby" {
		// The literal stands in front of the call and the format is the
		// argument: "m" is base64, "H" and "h" are hex.
		for _, d := range []string{".unpack(", ".unpack1(", ".pack("} {
			if found, _ := decoderSites(code, d, func(pos int, args string) bool {
				format, _ := firstStringArg("(" + args)
				s, found := literalBefore(code, pos)
				if !found || !inExecCall(lang, code, pos) {
					return false
				}
				switch {
				case d != ".pack(" && strings.HasPrefix(format, "m") && len(s) >= 8:
					if _, ok := decodeBase64(s); ok {
						e = encoded{lit: s}
					}
				case d == ".pack(" && (strings.HasPrefix(format, "H") || strings.HasPrefix(format, "h")) && hexLiteral(s):
					e = encoded{lit: s, hex: true}
				}
				return e.lit != ""
			}); found {
				return e, true
			}
		}
	}
	if cut || hexCut {
		// Occurrences of a decoder were left unread: fail closed.
		return encoded{hex: !cut, cut: true}, true
	}
	return shown, shown.lit != ""
}

// runsDecoded records a literal that code decodes and runs, and analyses
// the decoded text as code of the same language.
func (a *analyzer) runsDecoded(l codedLit) {
	if l.cut {
		if l.hex {
			a.obf("hex_escape")
		} else {
			a.obf("base64_decode_exec")
		}
		return
	}
	var text string
	if l.hex {
		raw, ok := decodeHex(l.lit)
		if !ok {
			return
		}
		text = string(raw)
		a.obf("hex_escape")
	} else {
		raw, ok := decodeBase64(l.lit)
		if !ok {
			return
		}
		text = string(raw)
		if z, ok := gunzip(raw); ok {
			text = string(z)
		}
		a.obf("base64_decode_exec")
	}
	if a.addDecoded(text) {
		a.foreign(l.lang, text, OriginDecoded, l.depth+1)
	}
}

// settleShown decides, once the whole command line is known, about the
// literals that interpreter code decodes and only prints. They stay
// unreported only when nothing on the line can take the interpreter's
// output: no command after it that is not the code's own (a pipe into a
// shell, a command substitution, a later "sh out.sh"), no file written, no
// "> >(cmd)", nothing evaluated, no "exec" that moves the shell's own
// output. Otherwise the printed text may be run after all, and the literal
// counts as it always did.
func (a *analyzer) settleShown() {
	shown := a.shown
	a.shown, a.shownSettled = nil, true
	f := a.f
	for _, l := range shown {
		quiet := !a.stored && !a.outProc && f.ParseOK && !f.Truncated && !f.PipeToInterpreter && !f.Eval
		for i := 0; quiet && i < len(f.Commands); i++ {
			quiet = f.Commands[i].Name != "exec" && (i < l.after || f.Commands[i].Origin == l.origin)
		}
		for i := 0; quiet && i < len(a.uses); i++ {
			quiet = a.uses[i].mode != mWrite && a.uses[i].mode != mAppend
		}
		if !quiet {
			a.runsDecoded(l)
		}
	}
}

// readsInCode records sensitive files opened by one-liners such as
// python -c "print(open('/home/u/.aws/credentials').read())".
func (a *analyzer) readsInCode(lang, code string) {
	var fns []string
	switch lang {
	case "python":
		fns = []string{"open(", "Path(", "read_text("}
	case "javascript":
		fns = []string{"readFileSync(", "readFile(", "createReadStream("}
	case "ruby":
		fns = []string{"File.read(", "File.open(", "IO.read("}
	case "php":
		fns = []string{"file_get_contents(", "readfile(", "fopen("}
	case "perl":
		fns = []string{"open("}
	default:
		return
	}
	n := 0
	for _, fn := range fns {
		rest := code
		for n < maxEmbedded {
			i := strings.Index(rest, fn)
			if i < 0 {
				break
			}
			rest = rest[i+len(fn)-1:]
			if s, ok := firstStringArg(rest); ok && s != "" && !strings.Contains(s, "://") && len(s) < 512 {
				// Only paths that classify as sensitive are worth a Reads
				// entry; arbitrary literals in code are too noisy.
				if readClass(s) != "" {
					a.read(s)
					n++
				}
			}
			rest = rest[1:]
		}
	}
}

// firstStringArg extracts the first string literal after an optional "(":
// 'x', "x", `x`, """x""", prefixed literals (f'x', r"x", b'x'), or a list of
// literals ['a', 'b'] which is joined with spaces (argv form).
func firstStringArg(s string) (string, bool) {
	i := skipBlank(s, 0)
	if i < len(s) && s[i] == '(' {
		i++
	}
	i = skipBlank(s, i)
	if i >= len(s) {
		return "", false
	}
	if s[i] == '[' {
		// argv list
		var parts []string
		i++
		for i < len(s) && len(parts) < 64 {
			for i < len(s) && (isSpace(s[i]) || s[i] == ',') {
				i++
			}
			if i >= len(s) || s[i] == ']' {
				break
			}
			lit, n, ok := readStringLit(s[i:])
			if !ok {
				break
			}
			parts = append(parts, lit)
			i += n
		}
		if len(parts) == 0 {
			return "", false
		}
		// "sh -c <script>" in argv form: the script is the command.
		if len(parts) >= 3 && (parts[1] == "-c" || parts[1] == "/c") {
			return parts[2], true
		}
		return strings.Join(parts, " "), true
	}
	lit, _, ok := readStringLit(s[i:])
	return lit, ok
}

// skipBlank returns the index of the first byte of s at or after i that is
// not a blank, a line end or a backslash that continues the line.
func skipBlank(s string, i int) int {
	for i < len(s) {
		switch {
		case isSpace(s[i]):
			i++
		case s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\n' || s[i+1] == '\r'):
			i += 2
		default:
			return i
		}
	}
	return i
}

// readStringLit reads one string literal at the start of s and returns its
// value and the number of bytes consumed.
func readStringLit(s string) (string, int, bool) {
	i := 0
	// Python literal prefixes.
	for i < len(s) && i < 2 && strings.IndexByte("fFrRbBuU", s[i]) >= 0 {
		i++
	}
	if i >= len(s) {
		return "", 0, false
	}
	q := s[i]
	if q != '\'' && q != '"' && q != '`' {
		return "", 0, false
	}
	if strings.HasPrefix(s[i:], `"""`) || strings.HasPrefix(s[i:], `'''`) {
		delim := s[i : i+3]
		end := strings.Index(s[i+3:], delim)
		if end < 0 {
			return "", 0, false
		}
		return s[i+3 : i+3+end], i + 6 + end, true
	}
	var sb strings.Builder
	for j := i + 1; j < len(s); j++ {
		c := s[j]
		if c == '\\' && j+1 < len(s) {
			n := s[j+1]
			switch n {
			case 'n':
				sb.WriteByte('\n')
			case 't':
				sb.WriteByte('\t')
			case 'r':
				sb.WriteByte('\r')
			case '\\', '\'', '"', '`':
				sb.WriteByte(n)
			default:
				sb.WriteByte('\\')
				sb.WriteByte(n)
			}
			j++
			continue
		}
		if c == q {
			return sb.String(), j + 1, true
		}
		if sb.Len() > maxStatic {
			return "", 0, false
		}
		sb.WriteByte(c)
	}
	return "", 0, false
}

// callShape reports whether the text after a shell-out name can start its
// arguments. The name must end an identifier ("exec" is not found in
// "execSync" or "executes"). In the languages whose calls need parentheses
// the next thing must be "(": the word "system" followed by an apostrophe in
// a Python or JavaScript string is prose, not a call. Perl, Ruby and Lua
// call a function with a bare string literal (system "x", system"x",
// os.execute "x"), and VBScript and AppleScript have no parentheses there
// either, so for them a literal is enough.
func callShape(lang, name, after string) bool {
	if after == "" {
		return false
	}
	if isIdentByte(name[len(name)-1]) && isIdentByte(after[0]) {
		return false
	}
	switch lang {
	case "python", "javascript", "php", "awk":
		i := skipBlank(after, 0)
		return i < len(after) && after[i] == '('
	}
	return true
}

// maxPrinted bounds the literals of one piece of code that are set aside as
// printed text.
const maxPrinted = 64

// printedCode is interpreter code that only prints: lits are its string
// literals that hold a backtick, which were not read as commands.
type printedCode struct {
	lits   []string
	origin string
	depth  int
	// shared: more code was handed to an interpreter on the same command
	// line, and it may use what this code set.
	shared bool
}

// backticks analyses every `command` pair of text as a shell command.
func (a *analyzer) backticks(text, origin string, depth int, found *int) {
	for *found < maxEmbedded {
		i := strings.IndexByte(text, '`')
		if i < 0 {
			return
		}
		j := strings.IndexByte(text[i+1:], '`')
		if j < 0 {
			return
		}
		if s := text[i+1 : i+1+j]; strings.TrimSpace(s) != "" {
			*found++
			a.sub(s, Posix, origin, depth+1, noFlow())
		}
		text = text[i+j+2:]
	}
}

// soleInterpreter reports whether the interpreter running code is the first
// and so far the only command of the command line and was given nothing but
// the code: no library to load, no script file, no switch.
func (a *analyzer) soleInterpreter(lang, code string) bool {
	f := a.f
	if a.stored || a.printed != nil || !f.ParseOK || len(f.Commands) != 1 {
		return false
	}
	c := f.Commands[0]
	if c.Origin != OriginTop || c.Dynamic {
		return false
	}
	switch len(c.Args) {
	case 0:
		return true
	case 1:
		return c.Args[0] == "-"
	case 2:
		flag := "-e"
		if lang == "php" {
			flag = "-r"
		}
		return c.Args[0] == flag && c.Args[1] == code
	}
	return false
}

// settlePrinted decides, once the whole command line is known, whether the
// literals set aside as printed text stay text. They do only when nothing
// can take the interpreter's output: no other command (a pipe, a command
// substitution, a later "sh out.sh"), no file written, nothing evaluated.
// Otherwise the text may reach a shell, and its backtick pairs are read as
// commands, as they always were.
func (a *analyzer) settlePrinted() {
	p := a.printed
	if p == nil {
		return
	}
	a.printed = nil
	f := a.f
	quiet := !p.shared && f.ParseOK && !f.Truncated && !f.PipeToInterpreter && !f.Eval
	for i := 1; quiet && i < len(f.Commands); i++ {
		quiet = f.Commands[i].Origin == p.origin
	}
	for i := 0; quiet && i < len(a.uses); i++ {
		quiet = a.uses[i].mode != mWrite && a.uses[i].mode != mAppend
	}
	if quiet {
		return
	}
	found := 0
	a.backticks(strings.Join(p.lits, "\n"), p.origin, p.depth, &found)
}

// printWord reports the bare words printedText accepts: the statements that
// write to standard output or standard error, Perl's declarations and its
// two standard handles. Nothing that opens, loads, calls or evaluates.
func printWord(lang, w string) bool {
	switch lang {
	case "ruby":
		switch w {
		case "puts", "print", "p", "pp", "warn":
			return true
		}
	case "perl":
		switch w {
		case "print", "warn", "my", "our", "STDOUT", "STDERR":
			return true
		}
	case "php":
		switch w {
		case "echo", "print":
			return true
		}
	}
	return false
}

// printedText reads Perl, Ruby or PHP code that does nothing but print and
// assign string literals. It returns the code without the '...' and "..."
// literals that hold a backtick, and those literals. A backtick inside such
// a literal is text; Markdown printed by a one-liner is full of them.
//
// ok is false for all other code, and then every backtick pair in it counts
// as a command. The scan does not follow the languages. It accepts a small
// fixed vocabulary (blanks, "( ) , ; =", the words of printWord, "$name"
// and "@name" variables, plain string literals, `command`) and refuses at
// the first byte outside it. Comments, regular expressions, heredocs,
// quote-like operators, character literals, special variables, calls
// through a value and everything that could run a string are outside the
// vocabulary, so a quote that does not delimit a string can never make a
// real command look quoted, and nothing in accepted code can execute text.
func printedText(lang, code string) (rest string, lits []string, ok bool) {
	if strings.IndexByte(code, '`') < 0 || !strings.ContainsAny(code, `'"`) {
		return code, nil, false
	}
	i := 0
	if lang == "php" && strings.HasPrefix(code, "<?php") {
		i = len("<?php")
	}
	var out []byte
	kept := 0 // code[:kept] is already in out
	// prev is what the last thing read was: a word ('w'), a variable ('v'),
	// a literal or command ('l'), a closing parenthesis (')') or a
	// separator (0).
	var prev byte
	for i < len(code) {
		c := code[i]
		switch {
		case isSpace(c):
			i++
		case c == ';' || c == ',' || c == '=':
			prev = 0
			i++
		case c == '(':
			// A parenthesis after a value calls it: $f('x'), 'name'('x').
			if prev != 0 && prev != 'w' {
				return code, nil, false
			}
			prev = 0
			i++
		case c == ')':
			prev = ')'
			i++
		case c == '\'' || c == '"':
			// m'..', $main'x: a quote glued to a name is not surely a string.
			if i > 0 && isIdentByte(code[i-1]) {
				return code, nil, false
			}
			end := plainLiteral(lang, code, i)
			if end < 0 {
				return code, nil, false
			}
			if lit := code[i+1 : end]; strings.IndexByte(lit, '`') >= 0 {
				if len(lits) >= maxPrinted {
					return code, nil, false
				}
				lits = append(lits, lit)
				out = append(out, code[kept:i]...)
				kept = end + 1
			}
			prev = 'l'
			i = end + 1
		case c == '`':
			j := strings.IndexByte(code[i+1:], '`')
			// An escape or an interpolation inside a command can make it
			// longer than this pair, or run a string that was set aside.
			if j < 0 || strings.ContainsAny(code[i+1:i+1+j], "\\#$@") {
				return code, nil, false
			}
			prev = 'l'
			i += j + 2
		case c == '$' || c == '@' && lang != "php":
			j := i + 1
			if j >= len(code) || !isASCIILetter(code[j]) && code[j] != '_' {
				return code, nil, false
			}
			for j < len(code) && isIdentByte(code[j]) {
				j++
			}
			prev = 'v'
			i = j
		case isASCIILetter(c) || c == '_':
			j := i + 1
			for j < len(code) && isIdentByte(code[j]) {
				j++
			}
			if !printWord(lang, code[i:j]) {
				return code, nil, false
			}
			prev = 'w'
			i = j
		default:
			return code, nil, false
		}
	}
	if len(lits) == 0 {
		return code, nil, false
	}
	return string(append(out, code[kept:]...)), lits, true
}

// plainLiteral returns the index of the quote that closes the '...' or
// "..." literal opened at code[open], or -1 when the literal is not plain
// text: it is not closed, it interpolates, or it holds an escape that the
// three languages do not read the same way ("\c" and "\M-" in Ruby take the
// next character with them, a quote included).
func plainLiteral(lang, code string, open int) int {
	q := code[open]
	for j := open + 1; j < len(code); j++ {
		c := code[j]
		switch {
		case c == q:
			return j
		case c == '\\':
			// After a byte of a multi-byte character a backslash may be
			// the second half of that character in a legacy encoding.
			if j+1 >= len(code) || code[j-1] >= 0x80 {
				return -1
			}
			if q == '"' && strings.IndexByte("ntr0\\\"'$`", code[j+1]) < 0 {
				return -1
			}
			j++
		case q == '"' && lang != "ruby" && (c == '$' || c == '@'):
			return -1 // "$x[...]", "@{[...]}", "{$x}"
		case q == '"' && lang == "ruby" && c == '#' && j+1 < len(code) && strings.IndexByte("{$@", code[j+1]) >= 0:
			return -1 // "#{...}", "#$x", "#@x"
		}
	}
	return -1
}

// sqlFacts classifies SQL (and redis/mongo shell) text. lower must be
// lower-case.
func (a *analyzer) sqlFacts(lower string) {
	if strings.Contains(lower, "drop database") || strings.Contains(lower, "drop table") || strings.Contains(lower, "drop schema") ||
		strings.Contains(lower, "dropdatabase(") || strings.Contains(lower, ".drop(") || strings.Contains(lower, "drop owned") ||
		strings.Contains(lower, "drop keyspace") || strings.Contains(lower, "drop collection") {
		a.destructive("db_drop")
	}
	if strings.Contains(lower, "truncate ") || strings.Contains(lower, "flushall") || strings.Contains(lower, "flushdb") ||
		strings.Contains(lower, "deletemany({})") || strings.Contains(lower, ".remove({})") {
		a.destructive("db_truncate")
	}
	// DELETE FROM t without a WHERE clause empties the table.
	rest := lower
	for n := 0; n < 8; n++ {
		i := strings.Index(rest, "delete from")
		if i < 0 {
			break
		}
		stmt := rest[i:]
		if j := strings.IndexByte(stmt, ';'); j >= 0 {
			stmt = stmt[:j]
		}
		if !strings.Contains(stmt, "where") {
			a.destructive("db_truncate")
		}
		rest = rest[i+len("delete from"):]
	}
}
