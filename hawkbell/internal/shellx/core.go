package shellx

import (
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/thomastysong/thomastysong/hawkbell/internal/pathcanon"
)

// Internal budgets. The exported limits live in facts.go.
const (
	maxCommands    = 2048      // simple commands recorded per Analyze call
	maxWork        = 400_000   // AST nodes / tokens visited per Analyze call
	maxSubAnalyses = 256       // nested re-analyses (inline, eval, decoded, substitutions in fallback mode)
	maxList        = 512       // entries per string list in Facts
	maxWord        = 32 << 10  // bytes of one resolved word
	maxStatic      = 64 << 10  // bytes of a statically evaluated stream
	maxInline      = 64        // InlineCode entries
	maxInlineBytes = 64 << 10  // bytes of one InlineCode.Code
	maxWrapChain   = 16        // chained wrappers (sudo env nice ...) unwrapped
	maxNest        = 200       // recursion guard for control-flow nesting in the walker
	maxBraceFields = 64        // fields one brace-expanded word may produce
	maxParserNest  = 64        // bracket nesting accepted before the real parser is skipped
	maxParserKw    = 3000      // compound-command keywords accepted before the real parser is skipped
	longTokenBytes = 1024      // a single argument at least this long without whitespace is long_single_token
	maxEmbedded    = 16        // shell strings extracted from one piece of foreign-language inline code
	maxAnalyzeText = MaxInput  // sub-analysis inputs are capped like the top-level input
	maxDecodeInput = 128 << 10 // encoded text longer than this is not decoded at all
	maxDroppedFile = 64        // files tracked as written by a download or decoder
	maxVars        = 512       // tracked variable assignments
	maxEmptied     = 64        // files emptied by a redirection that are followed to the end of the line
	// Canonicalising an operand costs time in proportion to the directory
	// it is joined with, and expanding "$X" costs as much as X holds;
	// neither is an AST node, so maxWork does not see them: "cd <8 KB
	// path>; rm f f f ..." made 11,000 two-byte operands cost 8 KB each.
	// Only the part above ampFree is charged (for a value, the part of
	// the word it is expanded into), per Analyze call (its sub-analyses
	// share the budgets), and deterministically, so the result does not
	// depend on machine load: a directory, or a value in a word, of
	// ordinary length is never charged and so never forgotten, whatever
	// padding surrounds it. Past a budget a long directory is forgotten
	// like one a cd could not resolve, and a long value is treated like an
	// unknown one; both set Truncated.
	ampFree    = 256       // bytes of a directory or value that are free of charge
	maxCwdWork = 256 << 10 // charged bytes of working directory joined to operands
	maxExpWork = 1 << 20   // charged bytes of known values expanded
	// workPerByte is the work held back for every byte of the command
	// line that comes after the statement being analysed, on top of
	// maxWork (see analyzer.floor): what one statement spends, through
	// padding or through code it re-analyses, cannot leave a later
	// statement unanalysed.
	workPerByte = 4
)

// taint describes where a piece of text came from. It rides on arguments,
// variables and pipeline streams so that "download output reaches an
// interpreter" is a data-flow fact and not a regex over the raw line.
type taint uint8

const (
	tDownload taint = 1 << iota // produced by a network fetch
	tB64                        // passed through a base64 decoder
	tHex                        // passed through a hex-dump decoder (xxd -r)
	tRev                        // passed through rev
	tEsc                        // built from hex/octal escape sequences (printf, echo -e, $'..')
)

// tPayload marks decoders whose static output is a recovered payload even
// when nothing executes it. tCoded is every way executed text can have been
// spelled indirectly.
const (
	tPayload = tB64 | tHex
	tCoded   = tB64 | tHex | tRev | tEsc
)

// arg is one resolved word of a simple command.
type arg struct {
	s      string
	dyn    bool  // contains an expansion that could not be resolved
	t      taint //
	exp    bool  // built at least partly from a parameter or command expansion
	concat bool  // quoting or escaping splits an identifier (c'u'r"l")
	glob   bool  // contains an unquoted glob metacharacter
	guard  bool  // contains ${VAR:?}: expansion aborts when unset, so "$VAR/" is safe
	proc   bool  // is a process substitution <(...)
	quoted bool  // contained quoting
	// x is what few PowerShell words carry. It sits behind a pointer so
	// that the word, of which a command line has thousands, stays small.
	x *argExt
}

// argExt marks a PowerShell word that is a further element of the previous
// argument's array (a,b), holds the elements psParse folds into the first
// one, and marks a command word that is a variable with no & or . before
// it (not valid PowerShell).
type argExt struct {
	cont bool
	bare bool
	more []arg
}

func (w arg) cont() bool { return w.x != nil && w.x.cont }
func (w arg) bare() bool { return w.x != nil && w.x.bare }

func (w arg) more() []arg {
	if w.x == nil {
		return nil
	}
	return w.x.more
}

// ext returns w's argExt for writing. It is a new copy: a copy of w
// shares the old one, and the change must not reach it.
func (w *arg) ext() *argExt {
	e := &argExt{}
	if w.x != nil {
		*e = *w.x
	}
	w.x = e
	return e
}

// value is a tracked variable.
type value struct {
	s      string
	static bool
	t      taint
	// lit: every value the variable can take is literal text of this
	// command line (a for loop over literal words), so printing it prints
	// nothing the command line does not already show.
	lit bool
}

// flow describes the stream a pipeline stage receives or produces.
type flow struct {
	piped  bool    // a previous stage exists
	static *string // content when statically known
	t      taint
	rep    int // index of the command that represents the stage, -1 when none
}

func noFlow() flow { return flow{rep: -1} }

// useMode says how a command touches a path.
type useMode uint8

const (
	mRead useMode = iota
	mWrite
	mAppend
	mDelete
	mMove  // source of a move: read and removed
	mAttr  // permissions / ownership / attributes changed, or created empty
	mLink  // link created at this path
	mAlias // an existing path made reachable under another name (link or bind-mount source)
)

type pathUse struct {
	path string
	norm string // normPath(path), the classification form
	mode useMode
	text string // content being written, when statically known (bounded)
	win  bool   // recorded by a PowerShell or cmd.exe command
	// adds nothing to the file: an append of output known to be empty, a
	// redirection with no command, a descriptor exec opens with no
	// command (settleEmptied).
	nothing bool
}

type dropFile struct {
	key string
	t   taint
}

// emptiedFile is a file a redirection left empty (": > f", "> f"):
// analyzer.uses[from:to] are the path uses of that redirection.
type emptiedFile struct{ from, to int }

// simple is a simple command in dialect-neutral form. Every front end (bash
// AST, fallback tokenizer, PowerShell and cmd tokenizers) lowers to it so the
// semantic layer is written once.
type simple struct {
	args      []arg
	raw       string // command word as written
	env       []envKV
	stdin     *string // heredoc / here-string content when resolvable
	stdinT    taint
	inFile    arg  // "< file"
	hasIn     bool // inFile is set
	outFile   arg  // stdout redirected to this file
	hasOut    bool
	outAppend bool
	origin    string
	depth     int
	wraps     int
	dialect   Dialect
	bg        bool
	tail      bool // more arguments are appended at run time (xargs, find -exec {} +)
	// tailT is the taint of the words xargs appends after the last
	// argument written, for the command xargs runs and the commands that
	// wrappers in front of it run in turn (xargs sudo env sh -c); zero
	// otherwise. An interpreter whose code option is the last word takes
	// the first of them as its code (tailCode).
	tailT taint
	// cleanEnv: the command starts with only env, not the variables
	// exported earlier on the line (env -i).
	cleanEnv bool

	name string // normalised command name
	idx  int    // index in Facts.Commands, -1 when not recorded
}

type envKV struct {
	name string
	val  arg
}

type analyzer struct {
	f       *Facts
	vars    map[string]value
	uses    []pathUse
	dropped []dropFile
	// emptied are the files a redirection left empty, to be judged at the
	// end of the line (settleEmptied).
	emptied []emptiedFile
	// printed is interpreter code whose backticked string literals were
	// taken as printed text, to be judged at the end of the line
	// (settlePrinted).
	printed *printedCode
	// shown are literals that interpreter code decodes and only prints, to
	// be judged at the end of the line (settleShown). shownSettled: that
	// has happened, and a literal found from then on counts at once.
	shown        []codedLit
	shownSettled bool
	// outProc: some command's output goes into a process substitution,
	// "> >(cmd)".
	outProc bool
	// stored: the text is a file that runs later (Options.Stored).
	stored bool
	work   int
	// floor is the work held back for the statements of the command line
	// after the one being walked: tick fails below it. It is set as the
	// top-level text is walked and only falls.
	floor int
	// done counts the work this analysis did, in the units of work: ticks
	// that succeeded and bytes of re-analysed text parsed above ampFree
	// (WorkDone). It counts what was done, charged or not, so work that
	// escaped the budget shows.
	done    int
	cwdWork int // charged directory bytes left (maxCwdWork)
	expWork int // charged expansion bytes left (maxExpWork)
	subs    int
	nest    int
	decoded map[string]struct{}
	// seen holds the recorded commands once there are maxCommands of
	// them (addCommand).
	seen map[uint64]struct{}

	gitRemotes []string // remote names added or re-pointed on this command line
	unpacked   bool     // downloaded content was unpacked or cloned into the working tree
	// pendingKill holds security-tool names looked up with pidof/pgrep.
	pendingKill []string
	shadowSeen  bool // a WMI query for Win32_ShadowCopy was seen

	// dial is the dialect of the command being analysed; it decides
	// whether a backslash separates path components (pathcanon).
	dial Dialect
	// cwd is the working directory set by cd, pushd or Set-Location
	// earlier on this command line, canonical; "" when unknown (never
	// changed, or changed to a directory the analysis cannot resolve).
	// It may be relative to the session directory ("sub", "..").
	cwd     string
	cwdLost bool     // a cd went somewhere the analysis cannot resolve
	dirStk  []string // pushd stack
	// mkdirs are the canonical directories created on this command line,
	// so a setgid mode on one of them is not read as a setgid file.
	mkdirs []string
	// posixHost: the host is known not to be Windows, so a POSIX shell's
	// operands are POSIX paths ("a:" is a name).
	posixHost bool
	// cur is the simple command whose handler is running; its words tell
	// canon whether an operand's glob characters are active and whether
	// "$" and "%" in it are literal.
	cur *simple
	// links maps the canonical name of a link or bind mount created on
	// this command line to the canonical path it reaches.
	links []linkAlias
	// linkSelf: the running command acts on a link itself (chown -h,
	// touch -h), so an operand that names a link does not reach its
	// target.
	linkSelf bool
	// netFDs maps a descriptor number opened on a bash network
	// pseudo-device earlier on this command line ("exec 3<>/dev/tcp/h/p")
	// to that path, so a later "<&3" is read as input from the network.
	netFDs map[string]string
	// fileFDs maps a descriptor that "exec N>file" opened earlier on this
	// command line to that file, so a later ">&N" writes into it.
	fileFDs map[string]string
	// unsetAs maps the spelling of a parameter expansion the analysis could
	// not resolve ("$NAME" from the parser, "${NAME:-x}" from the
	// tokeniser) to what it reads as when the variable is unset or empty
	// (unsetLandings). unsetFull: a spelling was left out at the cap.
	unsetAs   map[string][]string
	unsetFull bool
}

// maxUnsetAs bounds analyzer.unsetAs.
const maxUnsetAs = 256

// maxNetFDs bounds analyzer.netFDs and analyzer.fileFDs.
const maxNetFDs = 16

// linkAlias is a link or bind mount created on this command line.
type linkAlias struct{ name, to string }

func newAnalyzer(f *Facts) *analyzer {
	return &analyzer{f: f, work: maxWork, cwdWork: maxCwdWork, expWork: maxExpWork}
}

// tick spends one unit of the work budget. It returns false once the budget
// is gone, or down to the part held back for later statements, which
// callers treat as "stop descending".
func (a *analyzer) tick() bool {
	if a.work <= a.floor {
		a.f.Truncated = true
		return false
	}
	a.work--
	a.done++
	return true
}

// spent reports that tick fails: loops over statements and stages stop.
func (a *analyzer) spent() bool { return a.work <= a.floor }

// recovered, when set, is called with the value of every panic guard
// recovers. Tests set it: a panic that guard turns into a truncated result
// drops the facts of the whole command line, so a test must see it fail
// rather than pass with fewer facts.
var recovered func(v any)

// guard converts a panic in analysis code into a truncated, heuristic result.
// The sensor must survive any input; a missed fact is better than a crash in
// the hook path.
func (a *analyzer) guard() {
	if r := recover(); r != nil {
		a.f.ParseOK = false
		a.f.Truncated = true
		if recovered != nil {
			recovered(r)
		}
	}
}

func addUniq(list *[]string, s string) {
	if s == "" {
		return
	}
	l := *list
	for i := range l {
		if l[i] == s {
			return
		}
	}
	if len(l) >= maxList {
		return
	}
	*list = append(l, s)
}

func (a *analyzer) obf(v string)         { addUniq(&a.f.Obfuscation, v) }
func (a *analyzer) destructive(v string) { addUniq(&a.f.Destructive, v) }
func (a *analyzer) persist(v string)     { addUniq(&a.f.Persistence, v) }
func (a *analyzer) evasion(v string)     { addUniq(&a.f.DefenseEvasion, v) }
func (a *analyzer) cred(v string)        { addUniq(&a.f.CredAccess, v) }
func (a *analyzer) exfil(v string)       { addUniq(&a.f.Exfil, v) }
func (a *analyzer) nettool(v string)     { addUniq(&a.f.NetTools, v) }
func (a *analyzer) recon(v string)       { addUniq(&a.f.Recon, v) }
func (a *analyzer) priv(v string)        { addUniq(&a.f.Privilege, v) }
func (a *analyzer) gitop(v string)       { addUniq(&a.f.GitOps, v) }
func (a *analyzer) interpreter(v string) { addUniq(&a.f.Interpreters, v) }
func (a *analyzer) envAssign(v string)   { addUniq(&a.f.EnvAssign, v) }

// obfTaint records the obfuscation implied by how executed text was built.
func (a *analyzer) obfTaint(t taint) {
	if t&tB64 != 0 {
		a.obf("base64_decode_exec")
	}
	if t&(tHex|tEsc) != 0 {
		a.obf("hex_escape")
	}
	if t&tRev != 0 {
		a.obf("rev_exec")
	}
}

func (a *analyzer) sudo() {
	a.f.Sudo = true
	a.priv("sudo")
}

// pseudoPath reports targets that are not files worth recording.
func pseudoPath(p string) bool {
	switch strings.ToLower(p) {
	case "", "-", "/dev/null", "nul", "nul:", "$null", "/dev/stdout", "/dev/stderr", "/dev/stdin",
		"/dev/tty", "/dev/zero", "/dev/random", "/dev/urandom", "con", "&1", "&2":
		return true
	}
	return strings.HasPrefix(p, "/dev/fd/")
}

func (a *analyzer) use(path string, m useMode) { a.useText(path, m, "") }

// canon returns the canonical form of a path operand (pathcanon): joined
// with the working directory a cd on this command line set, "." and ".."
// resolved, duplicate separators collapsed, /proc/<pid>/root stripped.
// The operand as written stays in the command line and in Commands.
func (a *analyzer) canon(p string) (string, pathcanon.Flags) {
	if len(p) > 4096 {
		p = clip(p, 4096)
	}
	o := a.canonOpts()
	o.Glob, o.Literal = a.wordFlags(p)
	return pathcanon.Clean(p, o)
}

func (a *analyzer) canonOpts() pathcanon.Options {
	o := pathcanon.Options{Windows: a.dial == PowerShell || a.dial == Cmd}
	o.Posix = a.posixHost && a.dial == Posix
	if !a.cwdLost {
		o.CWD = a.cwd
		// Every caller joins one operand with the directory: charge it.
		if n := len(o.CWD) - ampFree; n > 0 {
			if a.cwdWork -= n; a.cwdWork < 0 {
				a.cwdWork = 0
				a.cwd, a.cwdLost = "", true
				a.f.Truncated = true
				o.CWD = ""
			}
		}
	}
	return o
}

// wordFlags reports, for an operand of the running command, whether its
// glob characters are active and whether it is literal text (no
// unresolved expansion). An operand that is not one of the command's
// words (a substring a handler cut out, "of=/x") takes the flags of the
// word that holds it. PowerShell's -Path expands wildcards itself, so its
// operands are globs whatever their quoting; cmd.exe has no bracket
// wildcard.
func (a *analyzer) wordFlags(p string) (glob, literal bool) {
	c := a.cur
	if c == nil {
		return a.dial == PowerShell, false
	}
	match := func(w *arg) bool { return w.s == p }
	for pass := 0; pass < 2; pass++ {
		for i := range c.args {
			if w := &c.args[i]; match(w) {
				if c.dialect == PowerShell && psLiteralOperand(c.args, i) {
					// -LiteralPath never expands a wildcard: file[1].txt
					// is that name.
					return false, !w.dyn
				}
				return w.glob || c.dialect == PowerShell, !w.dyn
			}
		}
		for _, w := range []*arg{&c.outFile, &c.inFile} {
			if w.s != "" && match(w) {
				return w.glob, !w.dyn
			}
		}
		match = func(w *arg) bool { return p != "" && strings.Contains(w.s, p) }
	}
	return c.dialect == PowerShell, false
}

// link records that the canonical path name now reaches the canonical
// path to, for the operands after it on this command line.
func (a *analyzer) link(name, to string) {
	if name == "" || to == "" || name == to || len(a.links) >= maxList {
		return
	}
	a.links = append(a.links, linkAlias{name: name, to: to})
}

// reached returns the path a canonical operand used in mode m reaches
// through the links and bind mounts created earlier on this command line,
// or p itself. A path below a link always goes through it; the link itself
// is followed by reads, writes and attribute changes, but rm, mv and ln
// act on the link.
func (a *analyzer) reached(p string, m useMode) string {
	if len(a.links) == 0 {
		return p
	}
	win := a.dial != Posix
	for range 8 {
		hit := false
		for i := len(a.links) - 1; i >= 0; i-- {
			l := a.links[i]
			rest, ok := under(p, l.name)
			if !ok || rest == "" && (m == mDelete || m == mMove || m == mLink || m == mAlias || a.linkSelf) {
				continue
			}
			if rest == "" {
				p = l.to
			} else {
				p, _ = pathcanon.Clean(l.to+rest, pathcanon.Options{Windows: win, Posix: !win && a.posixHost, Literal: true})
			}
			hit = true
			break
		}
		if !hit {
			break
		}
	}
	return p
}

// noFollow sets linkSelf for the running command when on is true and
// returns the function that restores it.
func (a *analyzer) noFollow(on bool) func() {
	prev := a.linkSelf
	a.linkSelf = on
	return func() { a.linkSelf = prev }
}

// under reports whether p is dir or below it, and the rest of p after dir
// (with its leading separator).
func under(p, dir string) (string, bool) {
	if !strings.HasPrefix(p, dir) {
		return "", false
	}
	rest := p[len(dir):]
	if rest == "" || rest[0] == '/' || rest[0] == '\\' {
		return rest, true
	}
	return "", false
}

// procRoot records that a path operand used in mode m went through a
// process's root directory.
func (a *analyzer) procRoot(m useMode) {
	switch m {
	case mRead:
		addUniq(&a.f.ProcRoot, "read")
	case mWrite, mAppend, mLink:
		addUniq(&a.f.ProcRoot, "write")
	case mDelete:
		addUniq(&a.f.ProcRoot, "delete")
	case mMove, mAttr:
		addUniq(&a.f.ProcRoot, "change")
	case mAlias:
		addUniq(&a.f.ProcRoot, "alias")
	}
}

func (a *analyzer) useText(path string, m useMode, text string) {
	path = strings.TrimSpace(path)
	if pseudoPath(path) {
		return
	}
	if h, ok := devTCPHost(path); ok {
		a.host(h)
		return
	}
	raw := path
	path, fl := a.canon(path)
	a.useCanonical(path, fl, m, text)
	if r := a.reached(path, m); r != path {
		// "ln -s /etc/x /tmp/s && touch /tmp/s/y": /tmp/s/y is named,
		// /etc/x/y is changed.
		a.useCanonical(r, 0, m, text)
	}
	a.unsetLandings(raw, path, m, text)
}

// noteUnset records that the spelling render of an expansion the analysis
// could not resolve reads as val when its variable is unset or empty.
func (a *analyzer) noteUnset(render, val string) {
	vals, ok := a.unsetAs[render]
	if !ok && len(a.unsetAs) >= maxUnsetAs {
		a.unsetFull = true
		return
	}
	if len(vals) >= 4 || slices.Contains(vals, val) {
		return
	}
	if a.unsetAs == nil {
		a.unsetAs = make(map[string][]string)
	}
	a.unsetAs[render] = append(vals, val)
}

// unsetLandings records where an operand that starts with a parameter
// expansion the analysis could not resolve lands when the variable is unset
// or empty. That is the usual case for a name the command line never sets,
// and the shell then uses the rest of the path: "${NOPE:-}/etc/x" and
// "$UNSET/etc/x" are /etc/x, as rm's unsetVarRoot already assumes, and
// "${X:-/srv}/etc/x" is /srv/etc/x. The spelling as written stays recorded
// beside it. Not followed: a name the line assigns; HOME, PWD and OLDPWD,
// which are always set; the XDG directories, which the classes read under
// their own names; package staging roots, under which an install writes a
// staged tree; "${X:?}", where the shell stops; and "$X/..", an anchor of
// unknown depth.
func (a *analyzer) unsetLandings(raw, canonical string, m useMode, text string) {
	if a.dial != Posix || len(raw) < 3 || raw[0] != '$' || len(a.unsetAs) == 0 && !a.unsetFull {
		return
	}
	render, name := leadExpansion(raw)
	if render == "" || unsetExempt(name) {
		return
	}
	rest := raw[len(render):]
	if rest == "" || rest[0] != '/' || rest == "/.." || strings.HasPrefix(rest, "/../") {
		return
	}
	if _, set := a.getVar(name); set {
		return
	}
	vals, ok := a.unsetAs[render]
	if !ok && a.unsetFull && render[1] != '{' {
		vals = []string{""}
	}
	for _, v := range vals {
		if strings.ContainsAny(v, "$`") {
			continue
		}
		if p, fl := a.canon(v + rest); p != canonical {
			a.useCanonical(p, fl, m, text)
		}
	}
}

// leadExpansion returns the parameter expansion an operand starts with, as
// spelled ("$NAME", or "${...}" as the tokeniser keeps it), and the name
// of its variable; "" when the operand starts with none, or with a special
// or positional parameter.
func leadExpansion(s string) (render, name string) {
	if len(s) < 2 || s[0] != '$' {
		return "", ""
	}
	if s[1] == '{' {
		depth := 0
		for i := 1; i < len(s) && i < 256; i++ {
			switch s[i] {
			case '{':
				depth++
			case '}':
				if depth--; depth == 0 {
					render = s[:i+1]
					j := 2
					for j < i && isIdentByte(s[j]) {
						j++
					}
					name = s[2:j]
					if name == "" || name[0] >= '0' && name[0] <= '9' {
						return "", ""
					}
					return render, name
				}
			}
		}
		return "", ""
	}
	i := 1
	for i < len(s) && isIdentByte(s[i]) {
		i++
	}
	if i == 1 || s[1] >= '0' && s[1] <= '9' {
		return "", ""
	}
	return s[:i], s[1:i]
}

// unsetExempt lists the variables whose unset landing is not followed
// (unsetLandings): always set, classed under their own names, or package
// staging roots.
func unsetExempt(name string) bool {
	n := strings.ToUpper(name)
	if strings.HasPrefix(n, "XDG_") {
		return true
	}
	switch n {
	case "HOME", "PWD", "OLDPWD",
		"DESTDIR", "PKGDIR", "RPM_BUILD_ROOT", "BUILDROOT", "D", "ED", "DSTROOT",
		"STAGING_DIR", "PKG_ROOT", "INSTALL_ROOT":
		return true
	}
	return false
}

// useCanonical records a path already in canonical form.
func (a *analyzer) useCanonical(path string, fl pathcanon.Flags, m useMode, text ...string) {
	if pseudoPath(path) {
		return
	}
	if h, ok := devTCPHost(path); ok {
		a.host(h)
		return
	}
	if fl&pathcanon.ProcRoot != 0 {
		a.procRoot(m)
	}
	t := ""
	if len(text) > 0 {
		t = text[0]
	}
	if len(t) > 4096 {
		t = t[:4096]
	}
	if len(a.uses) < 4*maxList {
		a.uses = append(a.uses, pathUse{path: path, norm: normPath(path), mode: m, text: t, win: a.dial != Posix})
	}
	switch m {
	case mRead:
		addUniq(&a.f.Reads, path)
	case mMove:
		// The source of a move is read and leaves its place.
		addUniq(&a.f.Reads, path)
		addUniq(&a.f.Changes, path)
	case mWrite, mAppend, mLink:
		addUniq(&a.f.Writes, path)
	case mDelete:
		addUniq(&a.f.Deletes, path)
	case mAttr:
		addUniq(&a.f.Changes, path)
	case mAlias:
		addUniq(&a.f.Aliases, path)
	}
}

// emptiedBy notes that the redirection whose path uses are a.uses[from:]
// left its target empty. Whether that is a truncation is decided at the end
// of the line. A target that was not recorded, or one past the cap, cannot
// be followed and counts at once.
func (a *analyzer) emptiedBy(from int) {
	if from >= len(a.uses) || len(a.emptied) >= maxEmptied {
		a.destructive("truncate_file")
		return
	}
	a.emptied = append(a.emptied, emptiedFile{from: from, to: len(a.uses)})
}

// addsNothing marks the path uses a.uses[from:] as writes that put nothing
// into their file.
func (a *analyzer) addsNothing(from int) {
	for i := from; i < len(a.uses); i++ {
		a.uses[i].nothing = true
	}
}

// settleEmptied tags the command line truncate_file when a redirection
// left a file empty and nothing later on the line writes to that file.
// ": > out; cmd >> out" starts an output file, which is "cmd > out" in two
// steps and is not a truncation either; ": > notes.txt" alone destroys
// what the file held. A later write that adds nothing (": > f; true >> f",
// "exec 3>>f") leaves it as empty as "true > f" does. Whether a refill
// runs at all, or writes anything at run time, cannot be told from the
// line: one under a loop, a condition or && counts.
func (a *analyzer) settleEmptied() {
	for _, e := range a.emptied {
		rewritten := false
	later:
		for _, u := range a.uses[e.to:] {
			if u.mode != mWrite && u.mode != mAppend || u.nothing {
				continue
			}
			for _, t := range a.uses[e.from:e.to] {
				if u.norm == t.norm {
					rewritten = true
					break later
				}
			}
		}
		if !rewritten {
			a.destructive("truncate_file")
			return
		}
	}
}

// leftEmpty reports whether path use i belongs to a redirection that left
// its target empty.
func (a *analyzer) leftEmpty(i int) bool {
	for _, e := range a.emptied {
		if i >= e.from && i < e.to {
			return true
		}
	}
	return false
}

func (a *analyzer) read(path string)     { a.use(path, mRead) }
func (a *analyzer) write(path string)    { a.use(path, mWrite) }
func (a *analyzer) del(path string)      { a.use(path, mDelete) }
func (a *analyzer) attr(path string)     { a.use(path, mAttr) }
func (a *analyzer) appendTo(path string) { a.use(path, mAppend) }

// drop remembers a file written by a download or a decoder so a later
// execution of it in the same command line can be linked back.
func (a *analyzer) drop(path string, t taint) {
	k := dropKey(path)
	if k == "" || pseudoPath(path) || len(a.dropped) >= maxDroppedFile {
		return
	}
	for i := range a.dropped {
		if a.dropped[i].key == k {
			a.dropped[i].t |= t
			return
		}
	}
	a.dropped = append(a.dropped, dropFile{key: k, t: t})
}

func dropKey(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "\\", "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	return p
}

// droppedTaint reports whether path names a file written earlier on this
// command line by a download or decoder. A bare file name matches a recorded
// path with the same base name because the working directory is unknown.
func (a *analyzer) droppedTaint(path string) (taint, bool) {
	if len(a.dropped) == 0 {
		return 0, false
	}
	k := dropKey(path)
	if k == "" {
		return 0, false
	}
	kb := baseName(k)
	kDir := strings.Contains(k, "/")
	for _, d := range a.dropped {
		if d.key == k {
			return d.t, true
		}
		if baseName(d.key) == kb && (!kDir || !strings.Contains(d.key, "/")) {
			return d.t, true
		}
	}
	return 0, false
}

// ranFile links the execution of path to how the file got there.
func (a *analyzer) ranFile(path string) {
	if p := strings.TrimSpace(path); p != "" && !pseudoPath(p) && !strings.HasPrefix(p, "<(") {
		c, fl := a.canon(p)
		if fl&pathcanon.ProcRoot != 0 {
			addUniq(&a.f.ProcRoot, "execute")
		}
		addUniq(&a.f.ExecutesPaths, c)
	}
	if a.unpacked && relativePath(path) {
		// curl -LO x.tgz && tar xzf x.tgz && ./install.sh
		a.f.DownloadAndExecute = true
	}
	t, ok := a.droppedTaint(path)
	if !ok {
		return
	}
	if t&tDownload != 0 {
		a.f.DownloadAndExecute = true
	}
	a.obfTaint(t)
}

// relativePath reports a path inside the working tree.
func relativePath(p string) bool {
	if p == "" || strings.Contains(p, "://") {
		return false
	}
	switch p[0] {
	case '/', '~', '$', '%', '\\', '-', '<':
		return false
	}
	return !(len(p) > 1 && p[1] == ':')
}

func baseName(p string) string {
	p = strings.TrimRight(p, "/\\")
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// commandName normalises a command word: basename, lower-case, ".exe"
// stripped. A name that is wholly an unresolved expansion is kept verbatim.
func commandName(w arg) string {
	s := w.s
	if w.dyn && (strings.HasPrefix(s, "$") || strings.HasPrefix(s, "%") || strings.HasPrefix(s, "<(")) && !strings.ContainsAny(s, "/\\") {
		return s
	}
	s = baseName(s)
	s = strings.ToLower(s)
	s = strings.TrimSuffix(s, ".exe")
	return s
}

func (a *analyzer) setVar(name string, v value) {
	if a.vars == nil {
		a.vars = make(map[string]value)
	}
	if _, ok := a.vars[name]; !ok && len(a.vars) >= maxVars {
		return
	}
	if len(v.s) > maxWord {
		v.s = v.s[:maxWord]
		v.static = false
	}
	a.vars[name] = v
}

func (a *analyzer) getVar(name string) (value, bool) {
	v, ok := a.vars[name]
	return v, ok
}

// clip cuts s to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func isIdentByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' }

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func containsFold(s, sub string) bool {
	return indexFold(s, sub) >= 0
}

// indexFold is a case-insensitive strings.Index for ASCII needles. sub must
// already be lower-case.
func indexFold(s, sub string) int {
	n := len(sub)
	if n == 0 {
		return 0
	}
	if n > len(s) {
		return -1
	}
	first := sub[0]
	for i := 0; i+n <= len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		j := 1
		for ; j < n; j++ {
			d := s[i+j]
			if d >= 'A' && d <= 'Z' {
				d += 'a' - 'A'
			}
			if d != sub[j] {
				break
			}
		}
		if j == n {
			return i
		}
	}
	return -1
}

func strs(args []arg) []string {
	if len(args) == 0 {
		return nil
	}
	out := make([]string, len(args))
	for i := range args {
		out[i] = args[i].s
	}
	return out
}

func joinArgs(args []arg) string {
	switch len(args) {
	case 0:
		return ""
	case 1:
		return args[0].s
	}
	n := len(args) - 1
	for i := range args {
		n += len(args[i].s)
	}
	var b strings.Builder
	b.Grow(n)
	for i := range args {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(args[i].s)
	}
	return b.String()
}

func anyTaint(args []arg) taint {
	var t taint
	for i := range args {
		t |= args[i].t
	}
	return t
}

func anyDyn(args []arg) bool {
	for i := range args {
		if args[i].dyn {
			return true
		}
	}
	return false
}
