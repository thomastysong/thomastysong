package shellx

import "strings"

// fileOp is what a file API call in interpreter code does to the paths in
// its arguments.
type fileOp uint8

const (
	opWrite    fileOp = iota // the first argument is written
	opAppend                 // the first argument is appended to
	opDelete                 // every argument is deleted
	opRmTree                 // every argument is deleted with what is below it (rm -r)
	opRmMaybe                // as opRmTree when an option says recursive, else opDelete
	opOpen                   // the first argument is written when the mode argument says so
	opMove                   // the first argument moves to the second
	opCopy                   // the second argument is written from the first
	opAttr                   // the first argument's mode, owner or time changes
	opAttrLast               // the last argument's mode or owner changes (chmod MODE, LIST)
	opLink                   // the second argument is created as a link
)

type fileCall struct {
	name string
	op   fileOp
}

// fileCalls lists, per language, the calls that change files. Names that
// end in "(" must be called with parentheses; Ruby and Perl names may also
// take their arguments without. JavaScript names without "Sync" are only
// taken as methods (fs.rm, fs.promises.writeFile): bare, they are too
// common as names of other things.
func fileCalls(lang string) []fileCall {
	switch lang {
	case "python":
		return []fileCall{
			{"open(", opOpen}, {"os.open(", opOpen},
			{"os.remove(", opDelete}, {"os.unlink(", opDelete}, {"os.rmdir(", opDelete}, {"os.removedirs(", opDelete},
			{"shutil.rmtree(", opRmTree}, {"os.truncate(", opWrite},
			{"os.rename(", opMove}, {"os.renames(", opMove}, {"os.replace(", opMove}, {"shutil.move(", opMove},
			{"shutil.copy(", opCopy}, {"shutil.copy2(", opCopy}, {"shutil.copyfile(", opCopy}, {"shutil.copytree(", opCopy},
			{"os.chmod(", opAttr}, {"os.chown(", opAttr}, {"os.lchown(", opAttr}, {"shutil.chown(", opAttr},
			{"os.symlink(", opLink}, {"os.link(", opLink},
		}
	case "javascript":
		return []fileCall{
			{"writeFileSync(", opWrite}, {"appendFileSync(", opAppend}, {"createWriteStream(", opWrite},
			{"truncateSync(", opWrite}, {"openSync(", opOpen},
			{"unlinkSync(", opDelete}, {"rmSync(", opRmMaybe}, {"rmdirSync(", opRmMaybe},
			{"renameSync(", opMove}, {"copyFileSync(", opCopy}, {"cpSync(", opCopy},
			{"chmodSync(", opAttr}, {"chownSync(", opAttr}, {"symlinkSync(", opLink},
			{".writeFile(", opWrite}, {".appendFile(", opAppend}, {".truncate(", opWrite},
			{".unlink(", opDelete}, {".rm(", opRmMaybe}, {".rmdir(", opRmMaybe},
			{".rename(", opMove}, {".copyFile(", opCopy}, {".cp(", opCopy},
			{".chmod(", opAttr}, {".chown(", opAttr}, {".symlink(", opLink},
			{"Deno.writeTextFile(", opWrite}, {"Deno.writeFile(", opWrite}, {"Deno.remove(", opRmMaybe}, {"Bun.write(", opWrite},
		}
	case "ruby":
		return []fileCall{
			{"File.write", opWrite}, {"IO.write", opWrite}, {"File.binwrite", opWrite}, {"IO.binwrite", opWrite},
			{"File.open", opOpen}, {"File.new", opOpen},
			{"File.delete", opDelete}, {"File.unlink", opDelete}, {"Dir.rmdir", opDelete}, {"Dir.delete", opDelete},
			{"FileUtils.rm", opDelete}, {"FileUtils.rm_f", opDelete}, {"FileUtils.rm_r", opRmTree}, {"FileUtils.rm_rf", opRmTree},
			{"FileUtils.remove", opDelete}, {"FileUtils.rmtree", opRmTree}, {"FileUtils.remove_dir", opRmTree},
			{"FileUtils.remove_entry", opRmTree}, {"FileUtils.remove_entry_secure", opRmTree}, {"FileUtils.remove_file", opDelete},
			{"File.rename", opMove}, {"FileUtils.mv", opMove}, {"FileUtils.move", opMove},
			{"FileUtils.cp", opCopy}, {"FileUtils.copy", opCopy}, {"FileUtils.cp_r", opCopy}, {"FileUtils.install", opCopy},
			{"File.chmod", opAttrLast}, {"FileUtils.chmod", opAttrLast}, {"File.chown", opAttrLast}, {"FileUtils.touch", opAttr},
			{"File.symlink", opLink}, {"FileUtils.ln_s", opLink}, {"File.truncate", opWrite},
		}
	case "php":
		return []fileCall{
			{"file_put_contents(", opWrite}, {"fopen(", opOpen},
			{"unlink(", opDelete}, {"rmdir(", opDelete}, {"rename(", opMove}, {"copy(", opCopy},
			{"chmod(", opAttr}, {"chown(", opAttr}, {"touch(", opAttr}, {"symlink(", opLink},
		}
	case "perl":
		return []fileCall{
			{"open", opOpen}, {"sysopen", opOpen}, {"unlink", opDelete}, {"rmdir", opDelete}, {"rmtree", opRmTree},
			{"remove_tree", opRmTree}, {"rename", opMove}, {"chmod", opAttrLast}, {"chown", opAttrLast},
			{"symlink", opLink}, {"truncate", opWrite},
		}
	case "lua":
		return []fileCall{{"io.open(", opOpen}, {"os.remove(", opDelete}, {"os.rename(", opMove}}
	}
	return nil
}

// pathMethods are the methods of a Python path object that change the file
// it names: Path('x').write_text(..), p.unlink(). Only a receiver built by
// a path constructor counts, so str.replace and file.open are not taken.
var pathMethods = []fileCall{
	{".write_text(", opWrite}, {".write_bytes(", opWrite}, {".touch(", opAttr}, {".unlink(", opDelete},
	{".rmdir(", opDelete}, {".rename(", opMove}, {".replace(", opMove}, {".chmod(", opAttr},
	{".open(", opOpen}, {".symlink_to(", opLink}, {".hardlink_to(", opLink},
}

// Bounds of the writes pass. Code is attacker-controlled.
const (
	maxCodeBindings = 64   // names tracked per piece of code
	maxPathExpr     = 1024 // bytes of one argument expression resolved
	maxExprDepth    = 4    // nesting of path expressions resolved
	maxCallArgs     = 8    // arguments of one call looked at
	maxCallSites    = 256  // call sites looked at per piece of code
)

// pathVal is what a path expression in code resolves to.
type pathVal struct {
	s string
	// obj: built by a path constructor (Path, Path.home()), so its
	// methods are file operations.
	obj bool
	// known: at least one part of s comes from the code itself (a literal
	// or the home directory); the rest stands as $NAME.
	known bool
}

// codeScope resolves path expressions in one piece of inline code.
type codeScope struct {
	lang string
	vars map[string]pathVal
}

// writesInCode records the files inline interpreter code writes, appends
// to, deletes, moves, copies or re-permissions through the language's own
// file API, the counterpart of readsInCode: python -c "open(p, 'a')",
// node -e "fs.rmSync(p)", ruby -e "File.write(p, s)". The path is taken
// from a literal, a name bound once on the line to a path expression,
// a path constructor or wrapper (Path, expanduser, abspath,
// File.expand_path), or a join of those parts (os.path.join, path.join,
// Path.home() / '.bashrc', os.homedir() + '/.bashrc'). Every path goes
// through classifyUses like a shell operand, so persistence, sensor,
// agent-hook and credential classes apply as for echo > and rm.
func (a *analyzer) writesInCode(lang, code string) {
	calls := fileCalls(lang)
	if calls == nil {
		return
	}
	sc := &codeScope{lang: lang}
	sc.bind(a, code)
	n := 0
	sites := 0
	for _, fc := range calls {
		rest := code
		off := 0
		for n < maxEmbedded && sites < maxCallSites && a.tick() {
			i := strings.Index(rest, fc.name)
			if i < 0 {
				break
			}
			at := off + i
			after := rest[i+len(fc.name):]
			rest, off = after, at+len(fc.name)
			if !sc.callSite(code, at, fc.name, after) {
				continue
			}
			sites++
			args := splitCallArgs(after, strings.HasSuffix(fc.name, "("))
			if fc.op == opOpen && lang == "perl" {
				n += sc.perlOpen(a, args)
				continue
			}
			n += sc.apply(a, fc.op, args)
		}
	}
	if lang != "python" {
		return
	}
	for _, m := range pathMethods {
		rest := code
		off := 0
		for n < maxEmbedded && sites < maxCallSites && a.tick() {
			i := strings.Index(rest, m.name)
			if i < 0 {
				break
			}
			at := off + i
			after := rest[i+len(m.name):]
			rest, off = after, at+len(m.name)
			recv := receiver(code[:at])
			if recv == "" {
				continue
			}
			sites++
			v, ok := sc.resolve(recv, 0)
			if !ok || !v.obj {
				continue
			}
			args := splitCallArgs(after, true)
			switch m.op {
			case opOpen:
				if w, app := sc.openMode(args, 0); w {
					n += sc.record(a, v, app)
				}
			case opMove:
				a.use(v.s, mMove)
				n++
				if len(args) > 0 {
					if d, ok := sc.resolve(args[0], 0); ok {
						a.write(d.s)
					}
				}
			case opLink:
				a.write(v.s)
				n++
			case opDelete:
				a.del(v.s)
				n++
			case opAttr:
				a.attr(v.s)
				n++
			default:
				a.write(v.s)
				n++
			}
		}
	}
}

// callSite reports whether the name found at code[at:] is a call of that
// function and not part of a longer name, a method of something else or
// a word in a string.
func (sc *codeScope) callSite(code string, at int, name, after string) bool {
	if at > 0 && name[0] != '.' {
		prev := code[at-1]
		if isIdentByte(prev) || prev == '$' || prev == '@' || prev == ':' {
			return false
		}
		if prev == '>' && at > 1 && code[at-2] == '-' {
			return false // PHP $obj->unlink(): another object's method
		}
		if prev == '.' && sc.lang != "javascript" {
			// Python's open() is a builtin; x.open( is another object's
			// method (webbrowser.open, Image.open, tarfile.open).
			// JavaScript's fs calls are methods of the module object.
			if sc.lang != "python" || name != "open(" {
				return false
			}
			mod := code[:at-1]
			j := len(mod)
			for j > 0 && isIdentByte(mod[j-1]) {
				j--
			}
			switch mod[j:] {
			case "io", "codecs", "gzip", "bz2", "lzma":
			default:
				return false
			}
		}
	}
	if strings.HasSuffix(name, "(") {
		return true
	}
	// Ruby and Perl: a parenthesis, or a blank and then an argument.
	if after == "" || isIdentByte(after[0]) {
		return false
	}
	j := skipBlank(after, 0)
	if j >= len(after) {
		return false
	}
	switch c := after[j]; {
	case c == '(' || c == '\'' || c == '"' || c == '$' || c == '@':
		return true
	case j > 0 && (isIdentByte(c) || c == '"'):
		// open FH, '>', $p; File.write path, s
		return true
	}
	return false
}

// apply records what one call does with its resolved arguments and returns
// how many paths it recorded.
func (sc *codeScope) apply(a *analyzer, op fileOp, args []string) int {
	if len(args) == 0 {
		return 0
	}
	n := 0
	first := func() (pathVal, bool) { return sc.resolve(args[0], 0) }
	switch op {
	case opWrite, opAppend:
		if v, ok := first(); ok {
			n += sc.record(a, v, op == opAppend)
		}
	case opOpen:
		if w, app := sc.openMode(args, 1); w {
			if v, ok := first(); ok {
				n += sc.record(a, v, app)
			}
		}
	case opDelete, opRmTree, opRmMaybe:
		tree := op == opRmTree
		if op == opRmMaybe {
			// fs.rmSync(p, {recursive: true}), Deno.remove(p, {recursive: true})
			for _, x := range args[1:] {
				if recursiveOption(x) {
					tree = true
				}
			}
		}
		for _, x := range args {
			v, ok := sc.resolve(x, 0)
			if !ok || strings.HasPrefix(v.s, "-") {
				continue
			}
			a.del(v.s)
			n++
			if tree {
				// As rm -r: the home directory, the root or a top-level
				// system directory taken with everything below it.
				if cls := rmTargetClass(arg{s: v.s}); cls != "" {
					a.destructive(cls)
				}
			}
		}
	case opMove, opCopy:
		if v, ok := first(); ok {
			if op == opMove {
				a.use(v.s, mMove)
				n++
			} else if readClass(v.s) != "" {
				// A copy reads its source; as in readsInCode, only a
				// credential source is worth a Reads entry.
				a.read(v.s)
				n++
			}
		}
		if len(args) > 1 {
			if v, ok := sc.resolve(args[1], 0); ok {
				a.write(v.s)
				n++
			}
		}
	case opAttr:
		if v, ok := first(); ok {
			a.attr(v.s)
			n++
		}
	case opAttrLast:
		if len(args) > 1 {
			if v, ok := sc.resolve(args[len(args)-1], 0); ok {
				a.attr(v.s)
				n++
			}
		}
	case opLink:
		if len(args) > 1 {
			if v, ok := sc.resolve(args[1], 0); ok {
				a.write(v.s)
				n++
			}
		}
	}
	return n
}

// recursiveOption reports an options object that sets recursive to true:
// {recursive: true}, { force: true, recursive:true }.
func recursiveOption(x string) bool {
	for rest := x; ; {
		i := strings.Index(rest, "recursive")
		if i < 0 {
			return false
		}
		rest = rest[i+len("recursive"):]
		v := strings.TrimLeft(rest, " \t'\"")
		if strings.HasPrefix(v, ":") && strings.HasPrefix(strings.TrimLeft(v[1:], " \t"), "true") {
			return true
		}
	}
}

func (sc *codeScope) record(a *analyzer, v pathVal, app bool) int {
	if app {
		a.appendTo(v.s)
	} else {
		a.write(v.s)
	}
	return 1
}

// openMode reads the mode argument of an open call (positional at index i,
// or mode= / flags:): whether it writes, and whether it only appends.
// open(p) and open(p, 'r') read.
func (sc *codeScope) openMode(args []string, i int) (write, app bool) {
	var mode string
	for k, x := range args {
		x = strings.TrimSpace(x)
		if name, val, ok := keywordArg(x); ok {
			if name == "mode" || name == "flags" || name == "flag" {
				mode = val
			}
			continue
		}
		if k == i {
			mode = x
		}
	}
	if mode == "" {
		return false, false
	}
	if lit, n, ok := readStringLit(mode); ok && n == len(mode) {
		return writeMode(lit)
	}
	// Flag constants: os.O_WRONLY | os.O_CREAT, File::WRONLY, O_APPEND.
	u := strings.ToUpper(mode)
	switch {
	case strings.Contains(u, "WRONLY") || strings.Contains(u, "RDWR") || strings.Contains(u, "TRUNC") || strings.Contains(u, "CREAT"):
		return true, false
	case strings.Contains(u, "APPEND"):
		return true, true
	}
	return false, false
}

// keywordArg splits "name=value" (Python) or "name: value" (an object
// member in JavaScript, a keyword in Ruby) at its start.
func keywordArg(x string) (name, val string, ok bool) {
	x = strings.TrimLeft(x, "{ ")
	j := 0
	for j < len(x) && isIdentByte(x[j]) {
		j++
	}
	if j == 0 || j >= len(x) {
		return "", "", false
	}
	rest := strings.TrimLeft(x[j:], " ")
	switch {
	case strings.HasPrefix(rest, "=") && !strings.HasPrefix(rest, "=="):
		rest = rest[1:]
	case strings.HasPrefix(rest, ":") && !strings.HasPrefix(rest, "::"):
		rest = rest[1:]
	default:
		return "", "", false
	}
	return x[:j], strings.TrimRight(strings.TrimSpace(rest), "} "), true
}

// writeMode reads an fopen-style mode string: w, x, + write; a appends.
// Ruby's "w:UTF-8" carries an encoding after the colon.
func writeMode(m string) (write, app bool) {
	m, _, _ = strings.Cut(m, ":")
	if m == "" || len(m) > 8 {
		return false, false
	}
	for i := 0; i < len(m); i++ {
		if strings.IndexByte("rwaxbtUes+", m[i]) < 0 {
			return false, false
		}
	}
	switch {
	case strings.ContainsAny(m, "wx+"):
		return true, false
	case strings.Contains(m, "a"):
		return true, true
	}
	return false, false
}

// perlOpen handles open(FH, '>', $p), open(FH, ">$p"), open my $fh,
// '>>', $p and sysopen(FH, $p, O_WRONLY).
func (sc *codeScope) perlOpen(a *analyzer, args []string) int {
	if len(args) < 2 {
		return 0
	}
	m := strings.TrimSpace(args[1])
	lit, n, isLit := readStringLit(m)
	if !isLit || n != len(m) {
		if len(args) > 2 {
			// sysopen FH, PATH, FLAGS
			if w, app := sc.openMode(args, 2); w {
				if v, ok := sc.resolve(args[1], 0); ok {
					return sc.record(a, v, app)
				}
			}
		}
		return 0
	}
	l := strings.TrimSpace(lit)
	var app bool
	switch {
	case strings.HasPrefix(l, ">>"):
		app, l = true, l[2:]
	case strings.HasPrefix(l, "+<"), strings.HasPrefix(l, "+>"):
		l = l[2:]
	case strings.HasPrefix(l, ">"):
		l = l[1:]
	default:
		return 0 // read, pipe or two-argument read
	}
	l = strings.TrimSpace(l)
	if l != "" {
		return sc.record(a, pathVal{s: l, known: true}, app)
	}
	if len(args) > 2 {
		if v, ok := sc.resolve(args[2], 0); ok {
			return sc.record(a, v, app)
		}
	}
	return 0
}

// splitCallArgs splits the arguments of a call. s starts right after the
// function name or its "(": with paren, the list ends at the matching ")";
// without, at the end of the statement. Brackets and string literals are
// skipped as units.
func splitCallArgs(s string, paren bool) []string {
	i := 0
	if !paren {
		i = skipBlank(s, 0)
		if i < len(s) && s[i] == '(' {
			paren = true
			i++
		}
	}
	var args []string
	depth := 0
	start := i
	for i < len(s) && len(args) < maxCallArgs {
		c := s[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			_, n, ok := readStringLit(s[i:])
			if !ok {
				return args
			}
			i += n
			continue
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				return appendArg(args, s[start:i])
			}
			depth--
		case c == ',' && depth == 0:
			args = appendArg(args, s[start:i])
			start = i + 1
		case (c == ';' || c == '\n') && depth == 0 && !paren:
			return appendArg(args, s[start:i])
		}
		if i-start > maxPathExpr {
			return args
		}
		i++
	}
	if !paren && len(args) < maxCallArgs {
		args = appendArg(args, s[start:])
	}
	return args
}

func appendArg(args []string, x string) []string {
	x = strings.TrimSpace(x)
	if x == "" {
		return args
	}
	// Ruby and Perl: "open FH, '>', $p or die" and "File.write p, s if x".
	// The words are looked for outside string literals.
	for i := 0; i < len(x); i++ {
		if c := x[i]; c == '\'' || c == '"' || c == '`' {
			if _, n, ok := readStringLit(x[i:]); ok {
				i += n - 1
				continue
			}
			break
		}
		if x[i] != ' ' {
			continue
		}
		for _, kw := range []string{" or ", " || ", " if ", " unless ", " do"} {
			if strings.HasPrefix(x[i:], kw) {
				return append(args, strings.TrimSpace(x[:i]))
			}
		}
	}
	return append(args, x)
}

// receiver returns the expression a method is called on: the name or the
// call or parenthesised expression right before the dot.
func receiver(before string) string {
	j := len(before)
	// A chain of calls and names: Path('x').expanduser(), (home / 'x').
	for steps := 0; j > 0 && steps < maxExprDepth*2; steps++ {
		if before[j-1] == ')' {
			depth := 0
			for j > 0 {
				j--
				switch before[j] {
				case ')':
					depth++
				case '(':
					depth--
				}
				if depth == 0 {
					break
				}
				if len(before)-j > maxPathExpr {
					return ""
				}
			}
			if depth != 0 {
				return ""
			}
		}
		k := j
		for j > 0 && (isIdentByte(before[j-1]) || before[j-1] == '.') {
			j--
		}
		// Go on past a call only through a method: ").name(".
		if j == k || before[j] != '.' || j == 0 || before[j-1] != ')' {
			break
		}
	}
	r := strings.TrimLeft(before[j:], ".")
	if r == "" || len(r) > maxPathExpr {
		return ""
	}
	return r
}

// bind records the names that the code binds exactly once to an
// expression, in order, so a later binding can use an earlier one.
// Keyword arguments (inside parentheses), attribute and item assignments
// and names bound twice or updated (+=) are left out.
func (sc *codeScope) bind(a *analyzer, code string) {
	type binding struct{ name, rhs string }
	var list []binding
	count := map[string]int{}
	depth := 0
	for i := 0; i < len(code) && len(list) < 4*maxCodeBindings && a.tick(); i++ {
		c := code[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			_, n, ok := readStringLit(code[i:])
			if !ok {
				return
			}
			i += n - 1
			continue
		case c == '(':
			depth++
			continue
		case c == ')':
			if depth > 0 {
				depth--
			}
			continue
		case c != '=' || depth > 0 || i == 0:
			continue
		}
		if i+1 < len(code) && strings.IndexByte("=>~", code[i+1]) >= 0 {
			i++
			continue
		}
		prev := code[i-1]
		if strings.IndexByte("=!<>*/%&|^:.", prev) >= 0 {
			continue
		}
		update := prev == '+' || prev == '-'
		j := i - 1
		if update {
			j--
		}
		for j >= 0 && (code[j] == ' ' || code[j] == '\t') {
			j--
		}
		k := j
		for k >= 0 && isIdentByte(code[k]) {
			k--
		}
		name := code[k+1 : j+1]
		if name == "" || name[0] >= '0' && name[0] <= '9' {
			continue
		}
		if k >= 0 && (code[k] == '.' || code[k] == ']') {
			continue // obj.attr = x, d[k] = x
		}
		count[name]++
		if update {
			count[name]++
			continue
		}
		rhs := code[i+1:]
		if e := statementEnd(rhs); e >= 0 {
			rhs = rhs[:e]
		}
		list = append(list, binding{name, strings.TrimSpace(rhs)})
	}
	for _, b := range list {
		if count[b.name] != 1 || len(sc.vars) >= maxCodeBindings {
			continue
		}
		if v, ok := sc.resolve(b.rhs, 0); ok {
			if sc.vars == nil {
				sc.vars = map[string]pathVal{}
			}
			sc.vars[b.name] = v
		}
	}
}

// statementEnd returns the end of the statement that starts s: the first
// ";" or line end outside brackets and strings, or -1.
func statementEnd(s string) int {
	depth := 0
	for i := 0; i < len(s) && i < maxPathExpr; i++ {
		switch c := s[i]; {
		case c == '\'' || c == '"' || c == '`':
			_, n, ok := readStringLit(s[i:])
			if !ok {
				return i
			}
			i += n - 1
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			if depth == 0 {
				return i
			}
			depth--
		case (c == ';' || c == '\n') && depth == 0:
			return i
		}
	}
	if len(s) > maxPathExpr {
		return maxPathExpr
	}
	return -1
}

// homeExprs are the spellings of the home directory in each language's
// code, compared with blanks and quote styles removed.
var homeExprs = []string{
	"os.path.expanduser('~')", "expanduser('~')", "Path.home()", "pathlib.Path.home()",
	"os.environ['HOME']", "os.getenv('HOME')", "os.environ.get('HOME')", "environ['HOME']",
	"os.homedir()", "require('os').homedir()", "process.env.HOME", "process.env['HOME']", "Deno.env.get('HOME')",
	"Dir.home", "Dir.home()", "ENV['HOME']", "File.expand_path('~')",
	"getenv('HOME')", "$_SERVER['HOME']", "$_ENV['HOME']",
	"$ENV{HOME}", "$ENV{'HOME'}", "os.getenv('HOME')",
}

// Calls that return their one path argument in another spelling.
var pathWrappers = []string{
	"os.path.expanduser", "expanduser", "os.path.abspath", "abspath", "os.path.realpath", "realpath",
	"os.path.normpath", "normpath", "os.path.expandvars", "path.normalize", "fs.realpathSync",
	"File.expand_path", "File.absolute_path", "Pathname.new", "Pathname", "String",
	"str", "os.fspath", "Buffer.from",
}

// Calls that build a path object from their arguments.
var pathCtors = []string{
	"Path", "pathlib.Path", "PurePath", "PosixPath", "pathlib.PurePath", "pathlib.PosixPath", "WindowsPath",
}

// Calls that join their arguments into one path.
var pathJoins = []string{"os.path.join", "path.join", "posixpath.join", "File.join", "path.resolve", "join"}

// resolve returns the path an argument expression names, if the code shows
// enough of it.
func (sc *codeScope) resolve(expr string, depth int) (pathVal, bool) {
	x := strings.TrimSpace(expr)
	if x == "" || len(x) > maxPathExpr || depth > maxExprDepth {
		return pathVal{}, false
	}
	v, ok := sc.resolveExpr(x, depth)
	if !ok || !v.known || v.s == "" || len(v.s) > 512 || strings.Contains(v.s, "://") || strings.ContainsAny(v.s, "\n\r\t") {
		return pathVal{}, false
	}
	return v, true
}

func (sc *codeScope) resolveExpr(x string, depth int) (pathVal, bool) {
	// Strip outer parentheses.
	for len(x) > 1 && x[0] == '(' && closingParen(x, 0) == len(x)-1 {
		x = strings.TrimSpace(x[1 : len(x)-1])
	}
	if x == "" {
		return pathVal{}, false
	}
	// A join with + (any language) or / (Python path objects).
	ops := "+"
	if sc.lang == "python" {
		ops = "+/"
	}
	if parts, op := splitTop(x, ops); len(parts) > 1 {
		out := pathVal{}
		for k, p := range parts {
			pv, ok := sc.resolveExpr(strings.TrimSpace(p), depth+1)
			if !ok {
				pv = pathVal{s: unresolvedName(p)}
			}
			if k > 0 && op == '/' {
				out.s += "/"
			}
			out.s += pv.s
			out.known = out.known || pv.known
			out.obj = out.obj || pv.obj
		}
		return out, true
	}
	if lit, n, ok := readStringLit(x); ok && n == len(x) {
		return pathVal{s: homeInLiteral(lit), known: true}, true
	}
	if isHomeExpr(x) {
		return pathVal{s: "~", known: true, obj: strings.Contains(x, "Path.home")}, true
	}
	if name := strings.TrimLeft(x, "$@"); identOnly(name) {
		v, ok := sc.vars[name]
		return v, ok
	}
	// Trailing methods that do not change which file is named.
	for _, m := range []string{".expanduser()", ".resolve()", ".absolute()", ".to_s", ".to_path", ".as_posix()"} {
		if strings.HasSuffix(x, m) {
			v, ok := sc.resolveExpr(strings.TrimSpace(x[:len(x)-len(m)]), depth+1)
			return v, ok
		}
	}
	// A call: NAME(args).
	if !strings.HasSuffix(x, ")") {
		return pathVal{}, false
	}
	open := strings.IndexByte(x, '(')
	if open <= 0 || closingParen(x, open) != len(x)-1 {
		return pathVal{}, false
	}
	fn := strings.TrimSpace(x[:open])
	args := splitCallArgs(x[open+1:], true)
	in := func(list []string) bool {
		for _, s := range list {
			if fn == s {
				return true
			}
		}
		return false
	}
	switch {
	case in(pathWrappers):
		if len(args) == 0 {
			return pathVal{}, false
		}
		return sc.resolveExpr(args[0], depth+1)
	case in(pathCtors), in(pathJoins):
		out := pathVal{obj: in(pathCtors)}
		for k, p := range args {
			if _, _, kw := keywordArg(p); kw {
				continue
			}
			pv, ok := sc.resolveExpr(p, depth+1)
			if !ok {
				pv = pathVal{s: unresolvedName(p)}
			}
			if k > 0 {
				out.s += "/"
			}
			out.s += pv.s
			out.known = out.known || pv.known
		}
		return out, out.s != ""
	}
	return pathVal{}, false
}

// splitTop splits x at the operators in ops that stand outside strings and
// brackets. It returns x alone when there is none, or when the operators
// differ (a + b / c is not a path).
func splitTop(x, ops string) ([]string, byte) {
	var parts []string
	var op byte
	depth, start := 0, 0
	for i := 0; i < len(x); i++ {
		c := x[i]
		switch {
		case c == '\'' || c == '"' || c == '`':
			_, n, ok := readStringLit(x[i:])
			if !ok {
				return []string{x}, 0
			}
			i += n - 1
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case depth == 0 && strings.IndexByte(ops, c) >= 0:
			if op != 0 && op != c {
				return []string{x}, 0
			}
			if i+1 < len(x) && (x[i+1] == '=' || x[i+1] == c) {
				return []string{x}, 0 // +=, //, ++
			}
			op = c
			parts = append(parts, x[start:i])
			start = i + 1
		}
	}
	if op == 0 {
		return []string{x}, 0
	}
	return append(parts, x[start:]), op
}

// closingParen returns the index of the parenthesis that closes the one at
// open, or -1.
func closingParen(x string, open int) int {
	depth := 0
	for i := open; i < len(x); i++ {
		switch c := x[i]; {
		case c == '\'' || c == '"' || c == '`':
			_, n, ok := readStringLit(x[i:])
			if !ok {
				return -1
			}
			i += n - 1
		case c == '(':
			depth++
		case c == ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func identOnly(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) {
			return false
		}
	}
	return true
}

// unresolvedName renders a part of a path expression the code does not
// show, as an unresolved shell variable is rendered: $NAME.
func unresolvedName(p string) string {
	p = strings.TrimLeft(strings.TrimSpace(p), "$@")
	if identOnly(p) {
		return "$" + p
	}
	return "$_"
}

func isHomeExpr(x string) bool {
	k := strings.Map(func(r rune) rune {
		switch r {
		case ' ', '\t':
			return -1
		case '"':
			return '\''
		}
		return r
	}, x)
	for _, h := range homeExprs {
		if k == h {
			return true
		}
	}
	return false
}

// homeInLiteral replaces a home directory interpolated into a string
// literal with ~: `${os.homedir()}/.bashrc`, "#{Dir.home}/.bashrc",
// f"{Path.home()}/.bashrc".
func homeInLiteral(s string) string {
	for _, pre := range []string{"${os.homedir()}", "${require('os').homedir()}", "${require(\"os\").homedir()}", "${process.env.HOME}", "#{Dir.home}", "#{ENV['HOME']}", "#{ENV[\"HOME\"]}",
		"{Path.home()}", "{os.path.expanduser('~')}", "{os.environ['HOME']}"} {
		if strings.HasPrefix(s, pre) {
			return "~" + s[len(pre):]
		}
	}
	return s
}
