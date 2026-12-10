package shellx

import "strings"

// Where a decoded literal goes inside interpreter code. The scan below is
// lexical like the rest of the foreign-language analysis: it follows
// parentheses and string literals, not the language. Whatever it cannot
// place counts as "unknown", and unknown never removes a detection.

const (
	maxCallDepth    = 32 // open calls followed by callContext
	maxDecoderSites = 8  // occurrences of one decoder that are looked at
	maxNameUses     = 16 // uses of a bound name that are followed
	maxShown        = 4  // printed-only literals kept for the end of the line
)

// literalEnd returns the index after the string literal that opens at i,
// or -1 when it does not close. A triple-quoted literal ends at the same
// three quotes.
func literalEnd(code string, i int) int {
	q := code[i : i+1]
	if code[i] != '`' && strings.HasPrefix(code[i:], q+q+q) {
		q = q + q + q
	}
	for j := i + len(q); j < len(code); j++ {
		if code[j] == '\\' {
			j++
			continue
		}
		if strings.HasPrefix(code[j:], q) {
			return j + len(q)
		}
	}
	return -1
}

// callContext scans code from its start to pos and returns the calls whose
// argument lists are open at pos, outermost first and lower-cased, the
// text of the statement in front of the outermost of them (in front of the
// name at pos when no call is open), and where that text ends. ok is false
// when pos cannot be placed: it lies inside a string literal, more calls
// are open than are followed, or a "#" or "/" outside a literal means a
// comment or a regular expression may hide quotes and parentheses from
// this scan. pyComments reads the code as Python instead, where "#" opens
// a comment that ends with its line and "/" only divides.
func callContext(code string, pos int, pyComments bool) (calls []string, lead string, at int, ok bool) {
	if pos > len(code) {
		return nil, "", 0, false
	}
	type open struct {
		callee string
		at     int // where the callee's name starts
	}
	var stack []open
	stmt := 0 // start of the statement being scanned, outside every call
	i := 0
	for i < pos {
		switch c := code[i]; c {
		case '#', '/':
			if !pyComments {
				return nil, "", 0, false
			}
			if c == '#' {
				for i < pos && code[i] != '\n' {
					i++
				}
				continue
			}
		case '\'', '"', '`':
			if i = literalEnd(code, i); i < 0 {
				return nil, "", 0, false
			}
			continue
		case '(':
			if len(stack) >= maxCallDepth {
				return nil, "", 0, false
			}
			k := calleeStart(code, i)
			stack = append(stack, open{strings.ToLower(code[k:i]), k})
		case ')':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case ';', '\n':
			if len(stack) == 0 {
				stmt = i + 1
			}
		}
		i++
	}
	if i > pos {
		return nil, "", 0, false // pos is inside a literal
	}
	at = calleeStart(code, pos)
	if len(stack) > 0 {
		at = stack[0].at
		calls = make([]string, len(stack))
		for n := range stack {
			calls[n] = stack[n].callee
		}
	}
	if at < stmt {
		return nil, "", 0, false
	}
	return calls, strings.TrimSpace(code[stmt:at]), at, true
}

// calleeStart returns where the dotted name that ends at i starts.
func calleeStart(code string, i int) int {
	for i > 0 && (isIdentByte(code[i-1]) || code[i-1] == '.' || code[i-1] == '$') {
		i--
	}
	return i
}

// execLike reports whether a call's name is one of the language's
// code-running calls, with the same reach as hasExecMarker: "exec(" also
// names my_exec(, "subprocess" names every call below the module.
func execLike(lang, callee string) bool {
	for _, m := range execMarkers(lang) {
		name := strings.TrimRight(m, "( '")
		if j := strings.LastIndexByte(name, ' '); j >= 0 {
			name = name[j+1:]
		}
		if name == "" {
			continue
		}
		if strings.HasSuffix(m, "(") && strings.HasSuffix(callee, name) || !strings.HasSuffix(m, "(") && strings.Contains(callee, name) {
			return true
		}
	}
	return false
}

// namesake reports a call that shares its name with a code-running call
// and runs nothing: Python's re.compile and ast.literal_eval, and
// JavaScript's RegExp exec in code that never names child_process.
func namesake(lang, callee, code string) bool {
	switch lang {
	case "python":
		return strings.HasSuffix(callee, ".compile") || strings.HasSuffix(callee, "literal_eval")
	case "javascript":
		return strings.HasSuffix(callee, ".exec") && indexFold(code, "child_process") < 0
	}
	return false
}

// inExecCall reports whether the expression at pos is an argument of a
// call that runs code: exec(decode(...)), os.system(decode(...).decode()),
// eval decode(...).
func inExecCall(lang, code string, pos int) bool {
	calls, lead, _, ok := callContext(code, pos, lang == "python")
	if !ok {
		return false
	}
	for _, c := range calls {
		if execLike(lang, c) && !namesake(lang, c, code) {
			return true
		}
	}
	// Perl and Ruby call without parentheses: eval decode_base64("...").
	if i := strings.LastIndexAny(lead, " \t;"); len(calls) == 0 && (lang == "perl" || lang == "ruby") {
		w := strings.ToLower(lead[i+1:])
		return w == "eval" || w == "system" || w == "exec"
	}
	return false
}

// skeleton returns code with the contents of its string literals blanked,
// so that words can be looked up in the code proper. ok is false when the
// literals cannot be told apart for certain: a "#" or "/" outside a literal
// may start a comment or a regular expression that holds quotes, or a
// literal is left open.
func skeleton(code string) (string, bool) {
	b := []byte(code)
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '#', '/':
			return "", false
		case '\'', '"', '`':
			end := literalEnd(code, i)
			if end < 0 {
				return "", false
			}
			for k := i + 1; k < end-1; k++ {
				b[k] = ' '
			}
			i = end - 1
		}
	}
	return string(b), true
}

// notPlain lists what lets Python code send its own output somewhere else,
// reach a value without naming it, give "print" another meaning or run
// text as code. Code that holds any of these, as a word or inside one, is
// not judged "prints only": the list is wide on purpose.
var notPlain = []string{
	"exec", "eval", "compile", "__", "globals", "locals", "vars", "attr", "builtins", "importlib",
	"dup", "open", "close", "file", "fd", "redirect", "def", "lambda", "class",
}

// plainPrint reports whether Python code leaves print with its usual
// meaning: it writes to the interpreter's own output.
func plainPrint(code string) bool {
	sk, ok := skeleton(code)
	if !ok {
		return false
	}
	for _, w := range notPlain {
		if indexFold(sk, w) >= 0 {
			return false
		}
	}
	plain := true
	check := func(word string, good func(rest string) bool) {
		eachWord(sk, word, func(end int) bool {
			plain = plain && good(sk[skipBlank(sk, end):])
			return plain
		})
	}
	// The sys module is the way to a new sys.stdout.
	check("sys", func(string) bool { return false })
	// "from x import *" can bring a print of its own.
	check("import", func(rest string) bool { return !strings.HasPrefix(rest, "*") })
	// Every mention of print is a call: not "print = f", "as print",
	// "for print in".
	check("print", func(rest string) bool { return strings.HasPrefix(rest, "(") })
	return plain
}

// eachWord calls f with the end of each occurrence of word in s that
// stands alone, compared without case, until f returns false.
func eachWord(s, word string, f func(end int) bool) {
	for at := 0; at < len(s); {
		k := indexFold(s[at:], word)
		if k < 0 {
			return
		}
		at += k
		end := at + len(word)
		alone := (at == 0 || !isIdentByte(s[at-1])) && (end == len(s) || !isIdentByte(s[end]))
		if alone && !f(end) {
			return
		}
		at = end
	}
}

// printedAt reports whether the expression at pos is the first argument of
// a print call that is a statement of its own: "print(" directly in front
// of it, nothing in front of that.
func printedAt(code string, pos int) bool {
	calls, lead, at, ok := callContext(code, pos, false)
	return ok && len(calls) == 1 && lead == "" && strings.TrimSpace(code[at:calleeStart(code, pos)]) == "print("
}

// printedOnly reports that the value of the decoder call at pos provably
// goes nowhere but to the interpreter's own output: the call is printed
// (printedAt), or it is bound to a name whose every use is. It holds for
// Python code that leaves print alone (plainPrint); anything the scan
// cannot place is not "printed only".
func printedOnly(code string, pos int) bool {
	if printedAt(code, pos) {
		return true
	}
	calls, lead, _, ok := callContext(code, pos, false)
	if !ok || len(calls) != 0 {
		return false
	}
	name, ok := assignedName(lead)
	if !ok {
		return false
	}
	// The name is looked up in the code as written: a use inside a literal
	// (an f-string) is a use that cannot be placed.
	uses, only := 0, true
	eachWord(code, name, func(end int) bool {
		if r := code[skipBlank(code, end):]; strings.HasPrefix(r, "=") && !strings.HasPrefix(r, "==") {
			return true // the binding itself, or the name bound again
		}
		uses++
		only = uses <= maxNameUses && printedAt(code, end-len(name))
		return only
	})
	return only
}

// assignedName returns the name in a statement lead of the form "name =".
func assignedName(lead string) (string, bool) {
	s, ok := strings.CutSuffix(lead, "=")
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		if !isIdentByte(s[i]) {
			return "", false
		}
	}
	return s, true
}

// boundLiteral resolves a decoder argument that is a plain name to the
// string literal the name is bound to elsewhere in the code ("p = '...'"):
// one level of binding, the first that binds a literal. args is the text
// after the decoder's opening parenthesis.
func boundLiteral(code, args string) (string, bool) {
	i := skipBlank(args, 0)
	j := i
	for j < len(args) && (isIdentByte(args[j]) || args[j] == '$' && j == i) {
		j++
	}
	name := args[i:j]
	if name == "" || name == "$" || name[0] >= '0' && name[0] <= '9' {
		return "", false
	}
	if k := skipBlank(args, j); k >= len(args) || args[k] != ')' && args[k] != ',' {
		return "", false
	}
	seen := 0
	for at := 0; at+len(name) <= len(code) && seen < maxNameUses; {
		k := strings.Index(code[at:], name)
		if k < 0 {
			break
		}
		at += k
		end := at + len(name)
		if at > 0 && (isIdentByte(code[at-1]) || code[at-1] == '.' || code[at-1] == '$') || end < len(code) && isIdentByte(code[end]) {
			at = end
			continue
		}
		seen++
		r := code[skipBlank(code, end):]
		if strings.HasPrefix(r, "=") && !strings.HasPrefix(r, "==") {
			if lit, _, ok := readStringLit(r[skipBlank(r, 1):]); ok {
				return lit, true
			}
		}
		at = end
	}
	return "", false
}

// literalBefore returns the string literal that ends just before end,
// behind an optional closing bracket: 'x'.unpack(, ['x'].pack(.
func literalBefore(code string, end int) (string, bool) {
	k := end
	for k > 0 && (code[k-1] == ' ' || code[k-1] == ']') {
		k--
	}
	if k < 2 || code[k-1] != '\'' && code[k-1] != '"' {
		return "", false
	}
	q := code[k-1]
	for s := k - 2; s >= 0 && k-s <= maxInlineBytes; s-- {
		if code[s] == q && (s == 0 || code[s-1] != '\\') {
			return code[s+1 : k-1], true
		}
	}
	return "", false
}

// hexLiteral reports text that is a hex dump of at least four bytes.
func hexLiteral(s string) bool {
	if len(s) < 8 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHexDigit(s[i]) {
			return false
		}
	}
	return true
}

// decoderSites calls f with the position of each occurrence of decoder d in
// code (compared without case) and the text after it, until f returns true
// or maxDecoderSites occurrences were seen. cut reports that the scan
// stopped on that budget while the code holds another occurrence, one that
// was never looked at.
func decoderSites(code, d string, f func(pos int, args string) bool) (found, cut bool) {
	at := 0
	for n := 0; n < maxDecoderSites; n++ {
		i := indexFold(code[at:], d)
		if i < 0 {
			return false, false
		}
		at += i
		if f(at, code[at+len(d):]) {
			return true, false
		}
		at += len(d)
	}
	return false, indexFold(code[at:], d) >= 0
}
