package privacy

import (
	"encoding/base64"
	"regexp"
	"strings"
	"sync"

	"github.com/thomastysong/thomastysong/hawkbell/internal/classify"
)

// Credentials that have neither a provider format nor a secret name in
// front of them.
//
// classify finds a credential by its shape (provider formats), by the
// name it is assigned to, or by the flag it follows. Three kinds of
// literal pass all of that:
//
//   - a password inside a statement of another language that is itself
//     one argument: SQL ("CREATE USER app IDENTIFIED BY '<pw>'", "ALTER
//     ROLE app PASSWORD '<pw>'") and expect scripts (send "<pw>\r" after a
//     password prompt);
//   - a machine-generated token with no label at all ("deployctl login
//     <token>", "echo <token>", a token in a JSON body or in tool output);
//   - a machine-generated token whose only label is a name ending in
//     "key" (STRIPE_KEY=, --key, -k), which is too common a word to make
//     every value under it a secret.
//
// The first is matched by statement form. The other two are matched by
// looksGenerated, a test for the texture of random base62/base64url text,
// with a lower length under a "key" name than without any label. Where
// the argument vector is known the "key" rules run on it (argrules.go);
// redactLiterals is the text pass for the rest. It runs on command lines,
// argument vectors, tool input values and free-text content (prompt, tool
// output, error text), not on identifiers and paths: tool-use ids and
// request ids are generated tokens too.

const (
	// minBareToken is the shortest unlabelled token treated as generated;
	// minKeyToken applies under a name or flag that ends in "key".
	minBareToken = 24
	minKeyToken  = 20
	maxToken     = 512
	// kindHighEntropy marks a generated token found without any label.
	kindHighEntropy = "high_entropy"
)

// looksGenerated reports text with the texture of a machine-generated
// credential: base62 or base64url characters, upper case, lower case and
// digits mixed without word-like runs, high entropy.
//
// What it must not match is what long tokens in commands usually are:
// hex digests, commit ids and UUIDs (hex only); identifiers
// (TestOAuth2TokenRefreshWithExpiredSession, Sha256DigestUtf8Reader:
// words, so lower-case runs are long, where in random base62 text they
// average 1.7 letters and 62% of neighbouring characters differ in
// class); slugs and resource names (no upper case, or mostly
// separators); file names, versions, host names and paths (the caller
// never passes a token with "." or "/"); and base64 of readable text (a
// payload, kept so that it can be decoded and read).
//
// TestLooksGeneratedRates measures both error rates on 20,000 samples
// each and fails when they move: how many random tokens are recognised
// per length, and how many identifiers built from words and digits are
// taken for tokens.
func looksGenerated(v string, minLen int) bool {
	body := strings.TrimRight(v, "=")
	if len(v)-len(body) > 2 || len(body) < minLen || len(body) > maxToken {
		return false
	}
	var upper, lower, digit, sym, alnum, changes, lowerRuns int
	hexOnly := true
	prev := -1
	for i := 0; i < len(body); i++ {
		c := body[i]
		class := 0
		switch {
		case c >= 'a' && c <= 'z':
			lower++
			hexOnly = hexOnly && c <= 'f'
		case c >= 'A' && c <= 'Z':
			upper++
			class = 1
			hexOnly = hexOnly && c <= 'F'
		case c >= '0' && c <= '9':
			digit++
			class = 2
		case c == '-':
			sym++
			prev = -1
			continue
		case c == '_' || c == '+' || c == '~':
			sym++
			hexOnly = false
			prev = -1
			continue
		default:
			return false
		}
		alnum++
		if class != prev {
			if prev >= 0 {
				changes++
			}
			if class == 0 {
				lowerRuns++
			}
		}
		prev = class
	}
	switch {
	case hexOnly: // digests, commit ids, UUIDs
		return false
	case upper == 0 || lower == 0 || digit == 0:
		return false
	case sym*8 > len(body): // words joined by separators
		return false
	case lower*2 > lowerRuns*5: // lower-case runs average over 2.5 letters: words
		return false
	case changes*100 < genChangesPct*(alnum-1):
		return false
	case classify.Entropy(body) < 3.5:
		return false
	}
	return !readableBase64(v)
}

// genChangesPct is the share of neighbouring letters and digits that must
// differ in class (lower, upper, digit).
const genChangesPct = 40

// readableBase64 reports base64 (either alphabet, padded or not) of
// mostly printable text.
func readableBase64(v string) bool {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		b, err := enc.DecodeString(v)
		if err != nil || len(b) < 12 {
			continue
		}
		printable := 0
		for _, c := range b {
			if c >= 0x20 && c < 0x7f || c == '\n' || c == '\t' || c == '\r' {
				printable++
			}
		}
		if printable*100 >= 85*len(b) {
			return true
		}
	}
	return false
}

// keyName reports a name that ends in the word "key" (KEY, STRIPE_KEY,
// stripeKey, signing-key) and is not the public half of a pair. "monkey"
// and "HOTKEY" do not end in the word.
func keyName(name string) bool {
	n := len(name)
	if n < 3 || n > 128 || !strings.EqualFold(name[n-3:], "key") {
		return false
	}
	if n > 3 {
		switch before := name[n-4]; {
		case before == '_' || before == '-' || before == '.':
		case name[n-3:] == "Key" && (before >= 'a' && before <= 'z' || before >= 'A' && before <= 'Z' || before >= '0' && before <= '9'):
		default:
			return false
		}
	}
	return !strings.Contains(strings.ToLower(name), "pub")
}

// keyFlag reports "-k", "--key" and flags whose name ends in "-key" or
// "_key" ("--stripe-key").
func keyFlag(flag string) bool {
	if flag == "-k" {
		return true
	}
	name := strings.TrimLeft(flag, "-")
	if d := len(flag) - len(name); d < 1 || d > 2 || len(name) < 3 {
		return false
	}
	return keyName(name)
}

var literalRegexes = sync.OnceValue(func() (re struct{ sql, expect, pexpect *regexp.Regexp }) {
	// A quoted literal, as written or with its quotes escaped for an
	// enclosing shell string: '..', "..", \"..\", \'..\'.
	const lit = `(?:'((?:[^'\\]|\\.|'')*)'|"((?:[^"\\]|\\.)*)"|\\"((?:[^"\\]|\\[^"])*)\\"|\\'((?:[^'\\]|\\[^'])*)\\')`
	// CREATE|ALTER USER|ROLE|LOGIN .. IDENTIFIED [WITH plugin] BY [PASSWORD] <lit>
	// CREATE|ALTER USER|ROLE|LOGIN .. [ENCRYPTED] PASSWORD [=] <lit>
	// GRANT .. IDENTIFIED BY <lit>      SET PASSWORD [FOR x] = <lit> | PASSWORD(<lit>)
	re.sql = regexp.MustCompile(`(?is)\b(?:create|alter|grant|set)\b[^;]{0,300}?\b(?:identified\s+(?:with\s+\S{1,64}\s+)?by(?:\s+password)?|password)\s*(?:=\s*|\(\s*)?` + lit)
	// expect <password prompt> .. send <lit or {..}>
	re.expect = regexp.MustCompile(`(?is)\bexpect\b[^\n;]{0,160}?(?:assword|assphrase|passcode)[^\n;]{0,80}?[;\n{}\s]+send\s+(?:--\s+)?(?:` + lit + `|\{([^{}]*)\})`)
	// child.expect('..assword..'); child.sendline('<pw>')
	re.pexpect = regexp.MustCompile(`(?is)\.expect\w*\(\s*[^)]{0,160}?(?:assword|assphrase|passcode)[^)]{0,80}?\)[\s;]*[\w.]{1,64}\.send(?:line)?\(\s*` + lit)
	return re
})

// redactLiterals replaces the literals described at the top of this file.
// Markers already in s are left as they are.
func redactLiterals(s string) string {
	if len(s) < 8 {
		return s
	}
	if len(s) <= maxTextScan {
		low := strings.ToLower(s)
		re := literalRegexes()
		if strings.Contains(low, "password") || strings.Contains(low, "identified") {
			s = replaceGroups(s, re.sql, classify.KindPassword)
		}
		if strings.Contains(low, "send") && strings.Contains(low, "expect") {
			s = replaceGroups(s, re.expect, classify.KindPassword)
			s = replaceGroups(s, re.pexpect, classify.KindPassword)
		}
	}
	return redactBareTokens(s)
}

// replaceGroups replaces, in every match of re, the capture group that
// took part (the alternatives of one literal) with a marker of kind.
// Trailing "\r" and "\n" escapes of a sent line stay outside the marker.
// Empty values, references ($PW) and values that are already markers are
// kept.
func replaceGroups(s string, re *regexp.Regexp, kind string) string {
	locs := re.FindAllStringSubmatchIndex(s, 64)
	if locs == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		for g := 2; g+1 < len(loc); g += 2 {
			a, e := loc[g], loc[g+1]
			if a < 0 || a < last {
				continue
			}
			v := s[a:e]
			for _, esc := range []string{`\\r`, `\\n`, `\r`, `\n`} {
				for strings.HasSuffix(v, esc) {
					v = v[:len(v)-len(esc)]
				}
			}
			if v == "" || keepRef(v) || strings.Contains(v, truncOpen) {
				continue
			}
			b.WriteString(s[last:a])
			b.WriteString(newMarker(kind, v))
			last = a + len(v)
			break
		}
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// tokenDelim are the bytes that end a token: white space, quotes, shell
// and JSON punctuation, and the separators of name=value and name: value.
// "." and "/" are not: a file name, host name, version or path is one
// token, and never a candidate.
func tokenDelim(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '"', '\'', '`', ',', ';', '(', ')', '[', ']', '{', '}', '<', '>', '|', '&', '\\', '=', ':', 0:
		return true
	}
	return false
}

// redactBareTokens replaces every token of s that looksGenerated with a
// high_entropy marker.
func redactBareTokens(s string) string {
	if len(s) < minBareToken {
		return s
	}
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		for i < len(s) && tokenDelim(s[i]) {
			i++
		}
		start := i
		for i < len(s) && !tokenDelim(s[i]) {
			i++
		}
		if n := i - start; n < minBareToken || n > maxToken || !looksGenerated(s[start:i], minBareToken) {
			continue
		}
		// Base64 padding belongs to the token before it.
		end := i
		for end < len(s) && s[end] == '=' && end-i < 2 {
			end++
		}
		b.WriteString(s[last:start])
		b.WriteString(newMarker(kindHighEntropy, s[start:end]))
		last, i = end, end
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}
