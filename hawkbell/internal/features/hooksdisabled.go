package features

import "bytes"

// hooksDisabledName is the name the hook installer gives hawkbell's Gemini
// CLI hook, and a word of that hook's command line.
const hooksDisabledName = "hawkbell"

// hooksDisabledByName reports whether text sets a "disabled" key to a value
// that names hawkbell's hook. Gemini CLI skips every hook whose name (or
// command, when the hook has no name) is listed in hooksConfig.disabled. The
// setting is a list of names; a single string there is matched as a
// substring. The lists of the system, user and project settings are merged,
// so one line in any of them is enough and no other file can undo it.
//
// The text is matched as written rather than decoded: an edit carries only a
// fragment of the file, and the enclosing hooksConfig key is often outside
// it. The value has to be a string, a list or an object holding the name in
// one of its strings: "disabled": true beside something called hawkbell is
// another setting. Comments between the tokens are skipped the way the CLI
// skips them, and capitals and \u escapes of ASCII characters are read as
// the plain spelling.
//
// The match is wider than the CLI's own, which compares list entries whole:
// another capitalisation, a longer entry that contains the name (the hook's
// command line, which the CLI compares for a hook installed without a name),
// a nested list and an object are reported too. Each of them is text that
// puts the sensor's hook name into a disabled setting of an agent control
// file, and a write that tries and misses is still worth a finding.
//
// The work is linear in len(text), which the caller has already cut to the
// scan bound: no recursion, and the search resumes behind whatever the last
// candidate consumed.
func hooksDisabledByName(text string) bool {
	b := foldJSONText(text)
	key := []byte(`"disabled"`)
	name := []byte(hooksDisabledName)
	for i := 0; i < len(b); {
		k := bytes.Index(b[i:], key)
		if k < 0 {
			return false
		}
		k += i
		i = k + len(key)
		if escapedAt(b, k) {
			// \"disabled" is the inside of a longer string, not a key.
			continue
		}
		// Resuming at i even when no colon follows keeps the pass linear:
		// what was skipped is white space and comments, which hold no key.
		i = skipJSONSpace(b, i)
		if i >= len(b) || b[i] != ':' {
			continue
		}
		i = skipJSONSpace(b, i+1)
		end, named := jsonValueNames(b, i, name)
		if named {
			return true
		}
		i = end
	}
	return false
}

// foldJSONText returns text with ASCII letters in lower case and with each
// \uXXXX escape of a printable ASCII character other than the quote and the
// backslash replaced by that character, so a key or a name written with
// capitals or escapes compares equal to its plain spelling. Every other
// escape is copied with the character it guards, which leaves the string
// boundaries where they were.
func foldJSONText(text string) []byte {
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c != '\\' || i+1 >= len(text) {
			out = append(out, lowerASCII(c))
			continue
		}
		if text[i+1] == 'u' && i+6 <= len(text) {
			if v, ok := hex4(text[i+2 : i+6]); ok && v >= 0x20 && v < 0x7f && v != '"' && v != '\\' {
				out = append(out, lowerASCII(byte(v)))
				i += 5
				continue
			}
		}
		out = append(out, c, text[i+1])
		i++
	}
	return out
}

func lowerASCII(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + ('a' - 'A')
	}
	return c
}

// hex4 decodes four hexadecimal digits.
func hex4(s string) (v int, ok bool) {
	if len(s) != 4 {
		return 0, false
	}
	for i := 0; i < 4; i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | int(c-'0')
		case c >= 'a' && c <= 'f':
			v = v<<4 | int(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v<<4 | int(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// escapedAt reports whether b[i] follows an odd number of backslashes.
func escapedAt(b []byte, i int) bool {
	n := 0
	for i--; i >= 0 && b[i] == '\\'; i-- {
		n++
	}
	return n%2 == 1
}

// skipJSONSpace returns the index of the first byte at or after i that is
// neither white space nor part of a // or /* */ comment. A comment the text
// cuts short runs to the end of the text.
func skipJSONSpace(b []byte, i int) int {
	for i < len(b) {
		switch c := b[i]; {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			n := bytes.IndexByte(b[i:], '\n')
			if n < 0 {
				return len(b)
			}
			i += n + 1
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			n := bytes.Index(b[i+2:], []byte("*/"))
			if n < 0 {
				return len(b)
			}
			i += n + 4
		default:
			return i
		}
	}
	return i
}

// jsonStringEnd returns the index behind the string that opens at b[i]: past
// its closing quote, or at the line end or text end that cuts it short (a
// JSON string cannot span lines, so a quote left open does not swallow the
// rest of the file).
func jsonStringEnd(b []byte, i int) int {
	for j := i + 1; j < len(b); j++ {
		switch b[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		case '\n':
			return j
		}
	}
	return len(b)
}

// jsonValueNames reads the JSON value that starts at b[i] and reports where
// it ends and whether one of its strings contains name. A string is read to
// its closing quote; a list or an object to its matching bracket, counting
// depth, with every string inside compared and comments skipped; any other
// value (true, 12, null) ends where it starts. A list the text cuts short
// runs to the end of the text.
func jsonValueNames(b []byte, i int, name []byte) (end int, named bool) {
	if i >= len(b) {
		return len(b), false
	}
	switch b[i] {
	case '"':
		end = jsonStringEnd(b, i)
		return end, bytes.Contains(b[i:end], name)
	case '[', '{':
	default:
		return i, false
	}
	depth := 0
	for i < len(b) {
		switch c := b[i]; {
		case c == '"':
			end = jsonStringEnd(b, i)
			if bytes.Contains(b[i:end], name) {
				return end, true
			}
			i = end
			continue
		case c == '/':
			if n := skipJSONSpace(b, i); n > i {
				i = n
				continue
			}
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
			if depth <= 0 {
				return i + 1, false
			}
		}
		i++
	}
	return len(b), false
}
