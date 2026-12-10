package gitremote

import "strings"

// parseRemotes returns the URLs a git config file gives its remotes: those
// of the remote named origin, or of every remote when none is named
// origin. It reads the syntax git-config documents (section headers with a
// quoted or a dotted subsection, a variable on the header's line, quoted
// values, backslash escapes, comments, continuation lines) and nothing
// else of the file. It never fails: text that is not a config yields no
// remote.
func parseRemotes(b []byte) []string {
	remotes, _ := parseConfig(b)
	return remotes
}

// utf8BOM is the byte order mark git skips at the start of a config file.
const utf8BOM = "\xef\xbb\xbf"

// parseConfig is parseRemotes that also reports whether it stopped at
// maxLines with text left: a remote further down was not seen.
func parseConfig(b []byte) (remotes []string, cut bool) {
	var origin, others []string
	section, sub := "", ""
	// Only at the very start, as git does; anywhere else it is text.
	rest := strings.TrimPrefix(string(b), utf8BOM)
	lines := 0
	next := func() (string, bool) {
		if rest == "" {
			return "", false
		}
		if lines >= maxLines {
			cut = true
			return "", false
		}
		lines++
		line := rest
		if i := strings.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = ""
		}
		return strings.TrimSuffix(line, "\r"), true
	}
	for {
		line, ok := next()
		if !ok {
			break
		}
		s := strings.TrimLeft(line, " \t")
		if s == "" || s[0] == '#' || s[0] == ';' {
			continue
		}
		if s[0] == '[' {
			end := headerEnd(s)
			if end < 0 {
				section, sub = "", ""
				continue
			}
			section, sub = parseHeader(s[1:end])
			s = strings.TrimLeft(s[end+1:], " \t")
			if s == "" || s[0] == '#' || s[0] == ';' {
				continue
			}
		}
		key, val, hasValue := strings.Cut(s, "=")
		if !hasValue {
			continue
		}
		// The value is read even when it is not wanted: its continuation
		// lines must not be taken for sections and variables.
		v, usable := readValue(val, next)
		if section != "remote" || sub == "" || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		if !usable || v == "" || len(v) > maxURL || hasControl(v) {
			continue
		}
		if sub == "origin" {
			if len(origin) < maxRemotes {
				origin = append(origin, v)
			}
		} else if len(others) < maxRemotes {
			others = append(others, v)
		}
	}
	if len(origin) > 0 {
		return origin, cut
	}
	return others, cut
}

// hasControl reports a byte no URL is written with.
func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// headerEnd is the index of the "]" that closes the section header s
// starts with, or -1. A "]" inside the quoted subsection does not count.
func headerEnd(s string) int {
	quoted := false
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case quoted && c == '\\':
			i++
		case c == '"':
			quoted = !quoted
		case c == ']' && !quoted:
			return i
		}
	}
	return -1
}

// parseHeader splits what stands between the brackets: `remote "origin"`
// (the subsection is case-sensitive, with \" and \\ escapes) or the older
// `remote.origin` (case-insensitive). The section name comes back in lower
// case.
func parseHeader(h string) (section, sub string) {
	h = strings.TrimSpace(h)
	if i := strings.IndexAny(h, " \t\""); i >= 0 {
		section = h[:i]
		q := strings.TrimSpace(h[i:])
		if len(q) < 2 || q[0] != '"' || q[len(q)-1] != '"' {
			return strings.ToLower(section), ""
		}
		var sb strings.Builder
		for j := 1; j < len(q)-1; j++ {
			if q[j] == '\\' && j+1 < len(q)-1 {
				j++
			}
			sb.WriteByte(q[j])
		}
		return strings.ToLower(section), sb.String()
	}
	if i := strings.IndexByte(h, '.'); i >= 0 {
		return strings.ToLower(h[:i]), strings.ToLower(h[i+1:])
	}
	return strings.ToLower(h), ""
}

// readValue decodes a variable's value: surrounding blanks go, double
// quotes group, a backslash escapes the next character, "#" or ";" outside
// quotes starts a comment, and a backslash at the end of the line
// continues the value on the line next returns. A value longer than
// maxURL is read to its end, so that its lines are not taken for
// variables, and reported as not usable.
func readValue(s string, next func() (string, bool)) (string, bool) {
	var sb strings.Builder
	quoted, long := false, false
	keep := 0 // the value so far without trailing blanks
	put := func(c byte, solid bool) {
		if sb.Len() > maxURL {
			long = true
			return
		}
		sb.WriteByte(c)
		if solid {
			keep = sb.Len()
		}
	}
	s = strings.TrimLeft(s, " \t")
	for {
		continued := false
	line:
		for i := 0; i < len(s); i++ {
			c := s[i]
			switch {
			case c == '\\':
				if i+1 >= len(s) {
					continued = true
					break line
				}
				i++
				switch s[i] {
				case 'n':
					put('\n', true)
				case 't':
					put('\t', true)
				case 'b':
					put('\b', true)
				default:
					put(s[i], true)
				}
			case c == '"':
				quoted = !quoted
				keep = sb.Len()
			case !quoted && (c == '#' || c == ';'):
				break line
			default:
				put(c, quoted || (c != ' ' && c != '\t'))
			}
		}
		if !continued {
			break
		}
		var ok bool
		if s, ok = next(); !ok {
			break
		}
	}
	if long {
		return "", false
	}
	return sb.String()[:keep], true
}
