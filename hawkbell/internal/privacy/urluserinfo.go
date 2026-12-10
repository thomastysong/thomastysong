package privacy

import (
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/classify"
)

// URL userinfo in free text.
//
// URL-valued fields drop userinfo when they are parsed (redactURL), and a
// command line has it replaced with its arguments. Everywhere else a URL
// is just part of a string: a tool input value, an error message, prompt
// text or tool output. The pattern pass finds the password there and
// leaves "user:" in front of the marker, and a URL with a user name alone
// is not touched at all. The user name is an account on someone's service,
// so this pass, which every emitted string goes through, replaces the
// whole userinfo: by the password's marker when there is one, by a marker
// of its own otherwise.

// maxAuthority bounds the authority looked at for one URL: a host name is
// at most 253 bytes, the rest is room for userinfo and a marker.
const maxAuthority = 2048

// urlSpelling is one way a "scheme://" is written in text: literally, with
// the slashes JSON-escaped once or twice (a URL inside a JSON string, or
// inside JSON inside a JSON string), or percent-encoded (a URL inside
// another URL's query: "next=https%3A%2F%2Fuser%3Apw%40host"). In the
// percent spelling "%40" is the at sign and "%2F", "%3F", "%23" and "&"
// end the authority; the userinfo is decoded before it is fingerprinted,
// so the marker is the one the same userinfo gets when written plainly.
type urlSpelling struct {
	sep string // after the scheme; lower case when pct
	pct bool
}

var urlSpellings = []urlSpelling{{sep: "://"}, {sep: `:\/\/`}, {sep: `:\\/\\/`}, {sep: "%3a%2f%2f", pct: true}}

// maskURLUserinfo replaces the userinfo of every "scheme://userinfo@host"
// in s, in each spelling of "://". A userinfo that is only markers, or
// only a reference to a value held elsewhere ($TOKEN, ${USER}:${PASS}),
// is kept as written. The scan is linear per spelling: an authority ends
// at the first "/" (or "\\" or "%2F"), so the stretches read for two
// separators never overlap.
func maskURLUserinfo(s string) string {
	if !strings.Contains(s, "@") && !strings.Contains(s, "%4") {
		return s
	}
	for _, sp := range urlSpellings {
		s = maskUserinfoSpelled(s, sp)
	}
	return s
}

func maskUserinfoSpelled(s string, form urlSpelling) string {
	hay := s
	if form.pct {
		if !strings.Contains(s, "%3A") && !strings.Contains(s, "%3a") {
			return s
		}
		hay = asciiLowerStr(s)
	}
	if !strings.Contains(hay, form.sep) {
		return s
	}
	var spans [][2]int
	if strings.Contains(s, markerOpen) || strings.Contains(s, truncOpen) {
		spans = protectedSpans(s)
		sortSpans(spans)
	}
	var b strings.Builder
	last, sp := 0, 0
	for off := 0; off < len(hay); {
		i := strings.Index(hay[off:], form.sep)
		if i < 0 {
			break
		}
		i += off
		start := i + len(form.sep)
		off = start
		if i == 0 || !isSchemeByte(hay[i-1]) {
			continue
		}
		// Read the authority: up to the first byte that cannot be in one,
		// stepping over markers (a marker holds ":" and may follow "@").
		j, at, atEnd := start, -1, -1
	scan:
		for j < len(hay) && j-start <= maxAuthority {
			for sp < len(spans) && spans[sp][1] <= j {
				sp++
			}
			if sp < len(spans) && spans[sp][0] <= j {
				j = spans[sp][1]
				continue
			}
			c := hay[j]
			if c <= ' ' || c == 0x7f || strings.IndexByte("/\\?#\"'<>`", c) >= 0 {
				break
			}
			if form.pct && c == '&' {
				break
			}
			if form.pct && c == '%' && j+2 < len(hay) {
				switch hay[j+1 : j+3] {
				case "2f", "3f", "23":
					break scan
				case "40":
					at, atEnd = j, j+3
					j += 3
					continue
				}
			}
			if c == '@' {
				at, atEnd = j, j+1
			}
			j++
		}
		off = j
		// Userinfo, then at least one byte of host.
		if at <= start || atEnd >= j {
			continue
		}
		u := s[start:at]
		if form.pct {
			u = percentDecode(u)
		}
		repl, ok := userinfoMarker(u)
		if !ok {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(repl)
		last = at
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// percentDecode decodes %XX escapes and leaves anything else, a broken
// escape included, as written. The input is one userinfo (at most
// maxAuthority bytes).
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if h, l := unhex(s[i+1]), unhex(s[i+2]); h >= 0 && l >= 0 {
				b = append(b, byte(h<<4|l))
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func isSchemeByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.'
}

// userinfoMarker returns what replaces a userinfo, and false when it is
// kept as written.
func userinfoMarker(u string) (string, bool) {
	if strings.Contains(u, markerOpen) || strings.Contains(u, truncOpen) {
		// Keep the markers the pattern pass put there, drop what is around
		// them ("user:").
		var kept strings.Builder
		for _, sp := range protectedSpans(u) {
			kept.WriteString(u[sp[0]:sp[1]])
		}
		if kept.Len() == len(u) {
			return "", false
		}
		if kept.Len() > 0 {
			return kept.String(), true
		}
	}
	if keepRef(u) || userinfoRefs(u) {
		return "", false
	}
	return newMarker(classify.KindBasicAuthURL, u), true
}

// userinfoRefs reports "ref:ref" where both parts are references.
func userinfoRefs(u string) bool {
	user, pass, ok := strings.Cut(u, ":")
	return ok && user != "" && pass != "" && keepRef(user) && keepRef(pass)
}
