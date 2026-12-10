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

// maskURLUserinfo replaces the userinfo of every "scheme://userinfo@host"
// in s. A userinfo that is only markers, or only a reference to a value
// held elsewhere ($TOKEN, ${USER}:${PASS}), is kept as written. The scan
// is linear: an authority ends at the first "/", so the stretches read for
// two "://" never overlap.
func maskURLUserinfo(s string) string {
	if !strings.Contains(s, "://") || !strings.Contains(s, "@") {
		return s
	}
	var spans [][2]int
	if strings.Contains(s, markerOpen) || strings.Contains(s, truncOpen) {
		spans = protectedSpans(s)
		sortSpans(spans)
	}
	var b strings.Builder
	last, sp := 0, 0
	for off := 0; off < len(s); {
		i := strings.Index(s[off:], "://")
		if i < 0 {
			break
		}
		i += off
		start := i + 3
		off = start
		if i == 0 || !isSchemeByte(s[i-1]) {
			continue
		}
		// Read the authority: up to the first byte that cannot be in one,
		// stepping over markers (a marker holds ":" and may follow "@").
		j, at := start, -1
		for j < len(s) && j-start <= maxAuthority {
			for sp < len(spans) && spans[sp][1] <= j {
				sp++
			}
			if sp < len(spans) && spans[sp][0] <= j {
				j = spans[sp][1]
				continue
			}
			c := s[j]
			if c <= ' ' || c == 0x7f || strings.IndexByte("/\\?#\"'<>`", c) >= 0 {
				break
			}
			if c == '@' {
				at = j
			}
			j++
		}
		off = j
		// Userinfo, then at least one byte of host.
		if at <= start || at+1 >= j {
			continue
		}
		repl, ok := userinfoMarker(s[start:at])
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
