// Package hookline holds the guarded shell command lines that hookinstall
// registers with an agent, and the one parser that reads them back.
//
// Two packages read hook files: hookinstall (install, uninstall, Status)
// and discovery (the inventory). Both must agree on what hawkbell's own
// registration looks like, so the text is rendered and parsed here and
// nowhere else. The package imports nothing of hawkbell's and never touches
// a file or a process.
//
// A guarded line checks that the binary is there before it runs it and
// exits 0 when it is not:
//
//	[ -x '<bin>' ] || exit 0; exec '<bin>'<args>
//	if (Test-Path -LiteralPath '<bin>' -PathType Leaf) { & '<bin>'<args>; exit $LASTEXITCODE } else { exit 0 }
//
// Guarded accepts exactly these two shapes, with the checked path and the
// run path equal. Anything looser would let a line that checks one file and
// runs another, or that never reaches the call, pass for an installed hook.
package hookline

import (
	"strings"
	"unicode/utf8"
)

// Fragments of the guarded forms; Guarded parses exactly these.
const (
	PosixGuardHead = "[ -x "
	PosixGuardTail = " ] || exit 0; "
	PosixExec      = "exec "
	PwshGuardHead  = "if (Test-Path -LiteralPath "
	PwshGuardMid   = " -PathType Leaf) { & "
	PwshGuardTail  = "; exit $LASTEXITCODE } else { exit 0 }"
)

// maxLine bounds the text Guarded looks at. Hook files are written by
// whoever controls them; a path is at most a few kilobytes.
const maxLine = 64 << 10

// PosixQuote wraps s in single quotes. Inside single quotes sh, bash, zsh and
// fish expand nothing, so one rule covers every login shell an agent may
// hand the string to.
func PosixQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// PwshQuote wraps s in a PowerShell single-quoted (verbatim) string.
// PowerShell also treats the typographic quotes U+2018..U+201B as string
// delimiters, so they are doubled like the ASCII apostrophe.
func PwshQuote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('\'')
	for _, r := range s {
		if IsPwshQuote(r) {
			b.WriteRune(r)
		}
		b.WriteRune(r)
	}
	b.WriteByte('\'')
	return b.String()
}

// Posix renders the guarded line for a POSIX shell. args is what follows
// the program, starting with a space.
func Posix(bin, args string) string {
	q := PosixQuote(bin)
	return PosixGuardHead + q + PosixGuardTail + PosixExec + q + args
}

// Pwsh renders the guarded line for PowerShell.
func Pwsh(bin, args string) string {
	q := PwshQuote(bin)
	return PwshGuardHead + q + PwshGuardMid + q + args + PwshGuardTail
}

// Guarded reads a line rendered by Posix or Pwsh. It returns the binary,
// which the line must check and run under the same path, and the arguments
// exactly as they follow the program. ok is false for any other text,
// including a guarded line with the two paths different or with anything
// before the check or (PowerShell) after the closing brace. The arguments
// are not interpreted: the caller decides whether they are the ones it
// expects.
func Guarded(line string) (bin, args string, ok bool) {
	if len(line) > maxLine {
		return "", "", false
	}
	switch {
	case strings.HasPrefix(line, PosixGuardHead):
		checked, rest, ok := CutPosixQuoted(line[len(PosixGuardHead):])
		if !ok || !strings.HasPrefix(rest, PosixGuardTail+PosixExec) {
			return "", "", false
		}
		run, rest, ok := CutPosixQuoted(rest[len(PosixGuardTail+PosixExec):])
		if !ok || run != checked {
			return "", "", false
		}
		return run, rest, true
	case strings.HasPrefix(line, PwshGuardHead):
		checked, rest, ok := CutPwshQuoted(line[len(PwshGuardHead):])
		if !ok || !strings.HasPrefix(rest, PwshGuardMid) {
			return "", "", false
		}
		run, rest, ok := CutPwshQuoted(rest[len(PwshGuardMid):])
		if !ok || run != checked || !strings.HasSuffix(rest, PwshGuardTail) {
			return "", "", false
		}
		return run, rest[:len(rest)-len(PwshGuardTail)], true
	}
	return "", "", false
}

// CutPosixQuoted reads one word written by PosixQuote at the start of s:
// single-quoted runs, where an apostrophe in the value is written as a
// closing quote, a backslash-escaped apostrophe and an opening quote.
func CutPosixQuoted(s string) (val, rest string, ok bool) {
	if !strings.HasPrefix(s, "'") {
		return "", s, false
	}
	var b strings.Builder
	for {
		end := strings.IndexByte(s[1:], '\'')
		if end < 0 {
			return "", s, false
		}
		b.WriteString(s[1 : 1+end])
		s = s[end+2:]
		if !strings.HasPrefix(s, `\''`) {
			return b.String(), s, true
		}
		b.WriteByte('\'')
		s = s[2:]
	}
}

// CutPwshQuoted reads one PowerShell verbatim string written by PwshQuote
// at the start of s: any single-quote character doubled stands for itself,
// any other one ends the string.
func CutPwshQuoted(s string) (val, rest string, ok bool) {
	if !strings.HasPrefix(s, "'") {
		return "", s, false
	}
	var b strings.Builder
	for i := 1; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if !IsPwshQuote(r) {
			// Copy bytes, not runes: an invalid byte must not turn into
			// U+FFFD and name another file.
			b.WriteString(s[i : i+n])
			i += n
			continue
		}
		if r2, n2 := utf8.DecodeRuneInString(s[i+n:]); r2 == r && n2 > 0 {
			b.WriteString(s[i : i+n])
			i += n + n2
			continue
		}
		return b.String(), s[i+n:], true
	}
	return "", s, false
}

// IsPwshQuote reports the characters PowerShell reads as a single quote.
func IsPwshQuote(r rune) bool {
	switch r {
	case '\'', '‘', '’', '‚', '‛':
		return true
	}
	return false
}
