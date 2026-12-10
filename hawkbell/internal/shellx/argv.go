package shellx

import (
	"path"
	"strings"
)

// ArgvCommand renders an argv (a process's arguments, or an agent tool's
// command array) as one command line and names the dialect that line is
// written in.
//
// A POSIX shell's -c script is unwrapped: the script is the line. A
// PowerShell or cmd.exe argv keeps its wrapper and is quoted the way that
// shell reads it, so the first word names the dialect to every later reader
// and the script is analysed as what it is; a bare script would leave its
// dialect to be guessed from the text, and a guess reads C:\Users as an
// escape sequence in one dialect and a path in another. Any other argv is
// quoted so that its words read back the same in every dialect.
func ArgvCommand(argv []string) (string, Dialect) {
	if len(argv) == 0 {
		return "", ""
	}
	base := strings.TrimSuffix(strings.ToLower(path.Base(strings.ReplaceAll(argv[0], `\`, "/"))), ".exe")
	switch base {
	case "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "busybox":
		if len(argv) >= 3 {
			if flag := argv[1]; len(flag) >= 2 && flag[0] == '-' && flag[1] != '-' && strings.HasSuffix(flag, "c") {
				return argv[2], Posix
			}
		}
	case "powershell", "pwsh":
		parts := make([]string, 0, len(argv)+1)
		if q := argvPSQuote(argv[0]); q != argv[0] {
			// A quoted string is a command only after the call operator.
			parts = append(parts, "&", q)
		} else {
			parts = append(parts, q)
		}
		for i := 1; i < len(argv); i++ {
			if lf := strings.ToLower(argv[i]); (lf == "-command" || lf == "-c") && i+1 < len(argv) {
				// -Command takes the rest of the argv, joined with spaces,
				// as the script.
				parts = append(parts, argv[i], argvPSQuoteAlways(strings.Join(argv[i+1:], " ")))
				break
			}
			parts = append(parts, argvPSQuote(argv[i]))
		}
		return strings.Join(parts, " "), PowerShell
	case "cmd":
		parts := make([]string, 0, len(argv))
		for i := 0; i < len(argv); i++ {
			if lf := strings.ToLower(argv[i]); i > 0 && (lf == "/c" || lf == "/k") {
				// The rest is the command line. One word is the line as
				// written; several are words that cmd.exe would have seen
				// quoted where they hold a space.
				parts = append(parts, argv[i])
				if tail := argv[i+1:]; len(tail) == 1 {
					parts = append(parts, tail[0])
				} else {
					for _, w := range tail {
						parts = append(parts, argvCmdQuote(w))
					}
				}
				break
			}
			parts = append(parts, argvCmdQuote(argv[i]))
		}
		return strings.Join(parts, " "), Cmd
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = argvNeutralQuote(a)
	}
	return strings.Join(parts, " "), Posix
}

// argvNeutralQuote quotes one word of a non-shell argv. A word with a
// backslash (a Windows path, a registry key) that double quotes keep literal
// in a POSIX shell, PowerShell and cmd.exe alike is double-quoted, so the
// line means the same whichever dialect a reader takes it for; every other
// word is POSIX-quoted.
func argvNeutralQuote(s string) string {
	if strings.IndexByte(s, '\\') >= 0 && !strings.ContainsAny(s, "\"$`%!'\n\r") &&
		!strings.Contains(s, `\\`) && !strings.HasSuffix(s, `\`) {
		return `"` + s + `"`
	}
	return argvPosixQuote(s)
}

// argvPosixQuote quotes one word for a POSIX shell.
func argvPosixQuote(s string) string {
	if s == "" {
		return "''"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("_-./:=@%+,", c) >= 0) {
			return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
	}
	return s
}

// argvPSQuote quotes one word for PowerShell when it needs it.
func argvPSQuote(s string) string {
	if s == "" {
		return "''"
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte(`_-./:=\`, c) >= 0) {
			return argvPSQuoteAlways(s)
		}
	}
	return s
}

// argvPSQuoteAlways is a PowerShell single-quoted string: nothing in it
// expands and a quote is doubled.
func argvPSQuoteAlways(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

// argvCmdQuote quotes one word for cmd.exe when it holds a space or an
// operator.
func argvCmdQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t&|<>^()") {
		return s
	}
	return `"` + s + `"`
}
