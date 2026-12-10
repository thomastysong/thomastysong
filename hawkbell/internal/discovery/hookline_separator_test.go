package discovery

import "testing"

// TestHookLineSeparators: a shell splits words on ASCII blanks only. A line
// whose words after the binary are joined without a separator, or by a
// Unicode space, runs another file (or hawkbell with other arguments), so it
// is not hawkbell's registration, whatever the words look like. The shapes
// hookinstall writes, and the hand-written forms that a shell splits the
// same way, still are.
func TestHookLineSeparators(t *testing.T) {
	const (
		bin  = "'/usr/local/bin/hawkbell'"
		nbsp = "\u00a0"
		em   = "\u2003"
	)
	guard := "[ -x " + bin + " ] || exit 0; exec " + bin
	pwsh := func(sep1, rest string) string {
		return "if (Test-Path -LiteralPath 'C:\\a\\hawkbell.exe' -PathType Leaf) { & 'C:\\a\\hawkbell.exe'" + sep1 + rest + "; exit $LASTEXITCODE } else { exit 0 }"
	}
	good := map[string]string{
		guard + " hook --agent claude-code":           "claude-code",
		pwsh(" ", "hook --agent codex"):               "codex",
		bin + " hook --agent gemini-cli":              "gemini-cli",
		bin + "\thook\t--agent\tgemini-cli":           "gemini-cli",
		"exec " + bin + " hook --agent cursor":        "cursor",
		"/usr/local/bin/hawkbell hook --agent cursor": "cursor",
		`& 'C:\a\hawkbell.exe' hook --agent codex`:    "codex",
		// Blanks around the line are the shell's to drop.
		guard + " hook --agent claude-code \t":   "claude-code",
		"\t" + bin + " hook --agent claude-code": "claude-code",
	}
	for cmd, agent := range good {
		if ok, a := hawkbellHook(cmd); !ok || a != agent {
			t.Errorf("%q -> %v %q, want %q", cmd, ok, a, agent)
		}
	}
	bad := []string{
		// No separator after the quoted binary: the shell runs
		// '/usr/local/bin/hawkbellhook'.
		guard + "hook --agent claude-code",
		pwsh("", "hook --agent codex"),
		// Unicode spaces are part of the word in a POSIX shell.
		guard + nbsp + "hook --agent claude-code",
		guard + " hook" + nbsp + "--agent" + nbsp + "claude-code",
		guard + " hook --agent" + em + "claude-code",
		pwsh(nbsp, "hook --agent codex"),
		bin + " hook" + nbsp + "--agent claude-code",
		bin + " hook --agent" + nbsp + "claude-code",
		"/usr/local/bin/hawkbell hook" + em + "--agent claude-code",
		`& 'C:\a\hawkbell.exe' hook` + nbsp + `--agent codex`,
		// A Unicode space before or after the line belongs to its first or
		// last word.
		guard + " hook --agent claude-code" + nbsp,
		nbsp + bin + " hook --agent claude-code",
		bin + " hook --agent claude-code" + em,
		// Not what install writes: blanks inside the guarded line.
		guard + "  hook --agent claude-code",
		guard + " hook  --agent claude-code",
	}
	for _, cmd := range bad {
		if ok, a := hawkbellHook(cmd); ok {
			t.Errorf("%q recognised as hawkbell's hook for %q", cmd, a)
		}
	}
}
