package shellx

import (
	"slices"
	"testing"
)

// TestHeredocBodyKeepsItsBackslashes: the text an interpreter reads from a
// here-document is the body as the shell delivers it. A quoted delimiter
// delivers it unchanged; an unquoted one removes a backslash only before
// "$", "`", "\" and a line end.
func TestHeredocBodyKeepsItsBackslashes(t *testing.T) {
	for _, tc := range []struct{ name, cmd, want string }{
		{"single-quoted delimiter", "python3 - <<'EOF'\nprint(\"a\\nb\", 'it\\'s', r\"\\d+\\$x\")\nEOF", "print(\"a\\nb\", 'it\\'s', r\"\\d+\\$x\")\n"},
		{"double-quoted delimiter", "python3 - <<\"EOF\"\nprint('a\\tb \\$HOME \\`id\\`')\nEOF", "print('a\\tb \\$HOME \\`id\\`')\n"},
		{"escaped delimiter", "python3 - <<\\EOF\nprint('a\\\\b')\nEOF", "print('a\\\\b')\n"},
		{"line continuation kept with a quoted delimiter", "python3 - <<'EOF'\nx = 1 + \\\n    2\nEOF", "x = 1 + \\\n    2\n"},
		{"unquoted delimiter", "python3 - <<EOF\nprint(\"a\\nb \\\"q\\\" \\$HOME \\\\ \\`id\\`\")\nEOF", "print(\"a\\nb \\\"q\\\" $HOME \\ `id`\")\n"},
		{"line continuation joined with an unquoted delimiter", "python3 - <<EOF\nx = 1 + \\\n2\nEOF", "x = 1 + 2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(tc.cmd, Posix)
			if len(f.Inline) != 1 || f.Inline[0].Code != tc.want {
				t.Errorf("inline code = %q, want %q", f.Inline, tc.want)
			}
		})
	}
}

// TestHeredocCodeWithEscapedQuotes: a string literal with an escaped quote
// in code read from a here-document ends where the interpreter ends it, so
// the command in it is read whole.
func TestHeredocCodeWithEscapedQuotes(t *testing.T) {
	for _, cmd := range []string{
		"python3 - <<'EOF'\nimport os\nos.system('echo \\'cleaning\\'; rm -rf /')\nEOF",
		"node - <<'EOF'\nrequire('child_process').execSync(\"echo \\\"cleaning\\\"; rm -rf /\")\nEOF",
		"ruby <<'EOF'\nsystem('echo \\'cleaning\\'; rm -rf /')\nEOF",
	} {
		f := Analyze(cmd, Posix)
		if !slices.Contains(f.Destructive, "rm_recursive_root") {
			t.Errorf("destructive = %v, want rm_recursive_root\ncommand: %s", f.Destructive, cmd)
		}
	}
}
