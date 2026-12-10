package features

import "testing"

// A script file is run later, by a command line that is not known when the
// file is written: its output may be piped to a shell. So the backticks in
// the strings a Ruby, Perl or PHP script prints are still read as commands,
// while a Python script that only names a command in prose gives no facts.
func TestStoredScriptKeepsPrintedBackticks(t *testing.T) {
	for _, tc := range []struct{ name, content string }{
		{"/tmp/gen.rb", "puts \"`rm -rf /`\"\n"},
		{"/tmp/gen.pl", "print \"`rm -rf /`\\n\";\n"},
		{"/tmp/gen.php", "<?php\necho '`rm -rf /`';\n"},
	} {
		s, _ := AnalyzeScript(tc.name, tc.content, linuxCtx, ScriptOptions{})
		if s == nil || !has(s.Lists["shell.destructive"], "rm_recursive_root") {
			t.Errorf("%s: facts %+v, want shell.destructive rm_recursive_root", tc.name, s)
		}
	}
	s, _ := AnalyzeScript("/tmp/gen.py", "doc = \"On a broken system 'rm -rf /' is what the old script ran.\"\nprint(doc)\n", linuxCtx, ScriptOptions{})
	if s != nil && len(s.Lists["shell.destructive"]) > 0 {
		t.Errorf("prose in a Python script read as a command: %v", s.Lists["shell.destructive"])
	}
}
