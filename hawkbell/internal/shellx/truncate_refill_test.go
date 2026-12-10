package shellx

import (
	"slices"
	"testing"
)

// TestEmptyRefillDoesNotCancelTruncation: a later write cancels the
// truncation only when it can put something into the file. An append the
// analysis knows to be empty ("true >> f", the same test that makes
// "true > f" a truncation), a redirection with no command (">> f") and a
// descriptor opened by exec with no command ("exec 3>>f"), an append
// joined with && to the builtin false, which never runs, and "cat f >> f"
// add nothing, so ": > f; true >> f" empties the file like "true > f"
// does.
func TestEmptyRefillDoesNotCancelTruncation(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want bool
	}{
		{": > report.docx; true >> report.docx", true},
		{": > report.docx; : >> report.docx", true},
		{": > report.docx; printf '' >> report.docx", true},
		{": > report.docx; echo -n >> report.docx", true},
		{": > report.docx; >> report.docx", true},
		{": > report.docx; exec 3>>report.docx", true},
		{": > report.docx; exec 3<>report.docx", true},
		{": > report.docx; true 1<>report.docx", true},
		{"cat /dev/null > report.docx; true >> report.docx", true},
		{": > report.docx; true >> report.docx; echo; true", true},
		{": > report.docx; false && echo x >> report.docx", true},
		{": > report.docx; ! true && echo x >> report.docx", true},
		{": > report.docx; false && echo x >> report.docx && echo y >> report.docx", true},
		{": > report.docx; cat report.docx >> report.docx", true},
		{": > report.docx; cat ./report.docx >> report.docx", true},
		// The tokeniser reads the line when the parser rejects it.
		{": > report.docx; true >> report.docx; echo \"", true},
		{": > report.docx; >> report.docx; echo \"", true},

		// Refills that put output into the file, wherever they stand.
		{": > out.log; for c in a b; do echo \"$c\" >> out.log; done", false},
		{": > out.log && ./run.sh >> out.log", false},
		{"> t.log; go test ./... >> t.log 2>&1", false},
		{": > out.log; while read l; do echo \"$l\" >> out.log; done < in.txt", false},
		{": > out.log; if [ -f x ]; then ./run.sh >> out.log; fi", false},
		{": > out.log; echo started >> out.log", false},
		{": > out.log; ./run.sh 1<>out.log", false},
		{": > out.log; exec >>out.log; make", false},
		{": > out.log; exec 3>>out.log; make >&3", false},
		{": > out.log; exec 3>>out.log; echo done >&3", false},
		{": > out.log; false || echo x >> out.log", false},
		{": > out.log; false && true || echo x >> out.log", false},
		{": > out.log; make && cat part.txt >> out.log", false},
		{": > out.log; cat part.txt out.log >> out.log", false},
		{"> t.log; go test ./... >> t.log 2>&1; echo \"", false},
	} {
		f := Analyze(tc.cmd, Posix)
		if got := slices.Contains(f.Destructive, "truncate_file"); got != tc.want {
			t.Errorf("%q: truncate_file = %v, want %v (destructive %v)", tc.cmd, got, tc.want, f.Destructive)
		}
	}
}
