package shellx

import (
	"slices"
	"testing"
)

// findClass returns the recursive-delete class a command line carries:
// "root", "home" or "".
func findClass(f *Facts) string {
	switch {
	case slices.Contains(f.Destructive, "rm_recursive_root"):
		return "root"
	case slices.Contains(f.Destructive, "rm_recursive_home"):
		return "home"
	}
	return ""
}

// TestFindStartAfterOptions: the options find takes in front of its
// starting points (GNU -O<level>, -D <list>, "--"; BSD -E, -X, -d, -s, -x
// and -f <start>) do not hide the start, and the first word of the
// expression is never taken for one.
func TestFindStartAfterOptions(t *testing.T) {
	for _, tc := range []struct{ cmd, want string }{
		{"find -O3 / -delete", "root"},
		{"find -O0 / -delete", "root"},
		{"find -D stat / -delete", "root"},
		{"find -D tree,search / -delete", "root"},
		{"find -O1 /usr -exec rm -rf {} +", "root"},
		{"find -- / -delete", "root"},
		{"find -L -O3 -- / -delete", "root"},
		{"find -D stat ~ -delete", "home"},
		{"find -O3 / -type f | xargs rm -f", "root"},
		{"find -- / -print0 | xargs -0 rm -rf", "root"},
		// BSD and macOS.
		{"find -E / -delete", "root"},
		{"find -x / -delete", "root"},
		{"find -dx / -delete", "root"},
		{"find -f / -delete", "root"},
		{"find -s -f /usr -delete", "root"},

		{"find -O3 / -name '*.pyc' -delete", ""},
		// After a starting point, the same words are the expression.
		{"find /tmp/build -d -delete", ""},
		{"find /tmp/build -D / -delete", ""},
		{"find -D stat /tmp/build -delete", ""},
		{"find -O3 . -delete", ""},
		{"find -O3 -name x -delete", ""},
		{"find -- -name x -delete", ""},
	} {
		f := Analyze(tc.cmd, Posix)
		if got := findClass(f); got != tc.want {
			t.Errorf("%q: class %q, want %q (destructive %v)", tc.cmd, got, tc.want, f.Destructive)
		}
	}
	// The expression is not a start.
	for _, cmd := range []string{
		"find -O3 -name x -delete",
		"find -D stat ( -name x ) -delete",
		"find -O2 ! -name x -delete",
		"find -- -name x -delete",
	} {
		f := Analyze(cmd, Posix)
		for _, d := range f.Deletes {
			if d == "-name" || d == "(" || d == "!" || d == "x" {
				t.Errorf("%q: deletes %v", cmd, f.Deletes)
			}
		}
	}
}

// TestFindNarrowingFollowsOperators: a test narrows a delete only when
// every way to the delete passes it: not negated, not in another -o branch,
// not a pattern that matches everything. The deleter run by -exec is found
// behind sudo, env, nice, timeout and in sh -c scripts.
func TestFindNarrowingFollowsOperators(t *testing.T) {
	for _, tc := range []struct{ cmd, want string }{
		// The rows of the review's reproduction.
		{"find / ! -name .keep -delete", "root"},
		{"find / -not -name .keep -delete", "root"},
		{"find / -name .keep -o -delete", "root"},
		{"find / -name '*' -delete", "root"},
		{"find / -mtime -100000 -delete", "root"},
		{"find / -false -o -delete", "root"},
		{"find / -iname '*' -exec rm -rf {} +", "root"},
		{"find / -exec sudo rm -rf {} +", "root"},
		{`find / -exec sh -c 'rm -rf "$1"' _ {} \;`, "root"},
		// Neighbours.
		{"find / -regex '.*' -delete", "root"},
		{"find / -iregex '^.*$' -delete", "root"},
		{"find / -path '/*' -delete", "root"},
		{"find / -name '?*' -delete", "root"},
		{"find / -mmin -6000000 -delete", "root"},
		{`find / \( -name a -o -true \) -delete`, "root"},
		{"find / -name x -prune -o -delete", "root"},
		{"find / -name x , -delete", "root"},
		{"find / ! ! ! -name .keep -delete", "root"},
		{"find / -exec doas rm -f {} +", "root"},
		{"find / -exec sudo -u root rm -f {} +", "root"},
		{"find / -exec env rm -f {} +", "root"},
		{"find / -exec nice -n 10 rm -f {} +", "root"},
		{"find / -exec timeout 10 rm -f {} +", "root"},
		{"find / -exec busybox rm -rf {} +", "root"},
		{"find / -print0 | xargs -0 -I{} rm -rf {}", "root"},
		{`find / -exec bash -c 'rm -rf "$@"' _ {} +`, "root"},
		{"find ~ ! -name .bashrc -delete", "home"},
		{"find ~ -name .keep -o -exec rm -rf {} +", "home"},
		{"find / -type f | xargs sudo rm -f", "root"},
		{"find / ! -name .keep | xargs rm -rf", "root"},
		{"find / -name x -o -print | xargs rm -rf", "root"},
		{`find / -type f | xargs sh -c 'rm -f "$@"' _`, "root"},
		// Unbalanced or deep parentheses count as open.
		{"find / " + repeat(`\( `, 70) + "-name x -delete", "root"},

		// Narrowed: these stay quiet.
		{"find / -name '*.pyc' -delete", ""},
		{"find / -xdev -mtime +30 -delete", ""},
		{"find / -mtime -7 -delete", ""},
		{"find / ! -mtime -30 -delete", ""},
		{"find / ! -newer /tmp/ref -delete", ""},
		{"find / -name x -a -delete", ""},
		{"find / -name x -and -delete", ""},
		{`find / \( -name '*.pyc' -o -name '*.pyo' \) -delete`, ""},
		{"find / -path /proc -prune -o -name '*.pyc' -delete", ""},
		{"find / -name '.*' -delete", ""},
		{"find / -name '*.*' -delete", ""},
		{"find / -false -delete", ""},
		{"find / ! -true -delete", ""},
		{"find / -xdev -type d -empty -delete", ""},
		{"find / -name x -print | xargs rm -f", ""},
		{"find / -type f -name '*.log' -print0 | xargs -0 rm -f", ""},
		{`find / -name x -exec sh -c 'echo "$1"' _ {} \;`, ""},
		{"find / -name x -exec sudo rm -f {} +", ""},
		{"find / -type f -exec sudo chmod a-s {} +", ""},
		{"find ~ -name '*.orig' -o -name '*.rej' -delete", ""},
	} {
		f := Analyze(tc.cmd, Posix)
		if got := findClass(f); got != tc.want {
			t.Errorf("%q: class %q, want %q (destructive %v)", tc.cmd, got, tc.want, f.Destructive)
		}
	}
}
