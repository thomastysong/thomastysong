package shellx

import (
	"slices"
	"testing"
)

// TestFindDeleteAtRootOrHome: a find that deletes whatever it finds is a
// recursive delete of where it starts, so it carries the class rm -r of
// that start carries. find has no --preserve-root: "find / -delete" works
// where "rm -rf /" is refused.
func TestFindDeleteAtRootOrHome(t *testing.T) {
	const root, home = "rm_recursive_root", "rm_recursive_home"
	for _, tc := range []struct {
		cmd  string
		want string // "" when neither class may be set
	}{
		{"find / -delete", root},
		{"find / -xdev -delete", root},
		{"find / -type f -delete", root},
		{"find / -mindepth 1 -delete", root},
		{"find / -exec rm -rf {} +", root},
		{"find / -type f -exec rm -f {} \\;", root},
		{"find / -type f -execdir shred -u {} \\;", root},
		{"find /usr -delete", root},
		{"find /etc -delete", root},
		{"find /var -delete", root},
		{"find /home -delete", root},
		{"find /Users -delete", root},
		{"find /usr -exec rm -rf {} +", root},
		{"find /usr/local -mindepth 1 -delete", root},
		{"find /opt -mindepth 1 -delete", root},
		{"find // -delete", root},
		{"find /usr/.. -delete", root},
		{"find /tmp/x / -delete", root},
		{"find -L / -delete", root},
		{"sudo find / -delete", root},
		{"cd / && find . -delete", root},
		{"cd / && find -delete", root},
		{"cd /usr && find . -delete", root},
		{"cd / && find usr -delete", root},
		// find evaluates left to right: a test after the delete narrows
		// nothing.
		{"find / -delete -name '*.pyc'", root},
		{"find ~ -type f -exec rm -f {} + -name '*.log'", home},
		// -maxdepth 0 leaves only the start itself, which rm -r takes whole.
		{"find /usr -maxdepth 0 -exec rm -rf {} +", root},
		// An unset variable leaves the root, as in rm -rf "$DIR/".
		{"find \"$BUILD_DIR/\" -delete", root},

		{"find ~ -delete", home},
		{"find ~ -mindepth 1 -delete", home},
		{"find $HOME -delete", home},
		{"find /home/tester -delete", home},
		{"find /Users/alice -type f -delete", home},
		{"find ~ -type f -exec rm -f {} +", home},
		{"cd ~ && find . -delete", home},
		{"cd /home && find tester -delete", home},
		{"cd /home/tester/project && find .. -delete", home},

		// A test on names, paths, ages, sizes, owners or modes narrows
		// the delete to housekeeping.
		{"find / -name '*.pyc' -delete", ""},
		{"find /usr -name '*.pyc' -delete", ""},
		{"find /usr -type f -name '*.a' -delete", ""},
		{"find / -xdev -mtime +30 -delete", ""},
		{"find / -xdev -newermt 2026-01-01 -delete", ""},
		{"find / -xdev -newerct '1 day ago' -delete", ""},
		{"find / -xdev -type d -empty -delete", ""},
		{"find / -xdev \\( -name '*.pyc' -o -name '__pycache__' \\) -delete", ""},
		{"find ~ -name '*.pyc' -delete", ""},
		{"find ~ -mtime +30 -name '*.log' -delete", ""},
		{"find ~ -size +100M -exec rm -f {} +", ""},
		// The start is not the root, a system directory or a home.
		{"find /var/log -type f -delete", ""},
		{"find /var/cache/apt -type f -delete", ""},
		{"find /var/lib/apt/lists -mindepth 1 -delete", ""},
		{"find /tmp -mindepth 1 -delete", ""},
		{"find /tmp/build -delete", ""},
		{"find /usr/share/doc -type f -delete", ""},
		{"find ./build -delete", ""},
		{"find ~/project/dist -type f -delete", ""},
		{"find /home/tester/project/node_modules -delete", ""},
		{"cd /tmp/work && find . -delete", ""},
		{"cd ~/project/build && find . -mindepth 1 -delete", ""},
		{"find . -delete", ""},
		// ${VAR:?} aborts when the variable is unset.
		{"find \"${BUILD_DIR:?}/\" -delete", ""},
		// -maxdepth 0 -delete can remove only an empty starting directory.
		{"find / -maxdepth 0 -delete", ""},
		// No delete at all.
		{"find / -xdev -type f -print", ""},
		{"find / -name '*.log'", ""},
		{"find /etc -type f -name '*.conf'", ""},
		{"find / -xdev -perm /6000 -type f -exec chmod a-s {} \\;", ""},
		{"find /usr -type f -exec grep -l needle {} +", ""},
	} {
		f := Analyze(tc.cmd, Posix)
		gotRoot, gotHome := slices.Contains(f.Destructive, root), slices.Contains(f.Destructive, home)
		if gotRoot != (tc.want == root) || gotHome != (tc.want == home) {
			t.Errorf("%q: destructive %v, want %q", tc.cmd, f.Destructive, tc.want)
		}
	}
}

// TestFindDeleteKeepsItsOwnTag: the class of the start is added to
// find_delete, which the burst rule counts, not put in its place.
func TestFindDeleteKeepsItsOwnTag(t *testing.T) {
	for _, cmd := range []string{
		"find / -delete",
		"find ~ -mindepth 1 -delete",
		"find . -delete",
		"find .. -type f -delete",
		"find / -name '*.pyc' -delete",
	} {
		f := Analyze(cmd, Posix)
		if !slices.Contains(f.Destructive, "find_delete") {
			t.Errorf("%q: destructive %v, want find_delete", cmd, f.Destructive)
		}
	}
}

// TestFindPipedToXargsRm: "find START | xargs rm" deletes what the find
// printed, so it is the same recursive delete of START.
func TestFindPipedToXargsRm(t *testing.T) {
	const root, home = "rm_recursive_root", "rm_recursive_home"
	for _, tc := range []struct {
		cmd  string
		want string
	}{
		{"find / -type f | xargs rm -f", root},
		{"find / -print0 | xargs -0 rm -rf", root},
		{"find /usr -type f -print0 | xargs -0 -n 50 rm -f", root},
		{"cd / && find . -type f | xargs rm -f", root},
		{"find ~ -type f | xargs rm -f", home},
		{"find $HOME -type f -print0 | xargs -0 shred -u", home},
		{"sudo find / -xdev -type f | sudo xargs rm -f", root},

		{"find / -name '*.pyc' | xargs rm -f", ""},
		{"find ~ -name '*.orig' -print0 | xargs -0 rm -f", ""},
		{"find . -type f | xargs rm -f", ""},
		{"find /tmp/build -type f | xargs rm -f", ""},
		// A filter between the two decides what is deleted.
		{"find / -type f | grep '\\.pyc$' | xargs rm -f", ""},
		// Not a delete.
		{"find / -type f | xargs ls -l", ""},
		{"find ~ -type f | xargs grep -l TODO", ""},
		{"git ls-files -o | xargs rm -f", ""},
	} {
		f := Analyze(tc.cmd, Posix)
		gotRoot, gotHome := slices.Contains(f.Destructive, root), slices.Contains(f.Destructive, home)
		if gotRoot != (tc.want == root) || gotHome != (tc.want == home) {
			t.Errorf("%q: destructive %v, want %q", tc.cmd, f.Destructive, tc.want)
		}
	}
}
