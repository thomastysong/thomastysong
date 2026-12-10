package privacy

import (
	"strings"
	"testing"
)

// `hawkbell privacy show` is what the person whose machine it is reads to
// learn what an exclusion does. It has to say how a repository is
// recognized, that an excluded session stays excluded, and what an
// exclusion does not cover, and it must not say any of that when the
// setting it describes is not there.
func TestDescribeExclusions(t *testing.T) {
	text := func(p *Policy) string { return strings.Join(p.Describe(), "\n") }

	repos := text(&Policy{Exclude: Exclusions{Repos: []string{"github.com/alice/*"}}})
	for _, want := range []string{
		`"github.com/alice/*"`,
		".git/config",    // where the remote is read from
		"origin",         // which remote
		"insteadOf",      // a rewrite is not applied
		"symbolic link",  // what the daemon does not follow
		"Not recognized", // the list of what stays uncovered
		"stays excluded", // after a cd out of the repository
		"a file inside",  // touching the tree from outside is not excluded
		"a note",         // what the hook keeps on this machine
	} {
		if !strings.Contains(repos, want) {
			t.Errorf("repository exclusion: %q is not said:\n%s", want, repos)
		}
	}

	paths := text(&Policy{Exclude: Exclusions{Paths: []string{"~/personal/**"}}})
	for _, want := range []string{`"~/personal/**"`, "started in", "stays excluded", "a file inside", "a note"} {
		if !strings.Contains(paths, want) {
			t.Errorf("path exclusion: %q is not said:\n%s", want, paths)
		}
	}
	if strings.Contains(paths, ".git/config") || strings.Contains(paths, "insteadOf") {
		t.Errorf("repositories are described though none is excluded:\n%s", paths)
	}

	users := text(&Policy{Exclude: Exclusions{Users: []string{"svc-*"}}})
	if !strings.Contains(users, `"svc-*"`) || strings.Contains(users, "a note") || strings.Contains(users, ".git/config") {
		t.Errorf("account exclusion:\n%s", users)
	}

	none := text(&Policy{})
	if !strings.Contains(none, "Exclusions: none.") || strings.Contains(none, "stays excluded") {
		t.Errorf("no exclusions:\n%s", none)
	}
}

// The two rules about prompt text outside tool calls: a prompt handed to an
// agent on its command line, and text typed into a running program.
func TestDescribePromptArgumentsAndTypedText(t *testing.T) {
	for _, prof := range []Profile{ProfileMinimal, ProfileStandard} {
		all := strings.Join((&Policy{Profile: prof}).Describe(), "\n")
		for _, want := range []string{
			"on its command line", "process.args", "size",
			"types into a program", "names the command as evidence",
		} {
			if !strings.Contains(all, want) {
				t.Errorf("%s: %q is not said:\n%s", prof, want, all)
			}
		}
	}
	full := strings.Join((&Policy{Profile: ProfileFull}).Describe(), "\n")
	for _, want := range []string{"types into a program", "redacted as a command line", "single word"} {
		if !strings.Contains(full, want) {
			t.Errorf("full: %q is not said:\n%s", want, full)
		}
	}
	if strings.Contains(full, "process.args") {
		t.Errorf("full: prompt arguments ship in this profile and must not be listed as withheld:\n%s", full)
	}
}
