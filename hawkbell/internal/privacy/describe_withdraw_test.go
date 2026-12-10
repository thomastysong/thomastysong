package privacy

import (
	"strconv"
	"strings"
	"testing"
)

// `hawkbell privacy show` lists what repository exclusion does not
// recognize, so the list has to name every case the repository reader
// (package gitremote) and the service refuse: a top directory of another
// account, a .git link another account made, a remote past the part of the
// config that is read, a config read faster than the service allows, and
// on Windows a path on another host. None of it is said when no repository
// is excluded.
func TestDescribeRepositoryNotRecognized(t *testing.T) {
	text := func(ex Exclusions) string { return strings.Join((&Policy{Exclude: ex}).Describe(), "\n") }
	repoOnly := []string{
		"(the directory that holds .git) is not the account's", // git's own rule
		"Administrators or SYSTEM",                             // whose files count as the account's on Windows
		"symbolic link the account did not make",               // the hook follows only the account's own links
		"512 KiB or 20,000 lines of .git/config",               // what is read of a config
		"changes faster than the service reads",                // the service's read budget
		`another host (\\host\share)`,                          // Windows: never opened by the service
	}
	for _, tc := range []struct {
		name string
		ex   Exclusions
		want bool
	}{
		{"repositories", Exclusions{Repos: []string{"github.com/alice/*"}}, true},
		{"repositories and paths", Exclusions{Repos: []string{"github.com/alice/*"}, Paths: []string{"~/personal/**"}}, true},
		{"paths", Exclusions{Paths: []string{"~/personal/**"}}, false},
		{"accounts", Exclusions{Users: []string{"svc-*"}}, false},
		{"none", Exclusions{}, false},
	} {
		got := text(tc.ex)
		for _, w := range repoOnly {
			if strings.Contains(got, w) != tc.want {
				t.Errorf("%s: %q said = %v, want %v:\n%s", tc.name, w, !tc.want, tc.want, got)
			}
		}
	}
}

// What withdrawing an exclusion does. The service forgets, at its next
// start, the sessions it remembers only for exclusions that are gone, but
// not the entries an earlier version wrote; the hook's notes keep a noted
// session excluded while any directory or repository exclusion is
// configured, and the service drops a noted session's telemetry whatever is
// configured. Account exclusions write no notes, so the note sentence is
// not said for them alone.
func TestDescribeWithdrawnExclusion(t *testing.T) {
	text := func(ex Exclusions) string { return strings.Join((&Policy{Exclude: ex}).Describe(), "\n") }
	service := []string{
		"Withdrawing an exclusion",
		"next start",
		"no longer configured",
		"earlier version",
		strconv.Itoa(excludedKeepDays) + " days after their last record",
	}
	notes := []string{
		"outlive a withdrawn exclusion",
		"ignores the notes",
		"OpenTelemetry records",
	}
	for _, tc := range []struct {
		name           string
		ex             Exclusions
		service, notes bool
	}{
		{"paths", Exclusions{Paths: []string{"~/personal/**"}}, true, true},
		{"repositories", Exclusions{Repos: []string{"github.com/alice/*"}}, true, true},
		{"accounts", Exclusions{Users: []string{"svc-*"}}, true, false},
		{"accounts and paths", Exclusions{Users: []string{"svc-*"}, Paths: []string{"~/personal/**"}}, true, true},
		{"none", Exclusions{}, false, false},
	} {
		got := text(tc.ex)
		for _, w := range service {
			if strings.Contains(got, w) != tc.service {
				t.Errorf("%s: %q said = %v, want %v:\n%s", tc.name, w, !tc.service, tc.service, got)
			}
		}
		for _, w := range notes {
			if strings.Contains(got, w) != tc.notes {
				t.Errorf("%s: %q said = %v, want %v:\n%s", tc.name, w, !tc.notes, tc.notes, got)
			}
		}
		// The service's memory is not said to end at the next start for
		// every session: that would promise more than it does.
		if strings.Contains(got, "is monitored again from the next start") {
			t.Errorf("%s: promises that every withdrawn session is monitored from the next start:\n%s", tc.name, got)
		}
	}
}
