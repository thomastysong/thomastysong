package main

import (
	"strings"
	"testing"
)

// hostileMergeYAML are documents on which the YAML decoder panics instead
// of returning an error: a merge key next to a mapping or sequence used as
// a key (the cases config.Load is tested with).
var hostileMergeYAML = []struct{ name, body string }{
	{"merge key, mapping as key, no value", "<<:\n{}:"},
	{"merge key, mapping as key", "<<:\n{}: 1"},
	{"merge value, sequence as key beside it", "<<: {heartbeat: 90s}\n[a]: 1\n"},
	{"mapping as key inside the merged mapping", "tags: []\n<<: {? {a: b} : c}\n"},
	{"merge into a map-typed setting", "labels:\n  <<: {a: b}\n  {}: x\n"},
	{"merge through an alias", "labels: &l {? [x] : y}\ntags: []\n<<: *l\n"},
}

// The two checks `hooks install --guard` runs on a configuration file
// decode it the way config.Load does, so a file that makes the decoder
// panic is an error here as well, in each function on its own and not only
// under the recover of the caller.
func TestGuardConfigChecksNeverPanic(t *testing.T) {
	const fine = "privacy:\n  profile: standard\nguard:\n  mode: advisory\n"
	for _, tc := range hostileMergeYAML {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panicked: %v", r)
				}
			}()
			if err := loadsAsConfig([]byte(tc.body)); err == nil {
				t.Error("loadsAsConfig accepted it")
			}
			if err := sameExceptGuard([]byte(fine), []byte(tc.body)); err == nil {
				t.Error("sameExceptGuard accepted it as the edited file")
			}
			if err := sameExceptGuard([]byte(tc.body), []byte(fine)); err == nil {
				t.Error("sameExceptGuard accepted it as the original file")
			}
			if out, _, err := setGuardModeYAML([]byte(tc.body)); err == nil {
				t.Errorf("setGuardModeYAML edited it: %q", out)
			}
		})
	}
}

// What they must keep accepting and refusing.
func TestGuardConfigChecksNeighbours(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		ok         bool
	}{
		{"empty file", "", true},
		{"comments only", "# nothing set\n", true},
		{"ordinary file", "privacy:\n  profile: standard\nheartbeat: 90s\n", true},
		{"ordinary merge key", "<<: {heartbeat: 90s}\nprivacy:\n  profile: standard\n", true},
		{"unknown key", "privcy:\n  profile: full\n", false},
		{"value that fails validation", "guard:\n  mode: enforce\n", false},
		{"not YAML", "guard: [\n", false},
	} {
		err := loadsAsConfig([]byte(tc.body))
		if tc.ok && err != nil {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	// An edit that only sets guard.mode passes; one that changes more, or
	// does not turn the guard on, does not.
	before := "privacy:\n  profile: standard\nguard:\n  mode: \"off\"\n"
	if err := sameExceptGuard([]byte(before), []byte(strings.Replace(before, `"off"`, "advisory", 1))); err != nil {
		t.Errorf("a clean edit was refused: %v", err)
	}
	if err := sameExceptGuard([]byte(before), []byte(strings.Replace(strings.Replace(before, `"off"`, "advisory", 1), "standard", "full", 1))); err == nil {
		t.Error("an edit that also changed the profile was accepted")
	}
	if err := sameExceptGuard([]byte(before), []byte(before)); err == nil {
		t.Error("an edit that left the guard off was accepted")
	}
}
