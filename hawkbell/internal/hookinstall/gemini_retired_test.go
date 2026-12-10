package hookinstall

import (
	"bytes"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// withRetiredEvent returns a Gemini CLI settings file as install writes it
// with one more hawkbell entry under event, a copy of the SessionEnd one,
// placed before it: the file of a release that still registered that event.
func withRetiredEvent(t *testing.T, data []byte, event string) []byte {
	t.Helper()
	const key = `    "SessionEnd": [`
	i := bytes.Index(data, []byte(key))
	if i < 0 {
		t.Fatalf("no SessionEnd entry in:\n%s", data)
	}
	end := bytes.Index(data[i:], []byte("\n    ]"))
	if end < 0 {
		t.Fatalf("SessionEnd entry does not end:\n%s", data[i:])
	}
	block := string(data[i : i+end+len("\n    ]")])
	extra := strings.Replace(block, `"SessionEnd"`, `"`+event+`"`, 1) + ",\n"
	return []byte(string(data[:i]) + extra + string(data[i:]))
}

// TestGeminiRetiredEvent: a Gemini CLI settings file that still holds the
// PreCompress entry an earlier hawkbell release wrote is reported as that
// release's output, not as edited; install takes the entry out and
// uninstall removes it with the others. The same file with a hand-edited
// entry, or with a hawkbell entry under an event no release registered, is
// still reported as changed.
func TestGeminiRetiredEvent(t *testing.T) {
	c := testCatalog(t)
	const agent = "gemini-cli"
	for _, goos := range []string{"linux", "windows"} {
		for _, scope := range []event.Scope{event.ScopeUser, event.ScopeManaged} {
			t.Run(goos+"-"+string(scope), func(t *testing.T) {
				installed := StatusUser
				if scope != event.ScopeUser {
					installed = StatusManaged
				}
				o := opts(t, goos, scope, agent)
				path := targetPath(t, c, o, agent)
				mustApply(t, mustPlan(t, c, o))
				current := readBytes(t, path)
				if contains(current, "PreCompress") {
					t.Fatalf("install registers PreCompress:\n%s", current)
				}
				if s := stateOf(t, c, o, agent); s.Status != installed {
					t.Fatalf("fresh install: %s %q", s.Status, s.Detail)
				}
				earlier := withRetiredEvent(t, current, "PreCompress")

				for _, given := range []bool{true, false} {
					so := o
					if !given {
						so.Binary = ""
					}
					writeFile(t, path, earlier, 0o644)
					s := stateOf(t, c, so, agent)
					if s.Status != StatusModified || !strings.HasPrefix(s.Detail, legacyPrefix) ||
						!strings.Contains(s.Detail, "PreCompress") || !strings.Contains(s.Detail, "install again") {
						t.Errorf("binary given=%v: want %s with a detail that starts %q and names PreCompress, got %s %q",
							given, StatusModified, legacyPrefix, s.Status, s.Detail)
					}
				}

				// One hawkbell entry changed by hand: not an earlier release.
				i := bytes.LastIndex(earlier, []byte(hookMarker+agent))
				if i < 0 {
					t.Fatal("no hawkbell command in the file")
				}
				edited := append(append(append([]byte{}, earlier[:i]...), " --debug"...), earlier[i:]...)
				writeFile(t, path, edited, 0o644)
				if s := stateOf(t, c, o, agent); s.Status != StatusModified || strings.HasPrefix(s.Detail, legacyPrefix) {
					t.Errorf("hand-edited entry: %s %q", s.Status, s.Detail)
				}

				// A hawkbell entry under an event no release registered is
				// not excused by the retired one.
				for _, name := range []string{"BeforeNothing", "precompress", "PreCompress2"} {
					writeFile(t, path, withRetiredEvent(t, current, name), 0o644)
					if s := stateOf(t, c, o, agent); s.Status != StatusModified || strings.HasPrefix(s.Detail, legacyPrefix) {
						t.Errorf("entry under %s: %s %q", name, s.Status, s.Detail)
					}
				}
				// Nor are two entries under the retired event.
				twice := withRetiredEvent(t, earlier, "PreCompress")
				writeFile(t, path, twice, 0o644)
				if s := stateOf(t, c, o, agent); s.Status == installed {
					t.Errorf("PreCompress named twice: %s %q", s.Status, s.Detail)
				}

				// Install takes the entry out and leaves the current file.
				writeFile(t, path, earlier, 0o644)
				p := only(t, mustPlan(t, c, o), agent)
				if p.Action != ActionMerge || contains(p.After, "PreCompress") {
					t.Fatalf("upgrade: %s, PreCompress kept=%v (%s)", p.Action, contains(p.After, "PreCompress"), p.Note)
				}
				mustApply(t, []Plan{p})
				if s := stateOf(t, c, o, agent); s.Status != installed {
					t.Errorf("after the upgrade: %s %q", s.Status, s.Detail)
				}
				if again := only(t, mustPlan(t, c, o), agent); again.Action != ActionUnchanged {
					t.Errorf("second install: %s (%s)", again.Action, again.Note)
				}

				// Uninstall straight from the earlier file takes every
				// hawkbell entry, the retired one included.
				writeFile(t, path, earlier, 0o644)
				u := only(t, mustUnplan(t, c, o), agent)
				if u.Action == ActionUnchanged || u.Action == ActionUnsupported || contains(u.After, hookMarker+agent) {
					t.Fatalf("uninstall: %s (%s)\n%s", u.Action, u.Note, u.After)
				}
			})
		}
	}
}
