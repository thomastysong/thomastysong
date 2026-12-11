package hookinstall

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall/hookswitch"
)

// TestInstallNoteOwnSwitch: install keeps a disableAllHooks it finds in
// hawkbell's own drop-in, as it keeps any key it does not own, and says
// that the hooks it writes are then off, as hooks status does.
func TestInstallNoteOwnSwitch(t *testing.T) {
	c := testCatalog(t)
	const shadowed = "installed but shadowed: disableAllHooks in this file turns off every hook"
	for _, tc := range []struct {
		name  string
		later string // a drop-in after hawkbell's, "" for none
		want  bool
	}{
		{"off in hawkbell's drop-in", "", true},
		{"a later drop-in sets it back", `{"disableAllHooks": false}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", event.ScopeManaged, "claude-code")
			path := targetPath(t, c, o, "claude-code")
			writeFile(t, path, []byte(`{"disableAllHooks": true}`), 0o644)
			if tc.later != "" {
				writeFile(t, filepath.Join(filepath.Dir(path), "90-on.json"), []byte(tc.later), 0o644)
			}
			for round := 0; round < 2; round++ {
				p := only(t, mustPlan(t, c, o), "claude-code")
				if got := strings.Contains(p.Note, shadowed); got != tc.want {
					t.Errorf("round %d (%s): shadowed note %v, want %v: %s", round, p.Action, got, tc.want, p.Note)
				}
				if got := strings.Contains(p.Note, "not visible from disk"); got == tc.want {
					t.Errorf("round %d: server-managed note %v, want %v: %s", round, got, !tc.want, p.Note)
				}
				mustApply(t, []Plan{p})
				if !contains(readBytes(t, path), `"disableAllHooks"`) {
					t.Fatalf("install dropped disableAllHooks: %s", readBytes(t, path))
				}
			}
			want := StatusManaged
			if tc.want {
				want = StatusShadowed
			}
			if s := stateOf(t, c, o, "claude-code"); s.Status != want {
				t.Errorf("status %s, want %s: %s", s.Status, want, s.Detail)
			}
		})
	}
}

// TestStatusClaudeDropInSelection: hooks status reads the drop-ins Claude
// Code merges (hookswitch.DropIn) up to hookswitch.MaxDropIns, and says so
// when there are more.
func TestStatusClaudeDropInSelection(t *testing.T) {
	c := testCatalog(t)
	if maxFileSize != hookswitch.MaxFileSize || maxListed != hookswitch.MaxEntries {
		t.Fatalf("maxFileSize %d maxListed %d, hookswitch %d %d: discovery and hooks status must read the same files", maxFileSize, maxListed, hookswitch.MaxFileSize, hookswitch.MaxEntries)
	}
	const dir = "etc/claude-code/managed-settings.d"
	for _, tc := range []struct {
		name   string
		files  map[string]string
		want   string
		detail string
	}{
		{"an upper-case extension is not merged", map[string]string{"99-off.JSON": `{"disableAllHooks": true}`}, StatusManaged, ""},
		{"too many drop-ins", func() map[string]string {
			m := map[string]string{"999-off.json": `{"disableAllHooks": true}`}
			for i := 0; i < 100; i++ {
				m[fmt.Sprintf("%03d-x.json", i)] = `{}`
			}
			return m
		}(), StatusManaged, "holds more than 64 drop-ins, or 512 entries or more"},
		{"64 drop-ins are all read", func() map[string]string {
			m := map[string]string{"99-off.json": `{"disableAllHooks": true}`}
			for i := 0; i < 62; i++ {
				m[fmt.Sprintf("%02d-x.json", i)] = `{}`
			}
			return m
		}(), StatusShadowed, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", event.ScopeManaged, "claude-code")
			for name, body := range tc.files {
				writeFile(t, filepath.Join(o.Root, filepath.FromSlash(dir), name), []byte(body), 0o644)
			}
			mustApply(t, mustPlan(t, c, o))
			s := stateOf(t, c, o, "claude-code")
			if s.Status != tc.want || !strings.Contains(s.Detail, tc.detail) {
				t.Errorf("status %s, want %s with %q: %s", s.Status, tc.want, tc.detail, s.Detail)
			}
		})
	}
}

// TestClaudeDropIns: the drop-ins hooks status reads from
// managed-settings.d, and when it says there are more. A link is listed:
// Claude Code follows it, and the reader then reports it unread.
func TestClaudeDropIns(t *testing.T) {
	names := func(n int, format string) []string {
		var out []string
		for i := 0; i < n; i++ {
			out = append(out, fmt.Sprintf(format, i))
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		files []string // regular files
		link  string   // a symbolic link to a regular file, "" for none
		want  []string // what is listed, in order; nil: not compared
		count int      // how many are listed
		more  bool
	}{
		{name: "drop-ins by name, other entries left out", files: []string{"20-b.json", "10-a.json", ".h.json", "x.JSON", "y.txt"}, link: "15-link.json",
			want: []string{"10-a.json", "15-link.json", "20-b.json"}, count: 3},
		{name: "64 drop-ins", files: names(hookswitch.MaxDropIns, "%03d.json"), count: hookswitch.MaxDropIns},
		{name: "65 drop-ins", files: names(hookswitch.MaxDropIns+1, "%03d.json"), want: names(hookswitch.MaxDropIns, "%03d.json"), count: hookswitch.MaxDropIns, more: true},
		// The directory d.json, made in every case, is an entry too.
		{name: "one entry short of the listing limit", files: append(names(hookswitch.MaxEntries-3, "%03d.txt"), "50-hawkbell.json"),
			want: []string{"50-hawkbell.json"}, count: 1},
		{name: "at the listing limit", files: append(names(hookswitch.MaxEntries-2, "%03d.txt"), "50-hawkbell.json"),
			want: []string{"50-hawkbell.json"}, count: 1, more: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "etc", "claude-code", "managed-settings.d")
			for _, n := range tc.files {
				writeFile(t, filepath.Join(dir, n), []byte(`{}`), 0o644)
			}
			if err := os.Mkdir(filepath.Join(dir, "d.json"), 0o755); err != nil {
				t.Fatal(err)
			}
			if tc.link != "" {
				target := filepath.Join(root, "x.json")
				writeFile(t, target, []byte(`{"disableAllHooks": true}`), 0o644)
				if err := os.Symlink(target, filepath.Join(dir, tc.link)); err != nil {
					t.Skipf("symlink: %v", err)
				}
			}
			got, more := claudeDropIns(dir, root)
			var base []string
			for _, p := range got {
				base = append(base, filepath.Base(p))
			}
			if more != tc.more || len(base) != tc.count || tc.want != nil && !slices.Equal(base, tc.want) {
				t.Errorf("claudeDropIns = %v (%d) more %v, want %v (%d) more %v", base, len(base), more, tc.want, tc.count, tc.more)
			}
		})
	}
}

// TestStatusClaudeLinkedDropIn: a linked drop-in, which Claude Code follows
// and hooks status does not, is listed as not checked, and makes the status
// insecure_permissions.
func TestStatusClaudeLinkedDropIn(t *testing.T) {
	c := testCatalog(t)
	o := opts(t, "linux", event.ScopeManaged, "claude-code")
	mustApply(t, mustPlan(t, c, o))
	target := filepath.Join(o.Root, "opt", "off.json")
	writeFile(t, target, []byte(`{"disableAllHooks": true}`), 0o644)
	link := filepath.Join(o.Root, "etc", "claude-code", "managed-settings.d", "90-link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	s := stateOf(t, c, o, "claude-code")
	i := strings.Index(s.Detail, "not checked: ")
	if s.Status != StatusInsecure || i < 0 || !strings.Contains(s.Detail[i:], link+" is a symbolic link") {
		t.Errorf("status %s, want %s with %s not checked: %s", s.Status, StatusInsecure, link, s.Detail)
	}
	p := only(t, mustPlan(t, c, o), "claude-code")
	if !strings.Contains(p.Note, "not checked for other sensors, policy or telemetry: "+link) {
		t.Errorf("install does not say %s was not checked: %s", link, p.Note)
	}
}

// TestInstallNoteUserSwitch: install in the user scope says when
// disableAllHooks keeps the hooks it writes from running, as hooks status
// does.
func TestInstallNoteUserSwitch(t *testing.T) {
	c := testCatalog(t)
	for _, tc := range []struct {
		name          string
		user, managed string // "" for no managed-settings.json
		want          string // the note, "" for none
	}{
		{"off in the user's own settings", `{"disableAllHooks": true}`, "",
			"installed but shadowed: disableAllHooks in this file turns off user hooks"},
		{"off in the managed settings", `{}`, `{"disableAllHooks": true}`,
			"installed but shadowed: disableAllHooks in /etc/claude-code/managed-settings.json turns off every hook"},
		{"the managed settings set it back on", `{"disableAllHooks": true}`, `{"disableAllHooks": false}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := opts(t, "linux", event.ScopeUser, "claude-code")
			path := targetPath(t, c, o, "claude-code")
			writeFile(t, path, []byte(tc.user), 0o600)
			if tc.managed != "" {
				writeFile(t, filepath.Join(o.Root, "etc", "claude-code", "managed-settings.json"), []byte(tc.managed), 0o644)
			}
			want := strings.ReplaceAll(tc.want, "/etc/", filepath.ToSlash(o.Root)+"/etc/")
			for round := 0; round < 2; round++ {
				p := only(t, mustPlan(t, c, o), "claude-code")
				got := strings.Contains(p.Note, "installed but shadowed")
				if tc.want == "" && got || tc.want != "" && !strings.Contains(p.Note, want) {
					t.Errorf("round %d (%s): note %q, want %q", round, p.Action, p.Note, want)
				}
				mustApply(t, []Plan{p})
			}
			st := StatusUser
			if tc.want != "" {
				st = StatusShadowed
			}
			if s := stateOf(t, c, o, "claude-code"); s.Status != st {
				t.Errorf("status %s, want %s: %s", s.Status, st, s.Detail)
			}
		})
	}
}
