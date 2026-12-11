package hookswitch

import "testing"

func TestManagedOff(t *testing.T) {
	on, off := false, true
	const (
		base  = "/etc/claude-code/managed-settings.json"
		dir   = "/etc/claude-code/managed-settings.d/"
		winD  = `C:\Program Files\ClaudeCode\managed-settings.d\`
		winMS = `C:\Program Files\ClaudeCode\managed-settings.json`
	)
	cases := []struct {
		name     string
		files    []File
		wantOff  bool
		wantPath string
		wantSet  bool
	}{
		{"nothing set", []File{{Path: base}, {Path: dir + "50-hawkbell.json"}}, false, "", false},
		{"base alone", []File{{Path: base, Off: &off}}, true, base, true},
		{"a drop-in outranks the base wherever it is listed", []File{{Path: dir + "10-on.json", Off: &on}, {Path: base, Off: &off}}, false, dir + "10-on.json", true},
		{"the last drop-in by name wins", []File{{Path: dir + "90-off.json", Off: &off}, {Path: dir + "10-on.json", Off: &on}}, true, dir + "90-off.json", true},
		{"a drop-in that does not set it changes nothing", []File{{Path: base, Off: &off}, {Path: dir + "90-x.json"}}, true, base, true},
		{"a hidden drop-in is not read", []File{{Path: base, Off: &on}, {Path: dir + ".99-off.json", Off: &off}}, false, base, true},
		{"a drop-in that is not json is not read", []File{{Path: dir + "99-off.json.bak", Off: &off}}, false, "", false},
		// Claude Code compares the extension with its letter case, on
		// every OS.
		{"an upper-case extension is not read", []File{{Path: base, Off: &on}, {Path: dir + "99-off.JSON", Off: &off}}, false, base, true},
		{"windows separators", []File{{Path: winD + "90-off.json", Off: &off}, {Path: winMS, Off: &on}}, true, winD + "90-off.json", true},
		{"windows, an upper-case extension", []File{{Path: winD + "90-off.Json", Off: &off}, {Path: winMS, Off: &on}}, false, winMS, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotOff, gotPath, gotSet := ManagedOff(c.files)
			if gotOff != c.wantOff || gotPath != c.wantPath || gotSet != c.wantSet {
				t.Errorf("ManagedOff = %v %q %v, want %v %q %v", gotOff, gotPath, gotSet, c.wantOff, c.wantPath, c.wantSet)
			}
		})
	}
}

func TestDropIn(t *testing.T) {
	for name, want := range map[string]bool{
		"50-hawkbell.json": true,
		"x.JSON":           false,
		"x.Json":           false,
		".x.json":          false,
		".json":            false,
		"x.json5":          false,
		"json":             false,
		"x.jsonc":          false,
	} {
		if got := DropIn(name); got != want {
			t.Errorf("DropIn(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestIgnored(t *testing.T) {
	for p, want := range map[string]bool{
		"/etc/claude-code/managed-settings.json":                 false,
		"/etc/claude-code/managed-settings.d/50-hawkbell.json":   false,
		"/etc/claude-code/managed-settings.d/.50-hawkbell.json":  true,
		"/etc/claude-code/managed-settings.d/50-hawkbell.JSON":   true,
		`C:\Program Files\ClaudeCode\managed-settings.d\x.json`:  false,
		`C:\Program Files\ClaudeCode\managed-settings.d\.x.json`: true,
		"/etc/github-copilot/policy.d/.x.json":                   false,
	} {
		if got := Ignored(p); got != want {
			t.Errorf("Ignored(%q) = %v, want %v", p, got, want)
		}
	}
}
