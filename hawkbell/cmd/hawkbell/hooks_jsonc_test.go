package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestHooksUninstallJSONC: a settings file with comments that `hooks
// install --force` patched in place is given back byte for byte by `hooks
// uninstall`, which the package scripts run as it is (no option): removal
// deletes only hawkbell's own text, so the comments stay where they are.
func TestHooksUninstallJSONC(t *testing.T) {
	const orig = "{\n  // admin comment\n  \"theme\": \"x\", /* inline */\n  \"ui\": {\"a\": 1,},\n}\n"
	type tc struct {
		name, scope, rel string
		args             []string
		root             bool
	}
	cases := []tc{
		{name: "user", scope: "user", rel: "home/a/.gemini/settings.json", args: []string{"--home", "/home/a"}},
		// The system settings file: install also pins hooksConfig.enabled
		// there, and the pin goes with the hooks. Managed files are made
		// root's on write.
		{name: "managed", scope: "managed", rel: "etc/gemini-cli/settings.json", root: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.root && os.Geteuid() != 0 {
				t.Skip("managed hook files are root-owned")
			}
			root := t.TempDir()
			path := filepath.Join(root, filepath.FromSlash(c.rel))
			writeTestFile(t, path, orig, 0o644)
			ta := newTestApp(t)
			args := append([]string{"--scope", c.scope, "--root", root, "--agents", "gemini-cli"}, c.args...)

			out := ta.mustRun(t, exitOK, append([]string{"hooks", "install", "--binary", "/usr/bin/hawkbell"}, args...)...)
			if !strings.Contains(out, "JSONC") && !strings.Contains(out, "unsupported") {
				t.Fatalf("install without --force did not refuse the JSONC file:\n%s", out)
			}
			ta.mustRun(t, exitOK, append([]string{"hooks", "install", "--binary", "/usr/bin/hawkbell", "--force"}, args...)...)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(b), "hook --agent gemini-cli") && !strings.Contains(string(b), `"hook"`) || !strings.Contains(string(b), "// admin comment") {
				t.Fatalf("install --force:\n%s", b)
			}

			out = ta.mustRun(t, exitOK, append([]string{"hooks", "uninstall"}, args...)...)
			b, err = os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != orig {
				t.Errorf("uninstall did not give the original bytes back:\n got %q\nwant %q\noutput:\n%s", b, orig, out)
			}
			if strings.Contains(out, "--force") {
				t.Errorf("uninstall points to an option it does not need:\n%s", out)
			}
		})
	}
}
