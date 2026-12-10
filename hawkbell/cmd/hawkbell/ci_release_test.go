package main

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
)

// withClaudeRelease makes the search for installed agents find one Claude
// Code of the given release on the runner (and nothing for other agents).
func withClaudeRelease(t *testing.T, version string) {
	t.Helper()
	saved := installationsOf
	installationsOf = func(_ context.Context, _ discovery.Options, id string) ([]discovery.Installation, string, error) {
		if id != "claude-code" {
			return nil, "", nil
		}
		return []discovery.Installation{{Version: version, Path: "/usr/lib/node_modules/@anthropic-ai/claude-code", Launched: true}}, "", nil
	}
	t.Cleanup(func() { installationsOf = saved })
}

// ci exec registers the hooks for the Claude Code release the runner has:
// the event of skills' shell commands for a release that knows it, the
// file without it for a release before the exec form (whose bare hawkbell
// calls record a health note and block nothing), and no file at all for a
// release that would ignore it.
func TestCIExecFollowsInstalledRelease(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("ci exec is unix only")
	}
	cfg, _ := testConfig(t, "")
	const settings = `"$CLAUDE_CONFIG_DIR/settings.json"`
	for _, c := range []struct {
		name, version string
		script        string // what the stand-in agent checks; exit 9 on failure
		warn          bool
	}{
		{"release with the skill event", "2.1.341",
			`grep -q PreSkillShellCommand ` + settings + ` || exit 9`, false},
		{"release before the skill event", "2.1.200",
			`grep -q PreToolUse ` + settings + ` || exit 9; ! grep -q PreSkillShellCommand ` + settings + ` || exit 9`, false},
		{"release before the exec form", "2.1.120",
			`grep -q PreToolUse ` + settings + ` || exit 9; ! grep -q PreSkillShellCommand ` + settings + ` || exit 9`, false},
		{"release that ignores the file", "2.1.42",
			`test ! -e ` + settings + ` || exit 9`, true},
		{"release not known", "",
			`grep -q PreToolUse ` + settings + ` || exit 9; ! grep -q PreSkillShellCommand ` + settings + ` || exit 9`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.version != "" {
				withClaudeRelease(t, c.version)
			}
			ta := newTestApp(t)
			ta.env["HOME"] = t.TempDir()
			ta.mustRun(t, exitOK, "ci", "exec", "--config", cfg, "--agents", "claude-code", "--", "sh", "-c", c.script)
			stderr := ta.errb.String()
			if got := strings.Contains(stderr, "claude-code not hooked"); got != c.warn {
				t.Fatalf("warning about the unhooked agent: %v, want %v\nstderr:\n%s", got, c.warn, stderr)
			}
			if c.warn && !strings.Contains(stderr, "2.1.89") {
				t.Fatalf("the warning does not say why:\n%s", stderr)
			}
		})
	}
}
