package hookline

import (
	"strings"
	"testing"
	"unicode/utf8"
)

const args = " hook --agent codex"

var paths = []string{
	"/usr/local/bin/hawkbell",
	"/a b/it's/hawkbell",
	`C:\Program Files\O'Brien‘x’\hawkbell.exe`,
	"/x/''/'''/hawkbell",
	"/a/[b]*/hawkbell",
	"/a/exec '/b/hawkbell",
	`C:\a\’’’\hawkbell.exe`,
	"/opt/] || exit 0; exec /hawkbell",
	"/opt/ hook --agent x/hawkbell",
	`C:\x -PathType Leaf) { & 'y'\hawkbell.exe`,
	"/opt/; exit $LASTEXITCODE } else { exit 0 }/hawkbell",
}

func TestGuardedRoundTrip(t *testing.T) {
	for _, bin := range paths {
		for name, line := range map[string]string{"posix": Posix(bin, args), "pwsh": Pwsh(bin, args)} {
			got, a, ok := Guarded(line)
			if !ok || got != bin || a != args {
				t.Errorf("%s: Guarded(%q) = %q %q %v, want %q %q", name, line, got, a, ok, bin, args)
			}
		}
	}
	if got := Posix("/usr/bin/hawkbell", args); got != `[ -x '/usr/bin/hawkbell' ] || exit 0; exec '/usr/bin/hawkbell' hook --agent codex` {
		t.Errorf("Posix = %s", got)
	}
	if got := Pwsh(`C:\h\hawkbell.exe`, args); got != `if (Test-Path -LiteralPath 'C:\h\hawkbell.exe' -PathType Leaf) { & 'C:\h\hawkbell.exe' hook --agent codex; exit $LASTEXITCODE } else { exit 0 }` {
		t.Errorf("Pwsh = %s", got)
	}
}

func TestGuardedRejects(t *testing.T) {
	for _, line := range []string{
		"",
		"[ -x ",
		"[ -x '/a/hawkbell",
		"[ -x '/a/hawkbell' ]",
		"[ -x '/a/hawkbell' ] || exit 0; exec ",
		"[ -x '/a/hawkbell' ] || exit 0; exec '/a/hawkbell",
		// The check and the call name different files.
		"[ -x '/a/hawkbell' ] || exit 0; exec '/b/hawkbell' hook --agent x",
		"[ -x '/a/hawkbell' ] || exit 0; exec '/a/hawkbell ' hook --agent x",
		"[ -x '/a/Hawkbell' ] || exit 0; exec '/a/hawkbell' hook --agent x",
		// Another test, operator or way out; no exec; an unquoted word.
		"[ -e '/a/hawkbell' ] || exit 0; exec '/a/hawkbell' hook --agent x",
		"[ -x '/a/hawkbell' ] && exit 0; exec '/a/hawkbell' hook --agent x",
		"[ -x '/a/hawkbell' ] || exit 1; exec '/a/hawkbell' hook --agent x",
		"[ -x '/a/hawkbell' ] || exit 0;  exec '/a/hawkbell' hook --agent x",
		"[ -x '/a/hawkbell' ] || exit 0; '/a/hawkbell' hook --agent x",
		"[ -x /a/hawkbell ] || exit 0; exec /a/hawkbell hook --agent x",
		`[ -x "/a/hawkbell" ] || exit 0; exec "/a/hawkbell" hook --agent x`,
		// Anything in front of the check.
		" [ -x '/a/hawkbell' ] || exit 0; exec '/a/hawkbell' hook --agent x",
		"true; [ -x '/a/hawkbell' ] || exit 0; exec '/a/hawkbell' hook --agent x",
		// PowerShell.
		"if (Test-Path -LiteralPath 'C:\\a.exe' -PathType Leaf) { & 'C:\\b.exe' hook --agent x; exit $LASTEXITCODE } else { exit 0 }",
		"if (Test-Path -LiteralPath 'C:\\a.exe' -PathType Container) { & 'C:\\a.exe' hook --agent x; exit $LASTEXITCODE } else { exit 0 }",
		"if (Test-Path -LiteralPath 'C:\\a.exe' -PathType Leaf) { 'C:\\a.exe' hook --agent x; exit $LASTEXITCODE } else { exit 0 }",
		"if (Test-Path -LiteralPath 'C:\\a.exe' -PathType Leaf) { & 'C:\\a.exe' hook --agent x; exit $LASTEXITCODE } else { exit 1 }",
		"if (Test-Path -LiteralPath 'C:\\a.exe' -PathType Leaf) { & 'C:\\a.exe' hook --agent x; exit $LASTEXITCODE } else { exit 0 }; calc",
		"if (Test-Path -LiteralPath 'C:\\a.exe' -PathType Leaf) { & 'C:\\a.exe' hook --agent x",
		"if (Test-Path -LiteralPath 'C:\\a.exe",
		"if (Test-Path -LiteralPath ",
		"if (-not (Test-Path -LiteralPath 'C:\\a.exe' -PathType Leaf)) { & 'C:\\a.exe' hook --agent x; exit $LASTEXITCODE } else { exit 0 }",
	} {
		if bin, a, ok := Guarded(line); ok {
			t.Errorf("Guarded(%q) = %q %q, want not recognised", line, bin, a)
		}
	}
	// What follows the program is the caller's to judge, and it is handed
	// over whole.
	if _, a, ok := Guarded("[ -x '/a/h' ] || exit 0; exec '/a/h' hook --agent x; rm -rf /"); !ok || a != " hook --agent x; rm -rf /" {
		t.Errorf("args = %q %v", a, ok)
	}
	if _, a, ok := Guarded("if (Test-Path -LiteralPath 'C:\\a.exe' -PathType Leaf) { & 'C:\\a.exe' hook --agent x; calc; exit $LASTEXITCODE } else { exit 0 }"); !ok || a != " hook --agent x; calc" {
		t.Errorf("args = %q %v", a, ok)
	}
	// Oversized input is refused, not scanned.
	big := Posix("/"+strings.Repeat("a", maxLine), args)
	if _, _, ok := Guarded(big); ok {
		t.Error("a line over the size cap was parsed")
	}
}

func TestQuoteCut(t *testing.T) {
	if got := PosixQuote("/a b/it's"); got != `'/a b/it'\''s'` {
		t.Errorf("PosixQuote %s", got)
	}
	if got := PwshQuote(`C:\O'Brien’s\x.exe`); got != `'C:\O''Brien’’s\x.exe'` {
		t.Errorf("PwshQuote %s", got)
	}
	for _, p := range paths {
		if v, rest, ok := CutPosixQuoted(PosixQuote(p) + " tail"); !ok || v != p || rest != " tail" {
			t.Errorf("CutPosixQuoted(%q) = %q %q %v", p, v, rest, ok)
		}
		if v, rest, ok := CutPwshQuoted(PwshQuote(p) + " tail"); !ok || v != p || rest != " tail" {
			t.Errorf("CutPwshQuoted(%q) = %q %q %v", p, v, rest, ok)
		}
	}
	for _, bad := range []string{"", "x", "'open", `"dq"`} {
		if _, _, ok := CutPosixQuoted(bad); ok {
			t.Errorf("CutPosixQuoted(%q) ok", bad)
		}
		if _, _, ok := CutPwshQuoted(bad); ok {
			t.Errorf("CutPwshQuoted(%q) ok", bad)
		}
	}
}

// FuzzGuarded: no input panics, and whatever path is rendered reads back as
// itself with the arguments untouched.
func FuzzGuarded(f *testing.F) {
	for _, s := range append([]string{"'", "’’", "] || exit 0; exec '", "-PathType Leaf) { & '", "\xff\xfe'", ""}, paths...) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, line := range []string{s, PosixGuardHead + s, PwshGuardHead + s, PosixGuardHead + s + PosixGuardTail + PosixExec + s, PwshGuardHead + s + PwshGuardMid + s + PwshGuardTail} {
			_, _, _ = Guarded(line)
		}
		// Rendering is defined for valid UTF-8 (hookinstall refuses any
		// other binary path) within the size cap.
		if !utf8.ValidString(s) || len(s) > 4096 {
			return
		}
		for _, line := range []string{Posix(s, args), Pwsh(s, args)} {
			bin, a, ok := Guarded(line)
			if !ok || bin != s || a != args {
				t.Fatalf("Guarded(%q) = %q %q %v, want %q", line, bin, a, ok, s)
			}
		}
	})
}
