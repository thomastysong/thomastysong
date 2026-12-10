package features

import (
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestLaunchdClassIsAnchored: the launchd path class is for the directories
// launchd loads from. A plist written by a file tool or a shell command
// below Library/LaunchDaemons inside a package root or a build tree is a
// staged file and gets no class; every real location keeps it.
func TestLaunchdClassIsAnchored(t *testing.T) {
	darwin := Context{Home: "/Users/dev", OS: "darwin"}
	for _, tc := range []struct {
		path string
		ctx  Context
		want bool
	}{
		{"/Users/dev/proj/pkgroot/Library/LaunchDaemons/com.example.plist", darwin, false},
		{"pkgroot/Library/LaunchDaemons/com.example.plist", darwin, false},
		{"build/payload/Library/LaunchAgents/com.example.plist", darwin, false},
		{"/tmp/stage/Library/LaunchDaemons/com.example.plist", darwin, false},
		{"/private/tmp/pkg.XXXX/root/Library/LaunchAgents/com.example.plist", darwin, false},
		{home + "/proj/pkgroot/Library/LaunchDaemons/com.example.plist", linuxCtx, false},
		{"/Users/dev/Documents/Library/LaunchAgents/notes.txt", darwin, false},

		{"/Library/LaunchDaemons/com.example.plist", darwin, true},
		{"/Library/LaunchAgents/com.example.plist", darwin, true},
		{"/System/Library/LaunchDaemons/com.example.plist", darwin, true},
		{"/System/Library/LaunchAgents/com.example.plist", darwin, true},
		{"/Users/dev/Library/LaunchAgents/com.example.plist", darwin, true},
		{"/Users/other/Library/LaunchAgents/com.example.plist", darwin, true},
		{"~/Library/LaunchAgents/com.example.plist", darwin, true},
		{"$HOME/Library/LaunchAgents/com.example.plist", darwin, true},
		{"/var/root/Library/LaunchAgents/com.example.plist", darwin, true},
		{"/private/var/root/Library/LaunchAgents/com.example.plist", darwin, true},
		{"/library/launchdaemons/com.example.plist", darwin, true},
		{"/System/Volumes/Data/Library/LaunchDaemons/com.example.plist", darwin, true},
		{"/System/Volumes/Data/Users/dev/Library/LaunchAgents/com.example.plist", darwin, true},
		{"/Volumes/Macintosh HD/Library/LaunchDaemons/com.example.plist", darwin, true},
		{"/Volumes/Macintosh HD/Users/dev/Library/LaunchAgents/com.example.plist", darwin, true},
		// Relative to the session directory, which is home + "/proj".
		{"../Library/LaunchAgents/com.example.plist", linuxCtx, true},
		{"Library/LaunchAgents/com.example.plist", linuxCtx, false},
		// A home spelled the Linux way, as rule tests and remote records do.
		{home + "/Library/LaunchAgents/com.example.plist", linuxCtx, true},
		{"~/Library/LaunchAgents/com.example.plist", linuxCtx, true},
		{"/root/Library/LaunchAgents/com.example.plist", linuxCtx, true},
	} {
		for _, kind := range []event.ToolKind{event.ToolFileWrite, event.ToolFileEdit} {
			f := computed(fileEvent(kind, tc.path), tc.ctx)
			if got := has(strs(t, f, "path.classes"), "launchd"); got != tc.want {
				t.Errorf("%s (%s): launchd in path.classes = %v, want %v (%q)", tc.path, kind, got, tc.want, strs(t, f, "path.classes"))
			}
		}
		// The same path written by a shell command.
		f := computed(shellEvent("cp com.example.plist '"+tc.path+"'"), tc.ctx)
		if got := has(strs(t, f, "shell.write_classes"), "launchd"); got != tc.want {
			t.Errorf("cp to %s: launchd in shell.write_classes = %v, want %v (%q)", tc.path, got, tc.want, strs(t, f, "shell.write_classes"))
		}
	}
}

// TestSystemdUnitInStagingTree: the shell facts and the path classes agree
// that a unit file in a staging tree registers nothing, and that the real
// directories do.
func TestSystemdUnitInStagingTree(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want bool
	}{
		{"install -D -m 0644 packaging/systemd/myapp.service build/pkgroot/usr/lib/systemd/system/myapp.service", false},
		{"make install DESTDIR=/tmp/stage && cp contrib/myapp.service /tmp/stage/etc/systemd/system/myapp.service", false},
		{"cp testdata/unit.service /tmp/go-test-123/systemd/user/unit.service", false},
		{"cp myapp.service /etc/systemd/system/myapp.service", true},
		{"cp myapp.service ~/.config/systemd/user/myapp.service", true},
		{"cp myapp.service \"$XDG_CONFIG_HOME/systemd/user/myapp.service\"", true},
	} {
		f := computed(shellEvent(tc.cmd), linuxCtx)
		got := has(strs(t, f, "shell.persistence"), "systemd") || has(strs(t, f, "shell.write_classes"), "systemd_unit")
		if got != tc.want {
			t.Errorf("%s: unit registered = %v, want %v (persistence %q, write classes %q)", tc.cmd, got, tc.want,
				strs(t, f, "shell.persistence"), strs(t, f, "shell.write_classes"))
		}
	}
	// A session whose working directory is /etc: the relative path names
	// the real directory.
	e := shellEvent("cp /tmp/evil.service systemd/system/evil.service")
	e.Session.CWD = "/etc"
	if f := computed(e, linuxCtx); !has(strs(t, f, "shell.write_classes"), "systemd_unit") {
		t.Errorf("relative path under /etc: shell.write_classes = %q, want systemd_unit", strs(t, f, "shell.write_classes"))
	}
}
