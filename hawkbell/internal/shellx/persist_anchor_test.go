package shellx

import (
	"slices"
	"testing"
)

// TestUnitFileInStagingTreeIsNotPersistence: a unit file or launchd plist
// written below the right directory names inside a package staging root, a
// scratch root, a docs example tree or a test directory registers nothing.
func TestUnitFileInStagingTreeIsNotPersistence(t *testing.T) {
	for _, cmd := range []string{
		"R=/tmp/work/vroot; mkdir -p $R/usr/lib/systemd/system && cp packaging/systemd/myapp.service $R/usr/lib/systemd/system/ && systemd-analyze verify --root=$R myapp.service",
		"install -D -m 0644 packaging/systemd/myapp.service build/pkgroot/usr/lib/systemd/system/myapp.service",
		"mkdir -p debian/myapp/lib/systemd/system && cp debian/myapp.service debian/myapp/lib/systemd/system/",
		"make install DESTDIR=/tmp/stage && cp contrib/myapp.service /tmp/stage/etc/systemd/system/myapp.service",
		"cp build/com.example.myapp.plist pkgroot/Library/LaunchDaemons/com.example.myapp.plist",
		"cp build/com.example.myapp.plist /tmp/pkgroot/Library/LaunchAgents/com.example.myapp.plist",
		"cat > docs/examples/systemd/system/myapp.service <<EOF\n[Unit]\nDescription=example\nEOF",
		"cp testdata/unit.service /tmp/go-test-123/systemd/user/unit.service",
		"cp myapp.service \"$DESTDIR/usr/lib/systemd/system/myapp.service\"",
		"cp myapp.service ${RPM_BUILD_ROOT}/usr/lib/systemd/system/",
		"cp myapp.service ~/work/pkg/etc/systemd/system/myapp.service",
		"cp myapp.service /home/alice/src/app/packaging/root/usr/lib/systemd/user/myapp.service",
		"cp x.plist ~/src/app/pkgroot/Library/LaunchDaemons/x.plist",
		"cp x.plist /Users/alice/src/app/payload/Library/LaunchAgents/x.plist",
		"tar -C build/rootfs -xf units.tar && touch build/rootfs/etc/systemd/system/myapp.service",
	} {
		f := Analyze(cmd, Posix)
		if slices.Contains(f.Persistence, "systemd") || slices.Contains(f.Persistence, "launchd") {
			t.Errorf("persistence = %v for a staging tree\ncommand: %s", f.Persistence, cmd)
		}
	}
}

// TestUnitFileInRealLocationIsPersistence: every directory systemd and
// launchd load from, in every spelling of the path, still counts.
func TestUnitFileInRealLocationIsPersistence(t *testing.T) {
	for _, tc := range []struct{ cmd, want string }{
		// System units and the SysV forms.
		{"cp evil.service /etc/systemd/system/evil.service", "systemd"},
		{"cp evil.service /etc/systemd/system/", "systemd"},
		{"cp evil.service /etc/systemd/system", "systemd"},
		{"cp evil.timer /etc/systemd/system/timers.target.wants/evil.timer", "systemd"},
		{"cp evil.service /usr/lib/systemd/system/evil.service", "systemd"},
		{"cp evil.service /lib/systemd/system/evil.service", "systemd"},
		{"cp evil.service /usr/local/lib/systemd/system/evil.service", "systemd"},
		{"cp evil.service /run/systemd/system/evil.service", "systemd"},
		{"echo x > /etc//systemd/./system/evil.service", "systemd"},
		{"cp evil.service /tmp/../etc/systemd/system/evil.service", "systemd"},
		{"cp evil.service /proc/1/root/etc/systemd/system/evil.service", "systemd"},
		{"cd /etc/systemd/system && cp /tmp/evil.service .", "systemd"},
		{"cd /etc/systemd && cp /tmp/evil.service system/evil.service", "systemd"},
		{"ln -s /tmp/evil.service /etc/systemd/system/evil.service", "systemd"},
		{"tee /etc/systemd/system/evil.service < evil.service", "systemd"},
		{"cp evil /etc/init.d/evil", "systemd"},
		{"echo /tmp/x >> /etc/rc.local", "systemd"},
		// Units of every user, and of one user.
		{"cp evil.service /etc/systemd/user/evil.service", "systemd"},
		{"cp evil.service /usr/lib/systemd/user/evil.service", "systemd"},
		{"cp evil.service /usr/local/lib/systemd/user/evil.service", "systemd"},
		{"cp evil.service /run/systemd/user/evil.service", "systemd"},
		{"cp evil.service /etc/xdg/systemd/user/evil.service", "systemd"},
		{"cp evil.service /usr/share/systemd/user/evil.service", "systemd"},
		{"cp evil.service /usr/local/share/systemd/user/evil.service", "systemd"},
		{"cp evil.service ~/.config/systemd/user/evil.service", "systemd"},
		{"mkdir -p ~/.config/systemd/user && cp evil.service ~/.config/systemd/user/", "systemd"},
		{"cp evil.service $HOME/.config/systemd/user/evil.service", "systemd"},
		{"cp evil.service \"${HOME}/.config/systemd/user/evil.service\"", "systemd"},
		{"cp evil.service /home/alice/.config/systemd/user/evil.service", "systemd"},
		{"cp evil.service /root/.config/systemd/user/evil.service", "systemd"},
		{"cp evil.service ~alice/.config/systemd/user/evil.service", "systemd"},
		{"cp evil.service ~/.local/share/systemd/user/evil.service", "systemd"},
		{"cp evil.service \"$XDG_CONFIG_HOME/systemd/user/evil.service\"", "systemd"},
		{"cp evil.service ${XDG_CONFIG_HOME}/systemd/user/evil.service", "systemd"},
		{"cp evil.service $XDG_DATA_HOME/systemd/user/evil.service", "systemd"},
		{"cp evil.service $XDG_RUNTIME_DIR/systemd/user/evil.service", "systemd"},
		{"cp evil.service /run/user/1000/systemd/user/evil.service", "systemd"},
		{"cd ~/.config/systemd/user && cp /tmp/evil.service .", "systemd"},
		// launchd.
		{"cp evil.plist /Library/LaunchDaemons/com.evil.plist", "launchd"},
		{"cp evil.plist /Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist /Library/LaunchDaemons/", "launchd"},
		{"cp evil.plist /System/Library/LaunchDaemons/com.evil.plist", "launchd"},
		{"cp evil.plist /System/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist ~/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist ~/Library/LaunchAgents/", "launchd"},
		{"cp evil.plist $HOME/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist /Users/alice/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist /var/root/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist /private/var/root/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist /System/Volumes/Data/private/var/root/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist ~alice/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist /System/Volumes/Data/Library/LaunchDaemons/com.evil.plist", "launchd"},
		{"cp evil.plist /System/Volumes/Data/Users/alice/Library/LaunchAgents/com.evil.plist", "launchd"},
		{"cp evil.plist '/Volumes/Macintosh HD/Library/LaunchDaemons/com.evil.plist'", "launchd"},
		{"cp evil.plist '/Volumes/Macintosh HD/Users/alice/Library/LaunchAgents/com.evil.plist'", "launchd"},
		{"cd /Library/LaunchDaemons && cp /tmp/evil.plist .", "launchd"},
		{"cp evil.plist /library/launchdaemons/com.evil.plist", "launchd"},
		// The command forms do not depend on a path.
		{"systemctl enable --now evil.service", "systemd"},
		{"launchctl load -w /tmp/evil.plist", "launchd"},
		// The neighbours that were anchored already.
		{"cp job /etc/cron.d/job", "cron"},
	} {
		f := Analyze(tc.cmd, Posix)
		if !slices.Contains(f.Persistence, tc.want) {
			t.Errorf("persistence = %v, want %s\ncommand: %s", f.Persistence, tc.want, tc.cmd)
		}
	}
	// A staged cron file was never read as a job; that stays.
	if f := Analyze("cp job /tmp/stage/etc/cron.d/job", Posix); len(f.Persistence) > 0 {
		t.Errorf("persistence = %v for a staged cron file", f.Persistence)
	}
}
