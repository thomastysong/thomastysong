package gitremote

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDriveLetterPath(t *testing.T) {
	for _, c := range []struct {
		path string
		want bool
	}{
		{`C:\Users\alice\src`, true},
		{`c:/Users/alice/src`, true},
		{`Z:\`, true},
		{`\\host\share\x`, false},
		{`//host/share/x`, false},
		{`\\host@80\dav\x`, false},
		{`\\?\C:\Users\alice`, false},
		{`\\?\UNC\host\share\x`, false},
		{`\\.\pipe\x`, false},
		{`\??\C:\x`, false},
		{`/\host\share`, false},
		{`\Users\alice`, false},
		{`C:`, false},
		{`C:x`, false},
		{`C:\x\y:stream`, false},
		{`C:\x\D:\y`, false},
		{`1:\x`, false},
		{`::\x`, false},
		{``, false},
		{`/home/alice`, false},
	} {
		if got := driveLetterPath(c.path); got != c.want {
			t.Errorf("%q: got %v, want %v", c.path, got, c.want)
		}
	}
}

// windowsRule applies the Windows rule for paths of another host, as far
// as this system can spell them, for the rest of the test, and records the
// names lstat is asked about.
func windowsRule(t *testing.T) func() []string {
	t.Helper()
	prevLocal, prevLstat := localPath, lstat
	t.Cleanup(func() { localPath, lstat = prevLocal, prevLstat })
	localPath = func(p string) bool {
		return !strings.HasPrefix(p, `\\`) && !strings.HasPrefix(p, "//")
	}
	var mu sync.Mutex
	var seen []string
	lstat = func(p string) (os.FileInfo, error) {
		mu.Lock()
		seen = append(seen, p)
		mu.Unlock()
		return prevLstat(p)
	}
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// The daemon runs as LocalSystem on Windows: a path of another host, from
// a record or from a pointer file, is refused before any file call, so
// that the machine never authenticates to a host a user picked. The hook
// runs as the user and keeps looking (a session on a share stays excluded
// by its hook).
func TestLookupOtherHostPaths(t *testing.T) {
	owner := me(t)
	base := root(t)
	ptr := filepath.Join(base, "ptr")
	write(t, filepath.Join(ptr, ".git"), "gitdir: //127.0.0.1/share/x\n")
	common := filepath.Join(base, "common")
	write(t, filepath.Join(common, ".git", "commondir"), "//127.0.0.1/share/y\n")
	write(t, filepath.Join(common, ".git", "config"), originConfig("https://example.com/own/x.git"))
	seen := windowsRule(t)

	touched := func() []string {
		var out []string
		for _, p := range seen() {
			if strings.Contains(p, "127.0.0.1") {
				out = append(out, p)
			}
		}
		return out
	}
	c := NewCache(time.Minute, 5*time.Second)
	for _, dir := range []string{"//127.0.0.1/share/proj", `\\127.0.0.1\share\proj`, ptr, common} {
		if got, ok := c.Lookup(dir, Options{Owner: owner}); ok {
			t.Errorf("%s: answered %+v", dir, got)
		}
	}
	if p := touched(); len(p) > 0 {
		t.Errorf("paths of another host were looked at: %q", p)
	}
	// Start directory (one spelling here is no absolute path at all),
	// .git file, commondir file.
	if n := c.OtherHost(); n != 3 {
		t.Errorf("OtherHost = %d, want 3", n)
	}
	// The hook asks as the account: it looks, as git would.
	if _, ok := Lookup(ptr, Options{Owner: owner, Follow: true}); ok {
		t.Error("a .git file naming a missing directory was used")
	}
	if len(touched()) == 0 {
		t.Error("following links, the account's own lookup did not look at the pointer's target")
	}
}

// One rule for the hook and the daemon: on Windows the owner of what an
// elevated process created counts as the account's, elsewhere it does not,
// and no other account does anywhere.
func TestAcceptedOwner(t *testing.T) {
	const user = "S-1-5-21-1-2-3-1001"
	for _, c := range []struct {
		owner, goos string
		want        bool
	}{
		{user, "windows", true},
		{sidAdministrators, "windows", true},
		{sidSystem, "windows", true},
		{"S-1-5-21-1-2-3-1002", "windows", false},
		{"S-1-1-0", "windows", false},
		{sidAdministrators, "linux", false},
		{sidSystem, "darwin", false},
		{"1000", "linux", false},
	} {
		if got := acceptedOwner(c.owner, user, c.goos); got != c.want {
			t.Errorf("%s on %s: got %v, want %v", c.owner, c.goos, got, c.want)
		}
	}
	if !acceptedOwner("1000", "1000", "linux") {
		t.Error("the account's own file is not accepted")
	}
}
