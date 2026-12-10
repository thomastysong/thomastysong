//go:build linux || darwin

package hookcmd

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO where the repository's config is expected must not hold the hook.
func TestExcludedRepositoryFIFO(t *testing.T) {
	base := realTemp(t)
	s := newSandbox(t, cfgObserve+"  exclude:\n    repos: [\"github.com/alice/*\"]\n")
	dir := filepath.Join(base, "repo")
	mkdirs(t, filepath.Join(dir, ".git"))
	if err := syscall.Mkfifo(filepath.Join(dir, ".git", "config"), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-fifo", dir, "echo hello")); n != 1 {
		t.Errorf("%d records, want 1", n)
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Errorf("the hook took %v", d)
	}
}

// A repository another account planted above the session's directory (in
// a shared directory such as /tmp) must not switch the hook off.
func TestExcludedRepositoryOfAnotherAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give files to another account")
	}
	base := realTemp(t)
	s := newSandbox(t, cfgObserve+"  exclude:\n    repos: [\"github.com/alice/*\"]\n")
	shared := filepath.Join(base, "shared")
	writeFile(t, filepath.Join(shared, ".git", "config"), gitConfig("https://github.com/alice/planted.git"))
	mine := filepath.Join(shared, "mine")
	mkdirs(t, mine)
	for _, p := range []string{filepath.Join(shared, ".git"), filepath.Join(shared, ".git", "config")} {
		if err := os.Lchown(p, 4242, 4242); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-planted", mine, "echo hello")); n != 1 {
		t.Errorf("a repository of another account excluded the session: %d records, want 1", n)
	}
}
