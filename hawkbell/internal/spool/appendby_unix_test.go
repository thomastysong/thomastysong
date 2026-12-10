//go:build linux || darwin || freebsd || openbsd || netbsd

package spool

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The spool belongs to its user, so the name of the unlocked file can hold
// anything that user put there. A link is never followed and a FIFO never
// waited on: the line is refused, the target untouched, and the call ends.
func TestAppendByUnlockedFileHostile(t *testing.T) {
	day := time.Now().UTC().Format("20060102")
	for _, c := range []struct {
		name  string
		plant func(t *testing.T, path, outside string)
	}{
		{"symlink", func(t *testing.T, path, outside string) {
			if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo", func(t *testing.T, path, _ string) {
			if err := unix.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"directory", func(t *testing.T, path, _ string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := privateDir(t)
			outside := filepath.Join(t.TempDir(), "victim")
			if err := os.WriteFile(outside, []byte("keep\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			c.plant(t, filepath.Join(dir, "health"+unlockedInfix+day+".ndjson"), outside)
			w, err := OpenWriter(dir)
			if err != nil {
				t.Fatal(err)
			}
			unlock, err := lockDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer unlock()
			done := make(chan error, 1)
			go func() { done <- w.AppendBy(hookHealth("hook_worker_timeout"), time.Now()) }()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("line written through a planted name")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("AppendBy waited on a planted name")
			}
			if b, _ := os.ReadFile(outside); string(b) != "keep\n" {
				t.Fatalf("target changed: %q", b)
			}
		})
	}
}
