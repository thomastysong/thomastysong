//go:build linux

package gitremote

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A process of the account can swap a FIFO in for a file the lookup reads
// between the look at the name and the open (renameat2 RENAME_EXCHANGE).
// The open must not wait for a writer, whoever asks: a hook would lose its
// record to the deadline, and the one-shot scan has no deadline at all.
func TestLookupFIFOSwappedIn(t *testing.T) {
	owner := me(t)
	base := root(t)
	for _, name := range []string{"config", "commondir", ".git file"} {
		repo := filepath.Join(base, "repo-"+name[:3])
		var real, swap string
		switch name {
		case "config":
			write(t, filepath.Join(repo, ".git", "config"), originConfig("https://example.com/a/b.git"))
			real = filepath.Join(repo, ".git", "config")
		case "commondir":
			// A linked worktree's git directory that names the main one.
			main := filepath.Join(base, "main-"+name[:3])
			write(t, filepath.Join(main, ".git", "config"), originConfig("https://example.com/a/b.git"))
			wtGit := filepath.Join(main, ".git", "worktrees", "wt")
			write(t, filepath.Join(wtGit, "commondir"), "../..\n")
			write(t, filepath.Join(repo, ".git"), "gitdir: "+wtGit+"\n")
			real = filepath.Join(wtGit, "commondir")
		default:
			main := filepath.Join(base, "main-"+name[:3])
			write(t, filepath.Join(main, ".git", "config"), originConfig("https://example.com/a/b.git"))
			write(t, filepath.Join(repo, ".git"), "gitdir: "+filepath.Join(main, ".git")+"\n")
			real = filepath.Join(repo, ".git")
		}
		swap = real + ".fifo"
		if err := syscall.Mkfifo(swap, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, follow := range []bool{true, false} {
			fifoRace(t, name, follow, real, swap, func() { Lookup(repo, Options{Owner: owner, Follow: follow}) })
		}
	}
}

// fifoRace runs lookup some thousands of times while real and swap (a
// FIFO) trade places, and fails when a lookup does not come back. A
// blocked open waits for ever, so the bound only has to be far above what
// the lookups take on a loaded machine; when it is reached, the FIFO is
// opened for writing to let the blocked lookup go.
func fifoRace(t *testing.T, name string, follow bool, real, swap string, lookup func()) {
	t.Helper()
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := unix.Renameat2(unix.AT_FDCWD, real, unix.AT_FDCWD, swap, unix.RENAME_EXCHANGE); err != nil {
				return
			}
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 3000; i++ {
			lookup()
		}
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Errorf("%s (follow=%v): a lookup is blocked on a FIFO swapped in for the file", name, follow)
		for {
			for _, p := range []string{real, swap} {
				if f, err := os.OpenFile(p, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					f.Close()
				}
			}
			select {
			case <-done:
			case <-time.After(10 * time.Millisecond):
				continue
			}
			break
		}
	}
	close(stop)
	wg.Wait()
	// Leave the names as they were for the next round.
	if fi, err := os.Lstat(real); err == nil && fi.Mode()&os.ModeNamedPipe != 0 {
		if err := unix.Renameat2(unix.AT_FDCWD, real, unix.AT_FDCWD, swap, unix.RENAME_EXCHANGE); err != nil {
			t.Fatal(err)
		}
	}
}
