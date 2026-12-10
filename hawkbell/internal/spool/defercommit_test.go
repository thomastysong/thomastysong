package spool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// With DeferCommit the checkpoint file moves only on Commit: a reader that
// stops (is killed) between Poll and Commit leaves the lines for the next
// one, and one that committed does not hand them out again.
func TestDeferCommit(t *testing.T) {
	ctx := context.Background()
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	add := func(n int, tag string) {
		for i := 0; i < n; i++ {
			if err := w.Append(activity(fmt.Sprintf("echo %s-%d", tag, i))); err != nil {
				t.Fatal(err)
			}
		}
	}
	ck := filepath.Join(t.TempDir(), "ck.json")
	reader := func(deferred bool) *Reader {
		return NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }, Checkpoint: ck, DeferCommit: deferred})
	}
	poll := func(r *Reader) int {
		t.Helper()
		evs, probs, err := r.Poll(ctx)
		if err != nil || len(probs) != 0 {
			t.Fatalf("poll: %v %v", err, probs)
		}
		return len(evs)
	}

	add(3, "a")
	r := reader(true)
	if n := poll(r); n != 3 {
		t.Fatalf("first poll: %d lines", n)
	}
	if _, err := os.Stat(ck); !os.IsNotExist(err) {
		t.Fatalf("the checkpoint file was written before Commit (%v)", err)
	}
	// The process ends here without Commit: the next reader gets the
	// same lines again.
	r = reader(true)
	if n := poll(r); n != 3 {
		t.Fatalf("after a kill before Commit: %d lines read again, want 3", n)
	}
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}
	add(2, "b")
	if n := poll(r); n != 2 {
		t.Fatalf("second poll: %d lines, want the 2 new ones", n)
	}
	// Killed again before Commit: only the uncommitted lines come back.
	r = reader(true)
	if n := poll(r); n != 2 {
		t.Fatalf("after the second kill: %d lines, want 2", n)
	}
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(ck)
	if err != nil {
		t.Fatal(err)
	}
	// Nothing moved: Commit leaves the file alone.
	if n := poll(r); n != 0 {
		t.Fatalf("%d lines without new writes", n)
	}
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}
	if fi2, err := os.Stat(ck); err != nil || !os.SameFile(fi, fi2) {
		t.Errorf("Commit rewrote an unchanged checkpoint file (%v)", err)
	}
	if n := poll(reader(false)); n != 0 {
		t.Errorf("a restart after Commit read %d lines again", n)
	}

	// Without DeferCommit, Poll writes the file itself, as before.
	add(1, "c")
	r = reader(false)
	if n := poll(r); n != 1 {
		t.Fatalf("immediate reader: %d lines", n)
	}
	if n := poll(reader(false)); n != 0 {
		t.Errorf("an immediate reader's Poll did not move the checkpoint file: %d lines again", n)
	}
}
