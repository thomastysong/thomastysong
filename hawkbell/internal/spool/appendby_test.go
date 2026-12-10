package spool

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// hookHealth is a hook supervisor's health.error record.
func hookHealth(reason string) *event.Event {
	e := event.New(event.KindHealth, event.TypeHealthError, event.SourceSensor)
	e.Health = &event.Health{Mode: "hook", Reason: reason, Detail: "worker killed 250ms after its reply"}
	return e
}

// spoolFiles lists the record files in dir.
func spoolFiles(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		if isRecordFile(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out
}

// AppendBy waits for the spool's lock only until its time, then writes the
// line without it to a file of its own, unnumbered. The reader counts such
// a hook health line like any other.
func TestAppendByLockFreeOrHeld(t *testing.T) {
	day := time.Now().UTC().Format("20060102")

	t.Run("free lock: numbered, in the stream's file", func(t *testing.T) {
		dir := privateDir(t)
		w, err := OpenWriter(dir)
		if err != nil {
			t.Fatal(err)
		}
		for i, until := range []time.Time{time.Now().Add(time.Second), time.Now().Add(-time.Second)} {
			e := hookHealth("hook_worker_timeout")
			if err := w.AppendBy(e, until); err != nil {
				t.Fatal(err)
			}
			if e.Seq != uint64(i+1) || e.Writer != w.WriterID() {
				t.Fatalf("seq %d writer %q, want %d and %q", e.Seq, e.Writer, i+1, w.WriterID())
			}
		}
		if got := spoolFiles(t, dir); len(got) != 1 || got[0] != "health-"+day+".ndjson" {
			t.Fatalf("files %v", got)
		}
	})

	t.Run("held lock: unnumbered, in the unlocked file, on time", func(t *testing.T) {
		dir := privateDir(t)
		w, err := OpenWriter(dir)
		if err != nil {
			t.Fatal(err)
		}
		// A numbered line first, so the counter has a value to keep.
		if err := w.Append(activity("ls")); err != nil {
			t.Fatal(err)
		}
		unlock, err := lockDir(dir) // another holder of the lock
		if err != nil {
			t.Fatal(err)
		}
		const wait = 40 * time.Millisecond
		for _, until := range []time.Time{time.Now().Add(wait), time.Now().Add(-time.Second)} {
			e := hookHealth("hook_worker_timeout")
			e.Seq = 99 // whatever the caller left there is not kept
			start := time.Now()
			if err := w.AppendBy(e, until); err != nil {
				unlock()
				t.Fatal(err)
			}
			// Append would wait for ever; AppendBy gives up at its time.
			if took := time.Since(start); took > wait+2*time.Second {
				unlock()
				t.Fatalf("AppendBy took %v with the lock held", took)
			}
			if e.Seq != 0 || e.Writer != w.WriterID() {
				unlock()
				t.Fatalf("seq %d writer %q: a line written without the lock is unnumbered", e.Seq, e.Writer)
			}
		}
		unlock()
		got := spoolFiles(t, dir)
		want := []string{"activity-" + day + ".ndjson", "health-unlocked-" + day + ".ndjson"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("files %v, want %v", got, want)
		}
		// The counter was not touched: the next numbered line follows the
		// first one.
		e := activity("ls -la")
		if err := w.Append(e); err != nil || e.Seq != 2 {
			t.Fatalf("seq after unlocked lines %d (err %v), want 2", e.Seq, err)
		}
		// The reader counts both health lines and accepts the activity.
		r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }})
		evs, probs, err := r.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		hook := 0
		for _, p := range probs {
			if p.Kind != "hook_error" || p.Detail != "hook_worker_timeout" {
				t.Fatalf("problem %+v", p)
			}
			hook++
		}
		if len(evs) != 2 || hook != 2 {
			t.Fatalf("%d events, %d hook errors; want 2 and 2", len(evs), hook)
		}
	})

	t.Run("lock released while waiting: numbered", func(t *testing.T) {
		dir := privateDir(t)
		w, err := OpenWriter(dir)
		if err != nil {
			t.Fatal(err)
		}
		unlock, err := lockDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(20*time.Millisecond, unlock)
		e := hookHealth("hook_worker_timeout")
		if err := w.AppendBy(e, time.Now().Add(5*time.Second)); err != nil {
			t.Fatal(err)
		}
		if e.Seq != 1 {
			t.Fatalf("seq %d, want 1", e.Seq)
		}
		if got := spoolFiles(t, dir); len(got) != 1 || got[0] != "health-"+day+".ndjson" {
			t.Fatalf("files %v", got)
		}
	})

	t.Run("nil event", func(t *testing.T) {
		w, err := OpenWriter(privateDir(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := w.AppendBy(nil, time.Now()); err != nil {
			t.Fatal(err)
		}
	})
}

// The unlocked file is pruned and retired like the stream's own file: its
// name is a record file name.
func TestUnlockedFileIsARecordFile(t *testing.T) {
	if !isRecordFile("health" + unlockedInfix + "20261210.ndjson") {
		t.Fatal("the unlocked file is not a record file")
	}
	dir := privateDir(t)
	p := filepath.Join(dir, "health"+unlockedInfix+"20261101.ndjson")
	if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-100 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	res, err := maybePrune(Target{Dir: dir}, 0, time.Now())
	if err != nil || res.Removed != 1 {
		t.Fatalf("prune: %+v %v", res, err)
	}
}
