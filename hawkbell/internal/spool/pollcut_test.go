package spool

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// appendUnlocked writes e the way a hook does while another process holds
// the spool's lock: unnumbered, into the stream's unlocked file.
func appendUnlocked(t *testing.T, w *Writer, dir string, e *event.Event) {
	t.Helper()
	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if err := w.AppendBy(e, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if e.Seq != 0 {
		t.Skip("the platform has no spool lock: every line is written with it")
	}
}

// commands lists the commands of evs.
func commands(evs []*event.Event) []string {
	var out []string
	for _, e := range evs {
		out = append(out, e.Target.Command)
	}
	return out
}

// A poll cut short by the per-uid rate leaves the rest of the root for the
// next poll. The files it did not reach keep their checkpoints: a line read
// from them before is not read again.
func TestRateCutKeepsUnreadFilesCheckpoints(t *testing.T) {
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-time.Hour)
	at := func(cmd string, sec int) *event.Event {
		e := activity(cmd)
		e.TS = event.At(t0.Add(time.Duration(sec) * time.Second))
		return e
	}
	if err := w.Append(at("first", 0)); err != nil {
		t.Fatal(err)
	}
	appendUnlocked(t, w, dir, at("unlocked", 1))
	// The reader's clock runs from now: a fully read file is kept for the
	// retention period, with its checkpoint.
	now := time.Now()
	r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }, PerUIDPerSecond: 20, Now: func() time.Time { return now }})
	got := map[string]int{}
	poll := func() []*event.Event {
		t.Helper()
		evs, _, err := r.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range commands(evs) {
			got[c]++
		}
		return evs
	}
	if evs := poll(); strings.Join(commands(evs), ",") != "first,unlocked" {
		t.Fatalf("first poll: %v", commands(evs))
	}
	for i := 0; i < 30; i++ {
		if err := w.Append(at(fmt.Sprintf("later-%d", i), 10+i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 4; i++ {
		now = now.Add(5 * time.Second)
		poll()
	}
	for c, n := range got {
		if n != 1 {
			t.Errorf("%s read %d times", c, n)
		}
	}
	if len(got) != 32 {
		t.Errorf("%d distinct lines read, want 32", len(got))
	}
}

// big is an activity record whose spool line is a little over n bytes.
func big(cmd string, n int) *event.Event {
	e := activity(cmd)
	e.Content.ToolInput = map[string]any{"command": cmd, "pad": strings.Repeat("p", n)}
	return e
}

// lineLens returns the length of each line of the file at path.
func lineLens(t *testing.T, path string) []int64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []int64
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		out = append(out, int64(len(l)))
	}
	return out
}

// hasProblem reports whether probs hold one of kind.
func hasProblem(probs []Problem, kind string) bool {
	for _, p := range probs {
		if p.Kind == kind {
			return true
		}
	}
	return false
}

// A poll reads at most MaxPollBytes of lines, and the line that reaches
// it; the rest stays behind the checkpoint and comes, in order and once,
// with the next polls. A backlog under the bound is read in one poll.
func TestPollBytesBound(t *testing.T) {
	cases := []struct {
		name   string
		lines  int
		size   int
		budget int64
	}{
		{"a backlog of large lines, a bound at a time", 25, 100 << 10, 1 << 20},
		{"lines larger than the bound: one per poll", 5, 300 << 10, 256 << 10},
		{"lines of the cap (1 MiB): eight and one per poll", 20, MaxRecord - 4096, 8 << 20},
		{"a small backlog fits one poll", 20, 1 << 10, 1 << 20},
		{"no bound: everything at once", 25, 100 << 10, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := privateDir(t)
			w, err := OpenWriter(dir)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < c.lines; i++ {
				if err := w.Append(big(fmt.Sprintf("line-%02d", i), c.size)); err != nil {
					t.Fatal(err)
				}
			}
			files := spoolFiles(t, dir)
			if len(files) != 1 {
				t.Fatalf("files %v", files)
			}
			lens := lineLens(t, filepath.Join(dir, files[0]))
			if len(lens) != c.lines {
				t.Fatalf("%d lines written, want %d", len(lens), c.lines)
			}
			// What each poll must return: lines while the sum is under the
			// bound, the one that reaches it included.
			var want [][]string
			var cut []bool
			for i := 0; i < len(lens); {
				var poll []string
				var sum int64
				for i < len(lens) && (c.budget == 0 || sum < c.budget) {
					sum += lens[i]
					poll = append(poll, fmt.Sprintf("line-%02d", i))
					i++
				}
				want = append(want, poll)
				cut = append(cut, c.budget > 0 && sum >= c.budget)
			}
			r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }, PerUIDPerSecond: 100000, MaxPollBytes: c.budget})
			for i, wp := range want {
				evs, probs, err := r.Poll(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if got := strings.Join(commands(evs), ","); got != strings.Join(wp, ",") {
					t.Fatalf("poll %d read %s, want %s", i, got, strings.Join(wp, ","))
				}
				if hasProblem(probs, "byte_limited") != cut[i] {
					t.Fatalf("poll %d: byte_limited %v, want %v (%+v)", i, !cut[i], cut[i], probs)
				}
			}
			evs, probs, err := r.Poll(context.Background())
			if err != nil || len(evs) != 0 || len(probs) != 0 {
				t.Fatalf("after the backlog: %d lines, %+v, %v", len(evs), probs, err)
			}
			if c.budget > 0 && c.lines*c.size > int(c.budget) && len(want) < 2 {
				t.Fatalf("the case does not exercise the bound: %d polls", len(want))
			}
		})
	}
}

// A poll cut short by the byte bound leaves every file it did not reach
// with its checkpoint, the unlocked one included; with DeferCommit a
// reader that stops before Commit reads only the uncommitted lines again.
func TestByteCutKeepsCheckpoints(t *testing.T) {
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-time.Hour)
	at := func(e *event.Event, sec int) *event.Event {
		e.TS = event.At(t0.Add(time.Duration(sec) * time.Second))
		return e
	}
	if err := w.Append(at(activity("first"), 0)); err != nil {
		t.Fatal(err)
	}
	appendUnlocked(t, w, dir, at(activity("unlocked"), 1))
	ck := filepath.Join(t.TempDir(), "ck.json")
	reader := func() *Reader {
		return NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }, Checkpoint: ck, DeferCommit: true, PerUIDPerSecond: 100000, MaxPollBytes: 512 << 10})
	}
	r := reader()
	got := map[string]int{}
	poll := func() ([]string, []Problem) {
		t.Helper()
		evs, probs, err := r.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range commands(evs) {
			got[c]++
		}
		return commands(evs), probs
	}
	if cmds, _ := poll(); strings.Join(cmds, ",") != "first,unlocked" {
		t.Fatalf("first poll: %v", cmds)
	}
	if err := r.Commit(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if err := w.Append(at(big(fmt.Sprintf("later-%02d", i), 100<<10), 10+i)); err != nil {
			t.Fatal(err)
		}
	}
	cmds, probs := poll()
	if !hasProblem(probs, "byte_limited") || len(cmds) == 0 || len(cmds) >= 12 {
		t.Fatalf("the first poll of the backlog was not cut: %v %+v", cmds, probs)
	}
	// Stopped before Commit: a new reader reads exactly these lines again.
	r = reader()
	again, _ := poll()
	if strings.Join(again, ",") != strings.Join(cmds, ",") {
		t.Fatalf("after a stop before Commit: %v, want %v", again, cmds)
	}
	for _, c := range again {
		got[c]--
	}
	for i := 0; i < 10; i++ {
		if err := r.Commit(); err != nil {
			t.Fatal(err)
		}
		poll()
	}
	for c, n := range got {
		if n != 1 {
			t.Errorf("%s read %d times", c, n)
		}
	}
	if len(got) != 14 {
		t.Errorf("%d distinct lines read, want 14", len(got))
	}
}

// A root with a large backlog does not keep the others waiting: the poll
// after one the byte bound stopped starts with the next root.
func TestByteCutTakesRootsInTurn(t *testing.T) {
	dirA, dirB := privateDir(t), privateDir(t)
	wa, err := OpenWriter(dirA)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := OpenWriter(dirB)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 30; i++ {
		if err := wa.Append(big(fmt.Sprintf("a-%02d", i), 100<<10)); err != nil {
			t.Fatal(err)
		}
	}
	if err := wb.Append(activity("b-0")); err != nil {
		t.Fatal(err)
	}
	r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dirA), myRoot(dirB)} }, PerUIDPerSecond: 100000, MaxPollBytes: 512 << 10})
	got := map[string]int{}
	var order [][]string
	for i := 0; i < 12; i++ {
		evs, _, err := r.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, commands(evs))
		for _, c := range commands(evs) {
			got[c]++
		}
		if i == 0 {
			if err := wb.Append(activity("b-1")); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(order[0]) == 0 || !strings.HasPrefix(order[0][0], "a-") {
		t.Fatalf("first poll %v", order[0])
	}
	if len(order[1]) < 2 || strings.Join(order[1][:2], ",") != "b-0,b-1" {
		t.Fatalf("second poll %v: the second root waited behind the first one's backlog", order[1])
	}
	for c, n := range got {
		if n != 1 {
			t.Errorf("%s read %d times", c, n)
		}
	}
	if len(got) != 32 {
		t.Errorf("%d distinct lines read, want 32", len(got))
	}
}

// A poll whose context ended before it reached a root keeps that root's
// checkpoints.
func TestStoppedPollKeepsCheckpoints(t *testing.T) {
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := w.Append(activity(fmt.Sprintf("x-%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }})
	if evs, _, _ := r.Poll(context.Background()); len(evs) != 3 {
		t.Fatalf("first poll: %d lines", len(evs))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if evs, _, _ := r.Poll(ctx); len(evs) != 0 {
		t.Fatalf("stopped poll: %d lines", len(evs))
	}
	if evs, _, _ := r.Poll(context.Background()); len(evs) != 0 {
		t.Fatalf("after a stopped poll: %v read again", commands(evs))
	}
	// A root that is gone forgets its checkpoints.
	r.o.Roots = func() []Root { return nil }
	r.Poll(context.Background())
	if len(r.ck) != 0 {
		t.Fatalf("checkpoints of a root that is gone: %v", r.ck)
	}
}

// Lines written without the lock come in time order with the rest even
// when the polls are cut short: a poll that stops early also reads the
// unlocked lines up to the newest record it read, and leaves the later
// ones. Every line comes once.
func TestCutPollsMergeUnlockedLines(t *testing.T) {
	cases := []struct {
		name   string
		budget int64
		rate   int
	}{
		{"cut by the byte bound", 300 << 10, 100000},
		{"cut by the rate", 0, 3},
		{"cut by both", 300 << 10, 2},
		{"not cut", 0, 100000},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := privateDir(t)
			w, err := OpenWriter(dir)
			if err != nil {
				t.Fatal(err)
			}
			t0 := time.Now().Add(-time.Hour)
			at := func(e *event.Event, ms int) *event.Event {
				e.TS = event.At(t0.Add(time.Duration(ms) * time.Millisecond))
				return e
			}
			// Locked lines at 0, 1000, ... 11000 ms; unlocked ones between.
			for i := 0; i < 12; i++ {
				if err := w.Append(at(big(fmt.Sprintf("l-%02d", i), 100<<10), i*1000)); err != nil {
					t.Fatal(err)
				}
				if i%4 == 1 {
					appendUnlocked(t, w, dir, at(activity(fmt.Sprintf("u-%02d", i)), i*1000+500))
				}
			}
			now := time.Now()
			r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }, PerUIDPerSecond: c.rate, MaxPollBytes: c.budget, Now: func() time.Time { return now }})
			var all []*event.Event
			polls := 0
			for i := 0; i < 40; i++ {
				evs, _, err := r.Poll(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				if len(evs) > 0 {
					polls++
				}
				all = append(all, evs...)
				now = now.Add(time.Second)
			}
			var got []string
			for i, e := range all {
				got = append(got, e.Target.Command)
				if i > 0 && e.TS.Before(all[i-1].TS.Time) {
					t.Errorf("%s handed over after the later %s", e.Target.Command, all[i-1].Target.Command)
				}
			}
			want := "l-00,l-01,u-01,l-02,l-03,l-04,l-05,u-05,l-06,l-07,l-08,l-09,u-09,l-10,l-11"
			if strings.Join(got, ",") != want {
				t.Errorf("read %s\nwant %s", strings.Join(got, ","), want)
			}
			if c.name != "not cut" && polls < 3 {
				t.Errorf("%d polls: the case does not cut", polls)
			}
		})
	}
}

// The unlocked lines read after a cut cannot push a poll past one more
// bound's worth, whatever times they state: a user who writes unlocked
// lines dated in the past gets them read in turn, not all at once.
func TestUnlockedLinesAfterCutAreBounded(t *testing.T) {
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-24 * time.Hour)
	for i := 0; i < 10; i++ {
		if err := w.Append(big(fmt.Sprintf("l-%02d", i), 100<<10)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		e := big(fmt.Sprintf("u-%02d", i), 100<<10)
		e.TS = event.At(old.Add(time.Duration(i) * time.Second))
		appendUnlocked(t, w, dir, e)
	}
	const budget = 300 << 10
	now := time.Now()
	r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }, PerUIDPerSecond: 100000, MaxPollBytes: budget, Now: func() time.Time { return now }})
	seen := map[string]int{}
	for i := 0; i < 40; i++ {
		evs, _, err := r.Poll(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var sum int64
		for _, e := range evs {
			seen[e.Target.Command]++
			sum += 100 << 10
		}
		// Two bounds and the two lines that reach them.
		if sum > 2*budget+2*(110<<10) {
			t.Fatalf("poll %d read %d lines, about %d KiB", i, len(evs), sum>>10)
		}
		now = now.Add(time.Second)
	}
	if len(seen) != 30 {
		t.Errorf("%d distinct lines read, want 30", len(seen))
	}
	for c, n := range seen {
		if n != 1 {
			t.Errorf("%s read %d times", c, n)
		}
	}
}
