package transcript

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// paddedRollout is the text of a Codex rollout with n prompts, every line
// padded to about lineLen bytes, and the prompts it holds.
func paddedRollout(session string, n, lineLen int) (text string, want []string) {
	ls := []string{fmt.Sprintf(`{"timestamp":"2026-11-01T10:00:00.000Z","type":"session_meta","payload":{"id":%q,"cwd":"/work/repo","cli_version":"0.130.0"}}`, session)}
	pad := strings.Repeat("p", lineLen)
	for i := 0; i < n; i++ {
		p := fmt.Sprintf("%s-prompt-%d", session, i)
		want = append(want, p)
		l := fmt.Sprintf(`{"timestamp":"2026-11-01T10:%02d:%02d.000Z","type":"event_msg","payload":{"type":"user_message","message":%q,"images":[],"pad":""}}`, i/60, i%60, p)
		if extra := lineLen - len(l) - 1; extra > 0 {
			l = strings.Replace(l, `"pad":""`, `"pad":"`+pad[:extra]+`"`, 1)
		}
		ls = append(ls, l)
	}
	return lines(ls...), want
}

func archivePath(e *env, name string) string {
	return filepath.Join(e.home, ".codex", "archived_sessions", "rollout-2026-11-01T10-00-00-"+name+".jsonl.zst")
}

// A compressed rollout costs the poll what it expands to, not what it takes
// on disk: three archives of a few hundred bytes each, expanding to several
// times the poll's byte budget, are read over many polls like plain logs of
// that size, without losing or repeating a record.
func TestTailArchiveByteBudgetDrainsWithoutLossOrRepeat(t *testing.T) {
	e := newEnv(t)
	const budget, lineLen = 16 << 10, 1 << 10
	e.opts.MaxPollBytes = budget
	var want []string
	var onDisk int
	for _, name := range []string{"a", "b", "c"} {
		text, prompts := paddedRollout("sess-"+name, 60, lineLen) // about 60 KiB each
		want = append(want, prompts...)
		z := zstdBytes(t, text)
		onDisk += len(z)
		writeFile(t, archivePath(e, name), string(z))
	}
	if onDisk > budget/2 {
		t.Fatalf("archives take %d bytes on disk: the test needs them far below the budget", onDisk)
	}
	tl := e.tailer()
	seen := map[string]int{}
	polls := 0
	for ; polls < 200; polls++ {
		evs, probs := mustPoll(t, tl)
		if len(probs) != 0 {
			t.Fatalf("poll %d: problems %+v", polls, probs)
		}
		read := int(tl.TakeStats()[FormatCodex].Lines) * lineLen
		if read > budget+2*lineLen {
			t.Fatalf("poll %d read %d bytes of lines with a budget of %d", polls, read, budget)
		}
		if len(evs) == 0 && read == 0 {
			break
		}
		for _, p := range prompts(evs) {
			seen[p]++
		}
	}
	if polls < 9 {
		t.Errorf("about 180 KiB drained in %d polls of %d bytes", polls, budget)
	}
	for _, w := range want {
		if seen[w] != 1 {
			t.Fatalf("prompt %q seen %d times", w, seen[w])
		}
	}
	if len(seen) != len(want) {
		t.Errorf("%d distinct prompts, want %d", len(seen), len(want))
	}
	if evs, _ := mustPoll(t, tl); len(evs) != 0 {
		t.Errorf("drained archives yielded %d more events", len(evs))
	}
}

// zstdRepeat writes an archive of block repeated n times, without holding
// the expanded text in memory, and returns its size on disk.
func zstdRepeat(t *testing.T, path string, block []byte, n int, tail string) int64 {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w, err := zstd.NewWriter(f, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := w.Write(block); err != nil {
			t.Fatal(err)
		}
	}
	w.Write([]byte(tail))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Size()
}

// archivesInProgress counts followed archives that still have something to
// read, and says which one has a reader open.
func archivesInProgress(tl *Tailer) (waiting int, open string) {
	tl.mu.Lock()
	defer tl.mu.Unlock()
	for _, tr := range tl.files {
		if tr.more {
			waiting++
		}
	}
	if tl.arch != nil {
		open = tl.arch.path
	}
	return waiting, open
}

// Small files that expand enormously: six archives of a few kilobytes, each
// 24 MiB of one repeated byte with a single record at the end, under a
// budget of 1 MiB. No poll may expand more than the budget (plus one read
// buffer), one archive is open at a time, the others wait unread, and in
// the end every record arrives exactly once.
func TestTailArchiveBombsStayWithinTheBudget(t *testing.T) {
	e := newEnv(t)
	const budget = 1 << 20
	const files, perFileMiB = 6, 24
	e.opts.MaxPollBytes = budget
	e.opts.MaxLine = 64 << 10
	block := bytes.Repeat([]byte{'A'}, 1<<20)
	var onDisk int64
	for i := 0; i < files; i++ {
		tail := "\n" + fmt.Sprintf(`{"timestamp":"2026-11-01T10:00:00.000Z","type":"event_msg","payload":{"type":"user_message","message":"after-bomb-%d"}}`, i) + "\n"
		onDisk += zstdRepeat(t, archivePath(e, fmt.Sprintf("bomb%d", i)), block, perFileMiB, tail)
	}
	if onDisk > budget/4 {
		t.Fatalf("bombs take %d bytes on disk", onDisk)
	}
	tl := e.tailer()
	defer tl.Close()
	seen := map[string]int{}
	var total int64
	polls := 0
	for ; polls < 1000; polls++ {
		var before int64
		_, was := archivesInProgress(tl)
		if was != "" {
			before = tl.arch.sc.read
		}
		start := time.Now()
		evs, probs := mustPoll(t, tl)
		if d := time.Since(start); d > 20*time.Second {
			t.Fatalf("poll %d took %s", polls, d)
		}
		if len(probs) != 0 {
			t.Fatalf("poll %d: problems %+v", polls, probs)
		}
		for _, p := range prompts(evs) {
			seen[p]++
		}
		waiting, open := archivesInProgress(tl)
		// What this poll expanded: the growth of the reader that stayed
		// open, or all of a reader opened in it. A poll that finished one
		// archive and began the next is bounded by the budget all the
		// same, so its sum is not needed for the bound on a single reader.
		if open != "" {
			read := tl.arch.sc.read
			if open == was {
				read -= before
			}
			if read > budget+readChunk {
				t.Fatalf("poll %d expanded %d bytes of %s with a budget of %d", polls, read, filepath.Base(open), budget)
			}
			total += read
		}
		if polls == 0 {
			if open == "" || waiting != files {
				t.Fatalf("after the first poll: open=%q, %d of %d archives waiting", open, waiting, files)
			}
			tl.mu.Lock()
			for path, tr := range tl.files {
				if path != open && (tr.cp.Offset != 0 || tr.lastRead != 0) {
					t.Errorf("%s was read in the first poll although another archive used up the budget", filepath.Base(path))
				}
			}
			tl.mu.Unlock()
		}
		if waiting == 0 {
			break
		}
	}
	if min := files * perFileMiB * (1 << 20) / (budget + readChunk); polls < min {
		t.Errorf("%d MiB expanded in %d polls of %d bytes", files*perFileMiB, polls, budget)
	}
	for i := 0; i < files; i++ {
		if p := fmt.Sprintf("after-bomb-%d", i); seen[p] != 1 {
			t.Errorf("record %q seen %d times", p, seen[p])
		}
	}
	if _, open := archivesInProgress(tl); open != "" {
		t.Errorf("a reader is still open on %s", open)
	}
	for i := 0; i < files; i++ {
		if st, _ := tl.State(archivePath(e, fmt.Sprintf("bomb%d", i))); st.Oversize != 1 {
			t.Errorf("bomb %d: oversize = %d, want the one giant line", i, st.Oversize)
		}
	}
	if evs, probs := mustPoll(t, tl); len(evs) != 0 || len(probs) != 0 {
		t.Errorf("read archives were looked at again: %d events, %+v", len(evs), probs)
	}
}

// An archive that expands past the bound on one archive is given up: what
// was read stands, the rest is not read, and that is reported once.
func TestTailArchiveOverTheBoundIsAbandonedAndReported(t *testing.T) {
	e := newEnv(t)
	const bound, lineLen = 64 << 10, 1 << 10
	e.opts.maxArchive = bound
	e.opts.MaxPollBytes = 24 << 10
	text, want := paddedRollout("sess-big", 200, lineLen) // about 200 KiB
	path := archivePath(e, "big")
	writeFile(t, path, string(zstdBytes(t, text)))
	small, wantSmall := paddedRollout("sess-small", 5, lineLen)
	writeFile(t, archivePath(e, "small"), string(zstdBytes(t, small)))

	tl := e.tailer()
	defer tl.Close()
	seen := map[string]int{}
	var notes []Problem
	for polls := 0; polls < 50; polls++ {
		evs, probs := mustPoll(t, tl)
		for _, p := range prompts(evs) {
			seen[p]++
		}
		notes = append(notes, probs...)
		if waiting, _ := archivesInProgress(tl); waiting == 0 && polls > 0 {
			break
		}
	}
	if len(notes) != 1 || notes[0].Kind != ProblemArchiveAbandoned || notes[0].Path != path {
		t.Fatalf("problems = %+v, want one %s for %s", notes, ProblemArchiveAbandoned, path)
	}
	if !strings.Contains(notes[0].Detail, fmt.Sprint(bound)) || notes[0].SessionID != "sess-big" {
		t.Errorf("problem = %+v", notes[0])
	}
	got := 0
	for i, w := range want {
		switch seen[w] {
		case 1:
			got++
			if i > bound/lineLen {
				t.Errorf("prompt %d lies past the bound and was read", i)
			}
		case 0:
			if i < bound/lineLen-2 {
				t.Errorf("prompt %d lies before the bound and was not read", i)
			}
		default:
			t.Errorf("prompt %q seen %d times", w, seen[w])
		}
	}
	if got == 0 {
		t.Error("nothing of the archive was read before it was given up")
	}
	// The archive behind it is not held up.
	for _, w := range wantSmall {
		if seen[w] != 1 {
			t.Errorf("prompt %q of the other archive seen %d times", w, seen[w])
		}
	}
	if _, open := archivesInProgress(tl); open != "" {
		t.Errorf("a reader is still open on %s", open)
	}
	// Given up for good: not read again, not reported again.
	for i := 0; i < 3; i++ {
		if evs, probs := mustPoll(t, tl); len(evs) != 0 || len(probs) != 0 {
			t.Fatalf("abandoned archive looked at again: %d events, %+v", len(evs), probs)
		}
	}
	// Also after a restart.
	tl2 := e.tailer()
	defer tl2.Close()
	if evs, probs := mustPoll(t, tl2); len(evs) != 0 || len(probs) != 0 {
		t.Fatalf("after restart: %d events, %+v", len(evs), probs)
	}
}

// A restart, or a Tailer dropped and replaced, in the middle of an archive:
// the next one continues at the checkpoint, with the parser state of the
// checkpoint, and no record is lost or repeated.
func TestTailArchiveResumesAtItsCheckpoint(t *testing.T) {
	e := newEnv(t)
	const budget, lineLen = 8 << 10, 1 << 10
	e.opts.MaxPollBytes = budget
	text, want := paddedRollout("sess-r", 100, lineLen)
	path := archivePath(e, "r")
	writeFile(t, path, string(zstdBytes(t, text)))

	seen := map[string]int{}
	sessions := map[string]bool{}
	tl := e.tailer()
	restarts := 0
	for polls := 0; polls < 400; polls++ {
		evs, probs := mustPoll(t, tl)
		if len(probs) != 0 {
			t.Fatalf("poll %d: %+v", polls, probs)
		}
		read := int(tl.TakeStats()[FormatCodex].Lines) * lineLen
		if read > budget+2*lineLen {
			t.Fatalf("poll %d read %d bytes of lines with a budget of %d", polls, read, budget)
		}
		for _, ev := range evs {
			sessions[ev.Session.ID] = true
		}
		for _, p := range prompts(evs) {
			seen[p]++
		}
		waiting, open := archivesInProgress(tl)
		if waiting == 0 {
			break
		}
		if polls%3 == 2 {
			// Every third poll the Tailer is replaced; alternately it is
			// closed first or simply dropped with its reader open.
			if restarts%2 == 0 {
				tl.Close()
				if _, still := archivesInProgress(tl); still != "" {
					t.Fatal("Close left the archive open")
				}
			} else if open == "" {
				t.Fatal("no reader open in the middle of the archive")
			}
			cp := tl.Checkpoints()[path]
			if cp.Offset <= 0 {
				t.Fatalf("checkpoint in the middle of the archive = %+v", cp)
			}
			old := tl
			tl = e.tailer()
			restarts++
			defer old.Close()
		}
	}
	defer tl.Close()
	if restarts < 3 {
		t.Fatalf("only %d restarts happened", restarts)
	}
	for _, w := range want {
		if seen[w] != 1 {
			t.Fatalf("prompt %q seen %d times across %d restarts", w, seen[w], restarts)
		}
	}
	// The session id comes from the first record only: later records
	// carry it because the state came back with the checkpoint.
	if len(sessions) != 1 || !sessions["sess-r"] {
		t.Errorf("sessions = %v", sessions)
	}
}

// The archive changes, or goes away, while it is being read.
func TestTailArchiveReplacedOrRemovedMidRead(t *testing.T) {
	e := newEnv(t)
	const lineLen = 1 << 10
	e.opts.MaxPollBytes = 8 << 10
	first, _ := paddedRollout("sess-old", 60, lineLen)
	path := archivePath(e, "x")
	writeFile(t, path, string(zstdBytes(t, first)))
	tl := e.tailer()
	defer tl.Close()
	evs, _ := mustPoll(t, tl)
	if _, open := archivesInProgress(tl); open != path || len(prompts(evs)) == 0 {
		t.Fatalf("first poll: open=%q events=%d", open, len(evs))
	}

	// Replaced by another session's archive: that one is read from its
	// first record, whole and once.
	second, want := paddedRollout("sess-new", 70, lineLen)
	e.advance(time.Minute)
	tmp := path + ".tmp"
	writeFile(t, tmp, string(zstdBytes(t, second)))
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for polls := 0; polls < 100; polls++ {
		evs, _ := mustPoll(t, tl)
		for _, ev := range evs {
			if ev.Session.ID != "sess-new" {
				t.Fatalf("event of session %q after the replacement", ev.Session.ID)
			}
		}
		for _, p := range prompts(evs) {
			seen[p]++
		}
		if waiting, _ := archivesInProgress(tl); waiting == 0 {
			break
		}
	}
	for _, w := range want {
		if seen[w] != 1 {
			t.Fatalf("prompt %q seen %d times", w, seen[w])
		}
	}

	// Removed in the middle: the reader is let go, nothing is invented.
	third, _ := paddedRollout("sess-gone", 60, lineLen)
	gone := archivePath(e, "y")
	writeFile(t, gone, string(zstdBytes(t, third)))
	mustPoll(t, tl)
	if _, open := archivesInProgress(tl); open != gone {
		t.Fatalf("open = %q, want the new archive", open)
	}
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	evs, _ = mustPoll(t, tl)
	if _, open := archivesInProgress(tl); open != "" || len(evs) != 0 {
		t.Fatalf("after removal: open=%q events=%d", open, len(evs))
	}
	if _, ok := tl.Checkpoints()[gone]; ok {
		t.Error("removed archive is still followed")
	}
}
