package transcript

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// geminiDoc is a legacy Gemini CLI session document (one JSON document,
// rewritten whole) of about size bytes.
func geminiDoc(session string, size int) string {
	var b strings.Builder
	fmt.Fprintf(&b, `{"sessionId":%q,"projectHash":"0","startTime":"2026-11-01T08:00:00.000Z","lastUpdated":"2026-11-01T08:00:00.000Z","messages":[`, session)
	pad := strings.Repeat("x", 4000)
	for i := 0; b.Len() < size; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"%s-m%d","timestamp":"2026-11-01T08:00:00.000Z","type":"gemini","content":"%s"}`, session, i, pad)
	}
	b.WriteString("]}")
	return b.String()
}

func geminiDocPath(home, name string) string {
	return filepath.Join(home, ".gemini", "tmp", "proj", "chats", "session-2026-11-01T08-00-"+name+".json")
}

// touch gives a file a new modification time, as `touch` does.
func touch(t *testing.T, e *env, path string) {
	t.Helper()
	e.advance(2 * time.Second)
	if err := os.Chtimes(path, e.now, e.now); err != nil {
		t.Fatal(err)
	}
}

// More asks for the next poll at once only while a file holds content that
// the byte budget kept from being read. A budget spent on reading a whole
// document again, or on an archive that changes under the reader, is no
// backlog: polling again at once would read the same bytes again, as often
// as the file's owner changes its modification time.
func TestMoreOnlyForUnreadContent(t *testing.T) {
	const budget = 256 << 10
	t.Run("document touched before every poll", func(t *testing.T) {
		e := newEnv(t)
		e.opts.MaxPollBytes = budget
		doc := geminiDocPath(e.home, "aaaaaaaa")
		writeFile(t, doc, geminiDoc("s-doc", 4*budget))
		tl := e.tailer()
		mustPoll(t, tl)
		for i := 0; i < 10; i++ {
			touch(t, e, doc)
			mustPoll(t, tl)
			if tl.More() {
				t.Fatalf("poll %d: More after re-reading an unchanged document", i)
			}
		}
	})
	t.Run("two documents touched before every poll", func(t *testing.T) {
		e := newEnv(t)
		e.opts.MaxPollBytes = budget
		a, b := geminiDocPath(e.home, "aaaaaaaa"), geminiDocPath(e.home, "bbbbbbbb")
		writeFile(t, a, geminiDoc("s-a", 2*budget))
		writeFile(t, b, geminiDoc("s-b", 2*budget))
		tl := e.tailer()
		mustPoll(t, tl)
		for i := 0; i < 10; i++ {
			touch(t, e, a)
			touch(t, e, b)
			mustPoll(t, tl)
			if tl.More() {
				t.Fatalf("poll %d: More while two documents only had their times changed", i)
			}
		}
	})
	t.Run("archive touched before every poll", func(t *testing.T) {
		e := newEnv(t)
		e.opts.MaxPollBytes = budget
		e.opts.MaxLine = 64 << 10
		path := archivePath(e, "spin")
		zstdRepeat(t, path, bytes.Repeat([]byte("A"), 1<<20), 8, "\n")
		tl := e.tailer()
		defer tl.Close()
		mustPoll(t, tl)
		if !tl.More() {
			t.Fatal("first poll: the archive was cut short by the budget, yet no More")
		}
		for i := 0; i < 10; i++ {
			touch(t, e, path)
			mustPoll(t, tl)
			if tl.More() {
				t.Fatalf("poll %d: More for an archive that changes under the reader", i)
			}
		}
	})
	t.Run("document and archive touched before every poll", func(t *testing.T) {
		e := newEnv(t)
		e.opts.MaxPollBytes = budget
		e.opts.MaxLine = 64 << 10
		doc := geminiDocPath(e.home, "aaaaaaaa")
		writeFile(t, doc, geminiDoc("s-doc", 4*budget))
		path := archivePath(e, "spin")
		zstdRepeat(t, path, bytes.Repeat([]byte("A"), 1<<20), 8, "\n")
		tl := e.tailer()
		defer tl.Close()
		mustPoll(t, tl)
		more := 0
		for i := 0; i < 20; i++ {
			touch(t, e, doc)
			touch(t, e, path)
			mustPoll(t, tl)
			if tl.More() {
				more++
			}
		}
		if more > 0 {
			t.Fatalf("%d of 20 polls asked for another at once although nothing new could be read", more)
		}
	})
	// The catch-up itself stays: appended lines and an archive larger than
	// the budget are read back to back, every poll making progress.
	t.Run("appended backlog", func(t *testing.T) {
		e := newEnv(t)
		e.opts.MaxPollBytes = 16 << 10
		path := e.claude("s-backlog")
		var ls []string
		// Lines are read in chunks of readChunk, so the backlog must be
		// several chunks long to take several polls.
		const n = 3000
		for i := 0; i < n; i++ {
			ls = append(ls, claudePrompt("s-backlog", i, fmt.Sprintf("backlog-%d %s", i, strings.Repeat("p", 200))))
		}
		writeFile(t, path, lines(ls...))
		tl := e.tailer()
		seen := 0
		polls := 0
		for ; polls < 100; polls++ {
			evs, _ := mustPoll(t, tl)
			got := len(prompts(evs))
			seen += got
			if !tl.More() {
				break
			}
			if got == 0 {
				t.Fatalf("poll %d: More without progress", polls)
			}
		}
		if seen != n || polls < 3 {
			t.Fatalf("%d of %d prompts in %d polls", seen, n, polls)
		}
	})
	t.Run("archive backlog", func(t *testing.T) {
		e := newEnv(t)
		const lineLen = 1 << 10
		e.opts.MaxPollBytes = 16 << 10
		text, want := paddedRollout("sess-big", 100, lineLen)
		writeFile(t, archivePath(e, "big"), string(zstdBytes(t, text)))
		tl := e.tailer()
		defer tl.Close()
		seen := 0
		polls := 0
		for ; polls < 100; polls++ {
			evs, _ := mustPoll(t, tl)
			n := len(prompts(evs))
			seen += n
			if !tl.More() {
				break
			}
			if n == 0 {
				t.Fatalf("poll %d: More without progress", polls)
			}
		}
		if seen != len(want) || polls < 4 {
			t.Fatalf("%d of %d prompts in %d polls", seen, len(want), polls)
		}
	})
}

// twoAccounts gives the env a second home, for a second account.
func twoAccounts(e *env) (victimHome string) {
	victimHome = filepath.Join(filepath.Dir(e.home), "home2")
	e.opts.Roots = func() []Root {
		return append(HomeRoots(e.home, event.User{Name: "mallory"}), HomeRoots(victimHome, event.User{Name: "victim"})...)
	}
	return victimHome
}

// An account that changes its own archive before every poll, while the
// archive is too large for one poll's budget, neither keeps the one
// archive slot nor makes every poll expand the archive again: another
// account's archive is read within a few polls, its live log keeps being
// read, and once the changes stop the changed archive is read in full.
func TestArchiveChangedWhileReadGivesUpItsTurn(t *testing.T) {
	e := newEnv(t)
	vhome := twoAccounts(e)
	e.opts.MaxPollBytes = 1 << 20
	e.opts.MaxLine = 64 << 10
	atk := archivePath(e, "atk")
	zstdRepeat(t, atk, bytes.Repeat([]byte("A"), 1<<20), 8, "\n")
	vtext, vwant := paddedRollout("sess-victim", 5, 256)
	vic := filepath.Join(vhome, ".codex", "archived_sessions", "rollout-2026-11-01T10-00-00-vic.jsonl.zst")
	writeFile(t, vic, string(zstdBytes(t, vtext)))
	live := filepath.Join(vhome, ".claude", "projects", "-work-repo", "s-live.jsonl")
	writeFile(t, live, "")

	tl := e.tailer()
	defer tl.Close()
	seen := map[string]int{}
	victimAt := -1
	const polls = 40
	for i := 0; i < polls; i++ {
		touch(t, e, atk)
		appendFile(t, live, claudePrompt("s-live", i, fmt.Sprintf("live-%d", i))+"\n")
		evs, _ := mustPoll(t, tl)
		for _, p := range prompts(evs) {
			seen[p]++
			if strings.HasPrefix(p, "sess-victim") && victimAt < 0 {
				victimAt = i
			}
		}
	}
	if victimAt < 0 || victimAt > 3 {
		t.Fatalf("the other account's archive was first read at poll %d of %d (-1: never)", victimAt, polls)
	}
	for _, w := range vwant {
		if seen[w] != 1 {
			t.Errorf("prompt %q of the other account's archive seen %d times", w, seen[w])
		}
	}
	for i := 0; i < polls; i++ {
		if p := fmt.Sprintf("live-%d", i); seen[p] != 1 {
			t.Errorf("live prompt %q seen %d times", p, seen[p])
		}
	}

	// The changes stop: the archive is read to its end, not dropped.
	read := false
	for i := 0; i < 20 && !read; i++ {
		e.advance(2 * time.Second)
		mustPoll(t, tl)
		fi, err := os.Stat(atk)
		if err != nil {
			t.Fatal(err)
		}
		cp := tl.Checkpoints()[atk]
		read = cp.Offset == fi.Size() && cp.Size == fi.Size()
	}
	if !read {
		t.Fatalf("the archive was not read once it held still: %+v", tl.Checkpoints()[atk])
	}
	if st, _ := tl.State(atk); st.Oversize != 1 {
		t.Errorf("oversize = %d, want the one giant line", st.Oversize)
	}
}

// The archive slot goes round the accounts: an account with many archives
// that each take several polls has one of them read before another
// account's archive gets its turn, not all of them.
func TestArchiveTurnsGoRoundTheAccounts(t *testing.T) {
	e := newEnv(t)
	vhome := twoAccounts(e)
	e.opts.MaxPollBytes = 1 << 20
	e.opts.MaxLine = 64 << 10
	for i := 0; i < 5; i++ {
		zstdRepeat(t, archivePath(e, fmt.Sprintf("big%d", i)), bytes.Repeat([]byte("A"), 1<<20), 3, "\n")
	}
	vtext, vwant := paddedRollout("sess-victim", 5, 256)
	writeFile(t, filepath.Join(vhome, ".codex", "archived_sessions", "rollout-2026-11-01T10-00-00-vic.jsonl.zst"), string(zstdBytes(t, vtext)))

	tl := e.tailer()
	defer tl.Close()
	seen := map[string]int{}
	victimAt := -1
	for i := 0; i < 40; i++ {
		e.advance(2 * time.Second)
		evs, _ := mustPoll(t, tl)
		for _, p := range prompts(evs) {
			seen[p]++
			if strings.HasPrefix(p, "sess-victim") && victimAt < 0 {
				victimAt = i
			}
		}
	}
	// One 3 MiB archive takes four polls of 1 MiB; the victim's is next.
	if victimAt < 0 || victimAt > 5 {
		t.Fatalf("the other account's archive was first read at poll %d (-1: never)", victimAt)
	}
	for _, w := range vwant {
		if seen[w] != 1 {
			t.Errorf("prompt %q seen %d times", w, seen[w])
		}
	}
	if waiting, open := archivesInProgress(tl); waiting != 0 || open != "" {
		t.Errorf("after 40 polls: %d archives waiting, %q open", waiting, open)
	}
}

// An archive that keeps changing while it is being read is read again from
// its start only a bounded number of times; then it is given up and that is
// said once. It is not read again while it is the same file, however often
// it changes, and a different file in its place is read as usual.
func TestArchiveRestartsAreCapped(t *testing.T) {
	e := newEnv(t)
	const lineLen = 1 << 10
	e.opts.MaxPollBytes = 8 << 10
	text, _ := paddedRollout("sess-flip", 100, lineLen)
	path := archivePath(e, "flip")
	writeFile(t, path, string(zstdBytes(t, text)))
	tl := e.tailer()
	defer tl.Close()

	var notes []Problem
	reads := 0
	for i := 0; i < 60; i++ {
		e.advance(2 * time.Second)
		_, probs := mustPoll(t, tl)
		notes = append(notes, probs...)
		if n := tl.TakeStats()[FormatCodex].Lines; n > 0 {
			reads++
		}
		if _, open := archivesInProgress(tl); open == path {
			// Changed while it is being read.
			touch(t, e, path)
		}
	}
	if len(notes) != 1 || notes[0].Kind != ProblemArchiveAbandoned || notes[0].Path != path || !strings.Contains(notes[0].Detail, "changed") {
		t.Fatalf("problems = %+v, want one %s about the changes", notes, ProblemArchiveAbandoned)
	}
	if reads > 2*maxArchiveRestarts {
		t.Errorf("the archive was read in %d polls; restarts are capped at %d", reads, maxArchiveRestarts)
	}
	// Given up: touches do not bring it back, not even after a restart.
	for round := 0; round < 2; round++ {
		for i := 0; i < 5; i++ {
			touch(t, e, path)
			evs, probs := mustPoll(t, tl)
			if len(evs) != 0 || len(probs) != 0 || tl.More() {
				t.Fatalf("round %d poll %d: given-up archive read again: %d events, %+v", round, i, len(evs), probs)
			}
		}
		tl.Close()
		tl = e.tailer()
	}
	// Another file in its place is read, whole and once.
	second, want := paddedRollout("sess-next", 30, lineLen)
	tmp := path + ".tmp"
	writeFile(t, tmp, string(zstdBytes(t, second)))
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for i := 0; i < 30; i++ {
		e.advance(2 * time.Second)
		evs, _ := mustPoll(t, tl)
		for _, p := range prompts(evs) {
			seen[p]++
		}
	}
	for _, w := range want {
		if seen[w] != 1 {
			t.Fatalf("prompt %q of the replacing archive seen %d times", w, seen[w])
		}
	}
}
