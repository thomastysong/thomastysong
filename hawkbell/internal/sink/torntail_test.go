package sink

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A segment that an earlier process left with an unterminated fragment at
// its end (the disk filled up during its last write) must not swallow the
// first line the next process appends: glued to the fragment, both would be
// one unreadable line.
func TestTornTailFromEarlierProcess(t *testing.T) {
	for _, tc := range []struct {
		what     string
		fragment string
		lines    int // on disk afterwards
	}{
		{"half a record", `{"v":1,"id":"torn","ts":"2026-11-11T10:2`, 4},
		{"one byte", `{`, 4},
		{"a fragment that is itself complete JSON", `{"v":1,"id":"whole"}`, 4},
		{"a carriage return is not a line end", "{\"v\":1}\r", 4},
		{"nothing torn: the neighbour that must get no blank line", "", 3},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := t.TempDir()
			ck := &clock{t: testTime}
			s, err := NewFiles(FilesOptions{Dir: dir, Now: ck.Now})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Write([]*event.Event{testEvent("a", 10)}); err != nil {
				t.Fatal(err)
			}
			s.Close()
			path := filepath.Join(dir, SegmentName("activity", testTime, 1))
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
			if err != nil {
				t.Fatal(err)
			}
			f.WriteString(tc.fragment)
			f.Close()

			// A new sink is what a restarted daemon, a hook process or
			// `hawkbell scan` is.
			s2, err := NewFiles(FilesOptions{Dir: dir, Now: ck.Now})
			if err != nil {
				t.Fatal(err)
			}
			if err := s2.Write([]*event.Event{testEvent("b", 10), testEvent("c", 10)}); err != nil {
				t.Fatal(err)
			}
			torn := s2.(interface{ TornTails() uint64 }).TornTails()
			s2.Close()
			raw, _ := os.ReadFile(path)
			if strings.Contains(string(raw), "\n\n") {
				t.Fatalf("blank line written: %q", raw)
			}
			lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
			if len(lines) != tc.lines {
				t.Fatalf("want %d lines, got %d: %q", tc.lines, len(lines), raw)
			}
			for i, id := range []string{"b", "c"} {
				var e event.Event
				line := lines[len(lines)-2+i]
				if json.Unmarshal([]byte(line), &e) != nil || e.ID != id {
					t.Fatalf("record %q of the new process is not a line of its own: %q", id, line)
				}
			}
			want := uint64(0)
			if tc.fragment != "" {
				want = 1
				if lines[1] != strings.TrimRight(tc.fragment, "\n") {
					t.Errorf("the fragment was changed: %q", lines[1])
				}
			}
			if torn != want {
				t.Errorf("TornTails = %d, want %d", torn, want)
			}
		})
	}
}

// Healthy segments, opened again and again and written by several writers
// at once, must never get a blank line from the tail check.
func TestHealthyTailNoBlankLine(t *testing.T) {
	dir := t.TempDir()
	ck := &clock{t: testTime}
	for _, id := range []string{"a", "b", "c"} {
		s, err := NewFiles(FilesOptions{Dir: dir, Now: ck.Now})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Write([]*event.Event{testEvent(id, 10)}); err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
	path := filepath.Join(dir, SegmentName("activity", testTime, 1))
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "\n\n") || strings.Count(string(raw), "\n") != 3 {
		t.Fatalf("want 3 lines and no blank line: %q", raw)
	}

	// Writers that open the segment while others are in the middle of
	// large writes.
	const writers, each = 6, 40
	var wg sync.WaitGroup
	var torn [writers]uint64
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				s, err := NewFiles(FilesOptions{Dir: dir, Now: ck.Now})
				if err != nil {
					t.Error(err)
					return
				}
				if err := s.Write([]*event.Event{testEvent("w", 6000)}); err != nil {
					t.Error(err)
				}
				torn[w] += s.(interface{ TornTails() uint64 }).TornTails()
				s.Close()
			}
		}(w)
	}
	wg.Wait()
	raw, _ = os.ReadFile(path)
	if strings.Contains(string(raw), "\n\n") {
		t.Fatal("a concurrently written segment got a blank line")
	}
	if n := strings.Count(string(raw), "\n"); n != 3+writers*each {
		t.Fatalf("%d lines, want %d", n, 3+writers*each)
	}
	for w, n := range torn {
		if n != 0 {
			t.Errorf("writer %d counted %d torn tails on a healthy segment", w, n)
		}
	}
}
