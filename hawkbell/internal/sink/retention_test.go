package sink

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The last segment of a stream that has gone silent must leave with its
// age like any other: on a machine whose agents stopped, it is the only
// segment the stream has, and it used to be kept for as long as nothing new
// was written.
func TestAgePruningTakesTheLastSegmentOfASilentStream(t *testing.T) {
	now := time.Date(2026, 11, 11, 10, 30, 0, 0, time.UTC)
	ck := &clock{t: now}
	name := func(stream string, age time.Duration, n int) string { return SegmentName(stream, now.Add(-age), n) }
	const day = 24 * time.Hour
	for _, tc := range []struct {
		what        string
		age, bytes  time.Duration // RetainAge; RetainBytes as a count of bytes
		segs        []string
		gone, stays []string
	}{
		{"one 20-day-old segment per stream and nothing newer", 72 * time.Hour, -1,
			[]string{name("activity", 20*day, 1), name("detection", 20*day, 1), name("summary", 20*day, 3)},
			[]string{name("activity", 20*day, 1), name("detection", 20*day, 1), name("summary", 20*day, 3)}, nil},
		{"an old last segment next to a stream that is still written", 72 * time.Hour, -1,
			[]string{name("activity", 20*day, 1), name("health", 0, 1)},
			[]string{name("activity", 20*day, 1)}, []string{name("health", 0, 1)}},
		{"the segment of the current hour", 72 * time.Hour, -1,
			[]string{name("activity", 0, 1)}, nil, []string{name("activity", 0, 1)}},
		{"a last segment inside the window", 72 * time.Hour, -1,
			[]string{name("activity", 70*time.Hour, 1)}, nil, []string{name("activity", 70*time.Hour, 1)}},
		{"no age limit", -1, -1,
			[]string{name("activity", 400*day, 1)}, nil, []string{name("activity", 400*day, 1)}},
		{"the byte cap still spares the newest segment of a stream, however old", -1, 150,
			[]string{name("activity", 30*day, 1), name("activity", 20*day, 1), name("detection", 25*day, 1)},
			[]string{name("activity", 30*day, 1)}, []string{name("activity", 20*day, 1), name("detection", 25*day, 1)}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := t.TempDir()
			for _, n := range tc.segs {
				writeSegment(t, dir, n, 100)
			}
			s, err := NewFiles(FilesOptions{Dir: dir, RetainAge: tc.age, RetainBytes: int64(tc.bytes), Now: ck.Now})
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err := s.(Pruner).Prune(); err != nil {
				t.Fatal(err)
			}
			for _, n := range tc.gone {
				if exists(dir, n) {
					t.Errorf("%s outlived its retention", n)
				}
			}
			for _, n := range tc.stays {
				if !exists(dir, n) {
					t.Errorf("%s was deleted", n)
				}
			}
		})
	}
}

// The writer that holds the pruned segment open must let go of it (an open
// descriptor keeps a deleted file's content on disk) and start a fresh
// segment at its next line.
func TestWriterLeavesAPrunedSegment(t *testing.T) {
	dir := t.TempDir()
	ck := &clock{t: testTime}
	s, err := NewFiles(FilesOptions{Dir: dir, RetainAge: 72 * time.Hour, RetainBytes: -1, Now: ck.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fs := s.(*filesSink)
	if err := s.Write([]*event.Event{testEvent("old", 40)}); err != nil {
		t.Fatal(err)
	}
	old := SegmentName("activity", testTime, 1)

	// Two hours on, the segment is inside its retention: it stays, but no
	// line can go to it any more, so the descriptor is given back.
	ck.Set(testTime.Add(2 * time.Hour))
	if err := s.(Pruner).Prune(); err != nil {
		t.Fatal(err)
	}
	if !exists(dir, old) {
		t.Fatal("a two-hour-old segment was deleted")
	}
	if n := len(fs.open); n != 0 {
		t.Errorf("%d descriptors still open on a segment whose hour is over", n)
	}

	// Twenty days of silence.
	later := testTime.Add(20 * 24 * time.Hour)
	ck.Set(later)
	if err := s.(Pruner).Prune(); err != nil {
		t.Fatal(err)
	}
	if exists(dir, old) {
		t.Fatalf("%s is still there after 20 days with a 72 h limit", old)
	}
	if err := s.Write([]*event.Event{testEvent("new", 40)}); err != nil {
		t.Fatal(err)
	}
	fresh := SegmentName("activity", later, 1)
	raw, err := os.ReadFile(filepath.Join(dir, fresh))
	if err != nil {
		t.Fatalf("the next line did not open a fresh segment: %v", err)
	}
	if !strings.Contains(string(raw), `"id":"new"`) || strings.Contains(string(raw), `"id":"old"`) {
		t.Errorf("fresh segment holds %q", raw)
	}
	if names := segmentFiles(t, dir); len(names) != 1 {
		t.Errorf("segments after the write: %v", names)
	}
}
