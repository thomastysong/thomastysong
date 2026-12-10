package sink

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// unshippedOnDisk is the oracle for Stats().Backlog: the bytes of every
// segment in dir past the offset the shipper holds for it. Call it only
// while Run is not running.
func unshippedOnDisk(t *testing.T, s *Shipper, dir string) int64 {
	t.Helper()
	var n int64
	for _, name := range segmentFiles(t, dir) {
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		var off int64
		if c := s.files[name]; c != nil {
			off = c.Offset
		}
		n += fi.Size() - off
	}
	return n
}

// A stop that arrives while a pass is under way ends the sending at once,
// but the backlog the shipper reports afterwards must still be what is on
// disk, not the part of the pass it had reached. Otherwise a shipper
// stopped mid-pass reports an empty backlog with hundreds of events unsent.
func TestShipperBacklogAccurateWhenStoppedMidPass(t *testing.T) {
	cases := []struct {
		name  string
		batch int
		stop  bool // cancel from inside the first delivery
	}{
		// The first batch empties the first segment, so a pass cut short
		// right after it had counted nothing at all.
		{name: "stopped after a whole segment", batch: 500, stop: true},
		// The first batch takes part of the first segment.
		{name: "stopped after part of a segment", batch: 8, stop: true},
		// Neighbour: a pass nobody stops counts every segment.
		{name: "pass not stopped", batch: 8, stop: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			want := fill(t, dir, 60, FormatNative) // 300 events, several segments per stream
			if n := len(segmentFiles(t, dir)); n < 10 {
				t.Fatalf("test needs several segments, got %d", n)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var calls atomic.Int64
			dst := &memSink{fail: func([]*event.Event) error {
				if calls.Add(1) == 1 && tc.stop {
					cancel()
				}
				return nil
			}}
			s := NewShipper(ShipperOptions{Dir: dir, Batch: tc.batch, Interval: time.Hour}, dst)
			s.load()
			s.loaded = true
			if tc.stop {
				if err := s.Run(ctx); err != nil {
					t.Fatalf("Run: %v", err)
				}
			} else if _, err := s.poll(ctx); err != nil {
				t.Fatalf("poll: %v", err)
			}
			st := s.Stats()
			// Exactly one batch per stream went out in the pass; a stop
			// sends nothing after the batch it interrupted.
			wantBatches := uint64(5)
			if tc.stop {
				wantBatches = 1
			}
			if st.Batches != wantBatches || int(st.Shipped) != dst.count() {
				t.Fatalf("stats = %+v, destination has %d events; want %d batches", st, dst.count(), wantBatches)
			}
			onDisk := unshippedOnDisk(t, s, dir)
			if onDisk == 0 || int(st.Shipped) >= len(want) {
				t.Fatalf("test setup: nothing left on disk (%d shipped of %d)", st.Shipped, len(want))
			}
			if st.Backlog != onDisk {
				t.Errorf("Backlog = %d, want the %d bytes still on disk (stats %+v)", st.Backlog, onDisk, st)
			}
		})
	}
}
