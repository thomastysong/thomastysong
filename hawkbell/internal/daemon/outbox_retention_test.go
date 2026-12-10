package daemon

import (
	"testing"
	"time"
)

// The last outbox segment of a stream that has gone silent leaves with its
// age, under the same rule as every other segment: only once every reader
// of its stream has read it, or when nobody reads that stream. It used to
// be kept for as long as nothing newer was written.
func TestOutboxAgeTakesTheLastSegmentOfASilentStream(t *testing.T) {
	const week = 7 * 24 * time.Hour
	type seg struct {
		stream   string
		hoursAgo int
		read     string // "all", "half", "none": how far the consumer has read it
	}
	for _, tc := range []struct {
		what       string
		consumer   bool // a consumer that reads every stream
		maxAge     time.Duration
		maxBytes   int64
		segs       []seg
		gone       []int // indexes into segs
		unreadOld  int
		removedAge int
	}{
		{"no consumer: 20-day-old last segments of three streams", false, week, 0,
			[]seg{{"detection", 480, ""}, {"summary", 480, ""}, {"health", 480, ""}},
			[]int{0, 1, 2}, 0, 3},
		{"read to the end by the consumer", true, week, 0,
			[]seg{{"detection", 480, "all"}, {"summary", 480, "all"}},
			[]int{0, 1}, 0, 2},
		{"not read yet: age must not take what the shipper still needs", true, week, 0,
			[]seg{{"detection", 480, "none"}, {"summary", 480, "half"}},
			nil, 2, 0},
		{"one read, one not", true, week, 0,
			[]seg{{"detection", 480, "none"}, {"summary", 480, "all"}},
			[]int{1}, 1, 1},
		{"the segment of the current hour stays", false, week, 0,
			[]seg{{"detection", 0, ""}}, nil, 0, 0},
		{"a last segment inside the window stays", false, week, 0,
			[]seg{{"detection", 160, ""}}, nil, 0, 0},
		{"an old last segment goes, the stream next to it is still written", false, week, 0,
			[]seg{{"detection", 480, ""}, {"health", 0, ""}}, []int{0}, 0, 1},
		{"no age limit", false, 0, 0,
			[]seg{{"detection", 4800, ""}}, nil, 0, 0},
		{"the byte cap still spares the newest segment of a stream", true, 0, 1,
			[]seg{{"detection", 480, "all"}, {"summary", 480, "none"}}, nil, 0, 0},
	} {
		t.Run(tc.what, func(t *testing.T) {
			o := newOutboxFixture(t)
			c := &fakeConsumer{name: "s", all: true, files: map[string]readPos{}}
			var names []string
			for _, s := range tc.segs {
				name, size := o.seg(s.stream, s.hoursAgo, 0, 4, 1)
				names = append(names, name)
				switch s.read {
				case "all":
					c.files[name] = readPos{off: size}
				case "half":
					c.files[name] = readPos{off: size / 2}
				}
			}
			var cs []consumer
			if tc.consumer {
				cs = append(cs, c)
			}
			res := o.pruner(tc.maxAge, tc.maxBytes, cs...).prune(o.now)
			gone := map[int]bool{}
			for _, i := range tc.gone {
				gone[i] = true
			}
			for i, n := range names {
				if gone[i] && o.exists(n) {
					t.Errorf("%s outlived retention.outbox", n)
				}
				if !gone[i] && !o.exists(n) {
					t.Errorf("%s was removed", n)
				}
			}
			if res.removedAge != tc.removedAge || res.unreadOld != tc.unreadOld {
				t.Errorf("removedAge %d (want %d), unreadOld %d (want %d)", res.removedAge, tc.removedAge, res.unreadOld, tc.unreadOld)
			}
			if res.unread.events != 0 || res.unread.bytes != 0 {
				t.Errorf("age pruning reported unread data as dropped: %+v", res.unread)
			}
		})
	}
}
