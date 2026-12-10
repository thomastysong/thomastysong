package spool

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Lines written without the spool's lock are in a file of their own that
// sorts after the stream's file. A call recorded that way while the lock
// was held must still reach the rules before the calls that came after
// it, when the reader gets both in one poll (a daemon that was stopped, or
// a lock released between two polls). Lines of each file keep their order.
func TestUnlockedLinesReadInTimeOrder(t *testing.T) {
	t0 := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	at := func(cmd string, sec int) *event.Event {
		e := activity(cmd)
		e.TS = event.At(t0.Add(time.Duration(sec) * time.Second))
		return e
	}
	type line struct {
		e      *event.Event
		locked bool
	}
	for _, c := range []struct {
		name  string
		lines []line
		want  string
	}{
		{"a call written without the lock between two with it",
			[]line{{at("one", 1), true}, {at("two", 2), false}, {at("three", 3), true}}, "one,two,three"},
		{"several without the lock, across the locked ones",
			[]line{{at("one", 1), false}, {at("two", 2), true}, {at("three", 3), false}, {at("four", 4), true}}, "one,two,three,four"},
		{"none without the lock: file order, even out of time order",
			[]line{{at("late", 5), true}, {at("early", 1), true}}, "late,early"},
		{"only without the lock: file order",
			[]line{{at("late", 5), false}, {at("early", 1), false}}, "late,early"},
		{"same time: the locked line first",
			[]line{{at("unlocked", 1), false}, {at("locked", 1), true}}, "locked,unlocked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := privateDir(t)
			w, err := OpenWriter(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range c.lines {
				if l.locked {
					err = w.Append(l.e)
				} else {
					unlock, lerr := lockDir(dir) // another holder of the lock
					if lerr != nil {
						t.Fatal(lerr)
					}
					err = w.AppendBy(l.e, time.Now().Add(-time.Second))
					unlock()
					if l.e.Seq != 0 {
						t.Fatalf("%s: written with the lock", l.e.Target.Command)
					}
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }})
			evs, probs, err := r.Poll(context.Background())
			if err != nil || len(probs) != 0 {
				t.Fatalf("poll: %v %v", err, probs)
			}
			var got []string
			for _, e := range evs {
				got = append(got, e.Target.Command)
			}
			if strings.Join(got, ",") != c.want {
				t.Fatalf("read %v, want %s", got, c.want)
			}
		})
	}
}
