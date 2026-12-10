package daemon

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// A poll of the hook spools takes at most spoolPollBytes of lines (and the
// line that reaches it): the daemon holds a poll's records until the
// pipeline has taken them, and an account can fill its spool with lines of
// up to 1 MiB. The rest waits in the spool, is counted as
// spool.byte_limited, and comes with the next polls, once each.
func TestSpoolPollIsBoundedInBytes(t *testing.T) {
	f := newFixture(t)
	d, out := f.unitDaemon()
	w, err := spool.OpenWriter(f.spoolDir())
	if err != nil {
		t.Fatal(err)
	}
	const n, pad = 24, 512 << 10
	for i := 0; i < n; i++ {
		ev := hookToolPre("big", fmt.Sprintf("toolu_big_%02d", i), filepath.Join(f.user.Home, "repo"), "echo hi")
		ev.Content.ToolInput["pad"] = strings.Repeat("p", pad)
		if err := w.Append(ev); err != nil {
			t.Fatal(err)
		}
	}
	shipped := func() map[string]int {
		got := map[string]int{}
		for _, e := range out.all() {
			if e.Kind == event.KindActivity && e.Tool != nil && strings.HasPrefix(e.Tool.UseID, "toolu_big_") {
				got[e.Tool.UseID]++
			}
		}
		return got
	}
	r := newSpoolRunner(d)
	r.pollOnce(context.Background())
	first := len(shipped())
	if max := spoolPollBytes/pad + 1; first == 0 || first > max {
		t.Errorf("one poll took %d records of %d KiB, want 1 to %d", first, pad>>10, max)
	}
	if got := d.board.get("spool.byte_limited"); got != 1 {
		t.Errorf("spool.byte_limited = %d after the first poll, want 1", got)
	}
	for i := 0; i < 5; i++ {
		r.pollOnce(context.Background())
	}
	d.pipe.Close()
	got := shipped()
	if len(got) != n {
		t.Errorf("%d of %d records shipped", len(got), n)
	}
	for id, c := range got {
		if c != 1 {
			t.Errorf("%s shipped %d times", id, c)
		}
	}
	if got := d.board.get("spool.other"); got != 0 {
		t.Errorf("spool.other = %d: the bound's problem is not a known kind", got)
	}
}

func TestSafeKindByteLimited(t *testing.T) {
	if safeKind("byte_limited") != "byte_limited" {
		t.Error("byte_limited is counted as other")
	}
}
