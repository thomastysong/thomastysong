package engine

import (
	"context"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// noteBook is a daemon's answer to ExclusionNoted: which account's hook
// noted which session, and what it was asked.
type noteBook struct {
	notes map[string]map[string]bool // user id -> agent\x00session
	asked []string
}

func (b *noteBook) noted(agentID, sid string, u *event.User) bool {
	k := agentID + "\x00" + sid
	if u == nil {
		b.asked = append(b.asked, "any")
		for _, m := range b.notes {
			if m[k] {
				return true
			}
		}
		return false
	}
	b.asked = append(b.asked, u.ID)
	return b.notes[u.ID][k]
}

// A note reaches only telemetry its writer could have attributed to
// itself: never another account's, and never a hook or session-log record.
func TestExclusionNoteReach(t *testing.T) {
	h := newHarness(t, nil)
	// Live sessions: dev's "mine", and "shared" claimed by dev and eve.
	h.ingest(
		hook(event.TypeSessionStart, "mine"),
		hook(event.TypeSessionStart, "shared"),
		hook(event.TypeSessionStart, "shared", as(userEve)),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !h.p.Processed(ctx) {
		t.Fatal("the session records were not processed")
	}
	dev, eve := userDev, userEve
	// otelRec clears the account its options set: this is the account
	// attribution gave the record.
	took := func(u event.User, ev *event.Event) *event.Event { v := u; ev.User = &v; return ev }
	cases := []struct {
		name  string
		ev    *event.Event
		notes map[string][]string // user id -> sessions its hook noted
		want  bool
		asked string // whose note was asked for
	}{
		{"attributed to dev, dev's note", took(dev, otelRec(event.TypeToolPre, "mine")), map[string][]string{dev.ID: {"mine"}}, true, dev.ID},
		{"attributed to dev, only eve's note", took(dev, otelRec(event.TypeToolPre, "mine")), map[string][]string{eve.ID: {"mine"}}, false, dev.ID},
		{"no account, no live session, eve's note", otelRec(event.TypeToolPre, "gone"), map[string][]string{eve.ID: {"gone"}}, true, "any"},
		{"no account, no live session, no note", otelRec(event.TypeToolPre, "gone"), map[string][]string{eve.ID: {"other"}}, false, "any"},
		{"no account but dev's live session, eve's note", otelRec(event.TypeToolPre, "mine"), map[string][]string{eve.ID: {"mine"}}, false, dev.ID},
		{"no account but dev's live session, dev's note", otelRec(event.TypeToolPre, "mine"), map[string][]string{dev.ID: {"mine"}}, true, dev.ID},
		{"attributed to eve (the record named her session), only dev's note", took(eve, otelRec(event.TypeToolPre, "shared")), map[string][]string{dev.ID: {"shared"}}, false, eve.ID},
		{"no account, two accounts' sessions, both notes", otelRec(event.TypeToolPre, "shared"), map[string][]string{dev.ID: {"shared"}, eve.ID: {"shared"}}, false, ""},
		{"a hook record of a noted session", hook(event.TypeToolPre, "mine"), map[string][]string{dev.ID: {"mine"}}, false, ""},
		{"a session-log record of a noted session", base(event.SourceTranscript, event.TypeToolPre, "mine"), map[string][]string{dev.ID: {"mine"}}, false, ""},
		{"telemetry of the same session id under another agent", took(dev, otelRec(event.TypeToolPre, "mine", agent("gemini-cli"))), map[string][]string{dev.ID: {"mine"}}, false, dev.ID},
		{"telemetry without a session id", took(dev, otelRec(event.TypeToolPre, "")), map[string][]string{dev.ID: {""}}, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := &noteBook{notes: map[string]map[string]bool{}}
			for uid, sids := range c.notes {
				b.notes[uid] = map[string]bool{}
				for _, s := range sids {
					b.notes[uid]["claude-code\x00"+s] = true
				}
			}
			h.p.pmu.Lock()
			got := h.p.notedExcluded(b.noted, c.ev)
			h.p.pmu.Unlock()
			if got != c.want {
				t.Errorf("dropped %v, want %v (asked %v)", got, c.want, b.asked)
			}
			switch {
			case c.asked == "" && len(b.asked) != 0:
				t.Errorf("notes were asked for (%v); this record never depends on them", b.asked)
			case c.asked != "" && (len(b.asked) != 1 || b.asked[0] != c.asked):
				t.Errorf("asked %v, want only %s", b.asked, c.asked)
			}
		})
	}
	h.p.pmu.Lock()
	defer h.p.pmu.Unlock()
	if h.p.notedExcluded(nil, otelRec(event.TypeToolPre, "gone")) {
		t.Error("without the daemon's answer a record was dropped")
	}
}
