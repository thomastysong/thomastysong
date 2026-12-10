package daemon

import (
	"context"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/engine"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

// The hook excluded a session and noted it; nothing else tells the
// daemon. The agent's telemetry of that session is dropped, within the
// reach of the account whose hook wrote the note.
func TestOTelOfANotedSessionIsDropped(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	_ = d.pipe.Close()
	alice := f.user
	bob := platform.UserHome{Name: "bob", UID: "424242", Home: f.root + "/home/bob"}
	mustMkdir(t, bob.Home, 0o755)
	d.users.set([]platform.UserHome{alice, bob})

	saveNote(t, f.spoolDir(), "claude-code", "s-excl")   // alice excluded it
	saveNote(t, f.spoolDir(), "claude-code", "s-hooked") // and this one
	bobSys, _ := d.layout.spoolDirFor(bob.UID)
	saveNote(t, bobSys, "claude-code", "s-victim") // bob names alice's session
	d.notes = newExclusionNotes(d)
	d.notes.refresh()

	clk := time.Now()
	now := func() time.Time { return clk }
	set, err := rules.Load(map[string][]byte{"test.yaml": []byte(testRulePack)})
	if err != nil {
		t.Fatal(err)
	}
	sinkC := &captureSink{}
	host, src := d.env.host()
	d.pipe, err = engine.New(engine.Options{
		Config: f.cfg, Catalog: d.cat, Rules: set, Outbox: sinkC, Host: host, HostIDSource: src,
		Mode: engine.ModeDaemon, Now: now, Disabled: d.env.disabled,
		ExclusionNoted: d.notes.noted,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.pipe.Close()

	aliceUser := &event.User{Name: alice.Name, ID: alice.UID}
	hookRec := func(sid, use string) *event.Event {
		ev := hookToolPre(sid, use, alice.Home, "make test")
		ev.User = aliceUser
		return ev
	}
	otelRec := func(sid, use string) *event.Event {
		ev := hookToolPre(sid, use, "", "make test")
		ev.Source = event.SourceOTel
		ev.Content = nil
		return ev
	}
	d.pipe.Ingest(
		hookRec("s-victim", "toolu_v1"), // alice's live session
		hookRec("s-hooked", "toolu_h1"), // a hook record of a noted session
		otelRec("s-excl", "toolu_e1"),
		otelRec("s-open", "toolu_o1"),
		otelRec("s-victim", "toolu_v2"),
	)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if !d.pipe.Processed(ctx) {
		t.Fatal("not processed")
	}
	// Records no session claimed wait for one; then they are decided.
	clk = clk.Add(engine.HoldFor + time.Second)
	d.pipe.Tick(clk)

	got := map[string]map[event.Source]bool{}
	for _, ev := range sinkC.all() {
		if ev.Kind != event.KindActivity || ev.Session == nil {
			continue
		}
		if got[ev.Session.ID] == nil {
			got[ev.Session.ID] = map[event.Source]bool{}
		}
		got[ev.Session.ID][ev.Source] = true
	}
	if got["s-excl"][event.SourceOTel] {
		t.Error("telemetry of a session alice's hook excluded was shipped")
	}
	if !got["s-open"][event.SourceOTel] {
		t.Error("telemetry of a session nobody excluded was dropped")
	}
	if !got["s-victim"][event.SourceOTel] {
		t.Error("bob's note dropped telemetry of alice's session")
	}
	if !got["s-hooked"][event.SourceHook] {
		t.Error("a note dropped a hook record")
	}
	st := d.pipe.Stats()
	if st["ingest.excluded"] != 1 {
		t.Errorf("ingest.excluded %d, want 1", st["ingest.excluded"])
	}
	if n := d.board.get("exclude.note_matched"); n != 1 {
		t.Errorf("exclude.note_matched %d, want 1", n)
	}
}
