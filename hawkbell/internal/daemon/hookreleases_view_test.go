package daemon

import (
	"context"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
)

// The daemon judges hook files against the same view of installed releases
// as hooks install and status: a release only an administrator could have
// placed is marked so, a command found outside the searched layouts is
// marked so, and the layouts searched are named, so the daemon's
// heartbeat and doctor do not disagree with hooks status about one file.
func TestInstalledReleasesMatchHooksStatusView(t *testing.T) {
	f := newFixture(t)
	var got hookinstall.Options
	f.hooks = func(c *catalog.Catalog, o hookinstall.Options) ([]hookinstall.State, error) {
		got = o
		return []hookinstall.State{{AgentID: "claude-code", Scope: event.ScopeUser, Status: hookinstall.StatusUser}}, nil
	}
	d, _ := f.unitDaemon()
	defer d.pipe.Close()
	d.env.installations = func(_ context.Context, o discovery.Options, id string) ([]discovery.Installation, string, error) {
		if len(o.SearchPath) != 0 {
			t.Errorf("the daemon searched a PATH: %v", o.SearchPath)
		}
		return []discovery.Installation{
			{Home: "", Path: "/opt/claude/bin/claude", Version: "2.1.400", AdminOnly: true},
			{Home: f.user.Home, Path: f.user.Home + "/.local/bin/claude", Version: "2.1.300"},
			{Home: f.user.Home, Path: f.user.Home + "/tools/claude", Launched: true, Elsewhere: true},
		}, "", nil
	}
	d.scans.refreshHooks(context.Background())
	in, ok := got.Installed["claude-code"]
	if !ok {
		t.Fatalf("hookinstall.Options.Installed lacks claude-code: %+v", got.Installed)
	}
	if len(in.Releases) != 3 || !in.Releases[0].AdminOnly || in.Releases[1].AdminOnly {
		t.Fatalf("AdminOnly not carried over: %+v", in.Releases)
	}
	// A command of unknown release found outside the searched layouts is
	// named the way hooks status names it.
	if r := in.Releases[2]; !r.Launched || !r.Elsewhere || in.Releases[1].Launched || in.Releases[1].Elsewhere {
		t.Errorf("Launched/Elsewhere not carried over: %+v", in.Releases)
	}
	if want := discovery.SearchedLayouts(false); want == "" || in.Searched != want {
		t.Errorf("Searched = %v, want %v", in.Searched, want)
	}
}
