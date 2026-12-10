package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall"
)

// The hook view is built with the installed agent releases, looked up once
// per refresh and passed to the status of every account: a Claude Code file
// that does not suit the installed release must not count as hooked.
func TestRefreshHooksPassesInstalledReleases(t *testing.T) {
	cases := []struct {
		name       string
		found      []discovery.Installation
		incomplete string
		err        error
		want       func(t *testing.T, in hookinstall.Installed)
	}{
		{
			name:  "a release found in the home",
			found: []discovery.Installation{{Home: "/home/alice", Path: "/home/alice/.local/bin/claude", Version: "2.1.400"}},
			want: func(t *testing.T, in hookinstall.Installed) {
				if len(in.Releases) != 1 || in.Releases[0].Version != "2.1.400" || in.Incomplete != "" {
					t.Errorf("Installed = %+v", in)
				}
			},
		},
		{
			name:       "an incomplete search says so",
			incomplete: "deadline reached",
			want: func(t *testing.T, in hookinstall.Installed) {
				if in.Incomplete != "deadline reached" {
					t.Errorf("Installed = %+v", in)
				}
			},
		},
		{
			name: "a failed search is not taken for 'nothing installed'",
			err:  errors.New("boom"),
			want: func(t *testing.T, in hookinstall.Installed) {
				if in.Incomplete == "" {
					t.Errorf("Installed = %+v", in)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			var got []hookinstall.Options
			f.hooks = func(c *catalog.Catalog, o hookinstall.Options) ([]hookinstall.State, error) {
				got = append(got, o)
				return []hookinstall.State{{AgentID: "claude-code", Scope: event.ScopeUser, Status: hookinstall.StatusUser}}, nil
			}
			d, _ := f.unitDaemon()
			defer d.pipe.Close()
			searches := map[string]int{}
			d.env.installations = func(_ context.Context, o discovery.Options, id string) ([]discovery.Installation, string, error) {
				searches[id]++
				if len(o.Users) != 1 || o.Users[0].Home != f.user.Home {
					t.Errorf("searched homes %+v", o.Users)
				}
				if o.Deadline <= 0 {
					t.Error("the search has no deadline")
				}
				return tc.found, tc.incomplete, tc.err
			}
			d.scans.refreshHooks(context.Background())
			if searches["claude-code"] != 1 {
				t.Fatalf("searches = %v, want one for claude-code", searches)
			}
			if len(got) != 1 {
				t.Fatalf("status called %d times", len(got))
			}
			in, ok := got[0].Installed["claude-code"]
			if !ok {
				t.Fatalf("hookinstall.Options.Installed lacks claude-code: %+v", got[0].Installed)
			}
			tc.want(t, in)
			if tc.err != nil && d.board.get("hooks.release_search_errors") != 1 {
				t.Error("a failed search is not counted")
			}
		})
	}
	// An unprivileged daemon says that other homes were not searched.
	f := newFixture(t)
	var got hookinstall.Options
	f.hooks = func(c *catalog.Catalog, o hookinstall.Options) ([]hookinstall.State, error) { got = o; return nil, nil }
	d, _ := f.unitDaemon()
	defer d.pipe.Close()
	d.env.privileged = false
	d.scans.refreshHooks(context.Background())
	if in := got.Installed["claude-code"]; !strings.Contains(in.OtherHomes, "without privilege") {
		t.Errorf("unprivileged: Installed = %+v", in)
	}
}
