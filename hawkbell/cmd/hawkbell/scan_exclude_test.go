package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/engine"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

func repoAt(t *testing.T, dir, url string) {
	t.Helper()
	writeTestFile(t, filepath.Join(dir, ".git", "config"),
		"[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = "+url+"\n", 0o644)
}

// The one-shot scan drops the project records of a repository
// privacy.exclude.repos names, as the daemon's scans do; records of other
// projects, machine-wide records and a scan of another root are left alone.
func TestScanMarksExcludedRepos(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(base, "secret")
	open := filepath.Join(base, "open")
	plain := filepath.Join(base, "plain")
	repoAt(t, secret, "git@github.com:alice/taxes.git")
	repoAt(t, open, "https://github.com/corp/app.git")
	if err := os.MkdirAll(plain, 0o755); err != nil {
		t.Fatal(err)
	}
	me := platform.CurrentUser()
	user := &event.User{Name: me.Name, ID: me.UID}
	project := func(path string) *event.Event {
		e := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
		e.User = user
		e.Asset = &event.Asset{Name: "srv", Scope: event.ScopeProject, Path: path}
		return e
	}
	check := func(subject string) *event.Event {
		e := event.New(event.KindPosture, event.TypePostureCheck, event.SourceScan)
		e.User = user
		e.Check = &event.Check{ID: "c", Scope: event.ScopeProject, Subject: subject}
		return e
	}
	machine := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
	machine.User = user
	machine.Asset = &event.Asset{Name: "srv", Scope: event.ScopeUser, Path: filepath.Join(secret, ".mcp.json")}

	cfg := config.Default(filepath.Join(base, "data"))
	cfg.Privacy.Exclude.Repos = []string{"github.com/alice/*"}
	pol, err := engine.PolicyFromConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	evs := []*event.Event{
		project(filepath.Join(secret, ".mcp.json")),
		check(filepath.Join(secret, "sub")),
		project(filepath.Join(open, ".mcp.json")),
		project(filepath.Join(plain, ".mcp.json")),
		check(open),
		machine,
		project("relative/.mcp.json"),
	}
	markExcludedScanRepos(cfg, evs)
	want := []bool{true, true, false, false, false, false, false}
	for i, e := range evs {
		if got := pol.Excluded(e); got != want[i] {
			t.Errorf("record %d (%+v %+v): excluded %v, want %v (repo %+v)", i, e.Asset, e.Check, got, want[i], e.Repo)
		}
	}
	if r := evs[0].Repo; r == nil || r.Root != secret || r.Remote != "git@github.com:alice/taxes.git" {
		t.Errorf("repo on the excluded record: %+v", r)
	}

	// Another root, or no repository exclusion: nothing is looked up.
	for _, c := range []func(*config.Config){
		func(c *config.Config) { c.HostRoot = base },
		func(c *config.Config) { c.Privacy.Exclude.Repos = nil },
	} {
		cfg := config.Default(filepath.Join(base, "data"))
		cfg.Privacy.Exclude.Repos = []string{"github.com/alice/*"}
		c(cfg)
		e := project(filepath.Join(secret, ".mcp.json"))
		markExcludedScanRepos(cfg, []*event.Event{e})
		if e.Repo != nil {
			t.Errorf("marked with host_root %q repos %v: %+v", cfg.HostRoot, cfg.Privacy.Exclude.Repos, e.Repo)
		}
	}
	markExcludedScanRepos(nil, evs) // no panic
}
