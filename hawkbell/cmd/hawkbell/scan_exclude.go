package main

import (
	"path/filepath"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/engine"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/gitremote"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// maxScanRepoLookups bounds the repositories one scan looks up for
// privacy.exclude.repos; a record past it is not marked (as the daemon,
// which gives up on a record it cannot answer for).
const maxScanRepoLookups = 4096

// markExcludedScanRepos puts the excluded repository on the project-scoped
// records of a scan (a project's MCP servers, hooks, settings and their
// posture checks) whose project lies in a repository privacy.exclude.repos
// names, so that the pipeline drops them as it drops the daemon's. The
// remote is read from the repository's own files (package gitremote): by
// the account itself following links as git does, or, run with privilege,
// only through files the record's account owns, never through a link. It
// is skipped for another root (--host-root), as in the daemon: paths there
// are not this machine's.
func markExcludedScanRepos(cfg *config.Config, evs []*event.Event) {
	if cfg == nil || cfg.HostRoot != "" || len(cfg.Privacy.Exclude.Repos) == 0 {
		return
	}
	pol, err := engine.PolicyFromConfig(cfg)
	if err != nil || pol == nil {
		return
	}
	privileged := platform.IsPrivileged()
	self := platform.CurrentUser().UID
	type key struct{ path, owner string }
	seen := map[key]gitremote.Repo{}
	for _, ev := range evs {
		dir := projectPathOf(ev)
		if dir == "" || (ev.Repo != nil && ev.Repo.Remote != "") {
			continue
		}
		o := gitremote.Options{Owner: self, Follow: !privileged}
		if privileged {
			if ev.User == nil || ev.User.ID == "" {
				continue
			}
			o.Owner = ev.User.ID
		}
		k := key{dir, o.Owner}
		repo, ok := seen[k]
		if !ok {
			if len(seen) >= maxScanRepoLookups {
				continue
			}
			repo, _ = gitremote.Lookup(dir, o)
			seen[k] = repo
		}
		if remote := pol.ExcludedRemote(repo.Remotes); remote != "" {
			r := event.Repo{}
			if ev.Repo != nil {
				r = *ev.Repo
			}
			r.Root, r.Remote = repo.Root, remote
			ev.Repo = &r
		}
	}
}

// projectPathOf is the path a project-scoped asset or check is about.
func projectPathOf(ev *event.Event) string {
	p := ""
	switch {
	case ev == nil:
	case ev.Asset != nil && ev.Asset.Scope == event.ScopeProject:
		p = ev.Asset.Path
	case ev.Check != nil && ev.Check.Scope == event.ScopeProject:
		p = ev.Check.Subject
	}
	if p == "" || len(p) > 4096 || !filepath.IsAbs(p) {
		return ""
	}
	return p
}
