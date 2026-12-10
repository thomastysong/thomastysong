package discovery

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
)

// Installation is one place a product is installed at.
type Installation struct {
	// Home is the home of the account the place was found for, "" for a
	// machine-wide one. A place found through the account's npm
	// configuration or PATH (Options.SearchPath) is the account's even
	// when it lies outside the home.
	Home string
	// Path is the package directory, version directory or binary, as seen
	// inside Options.HostRoot.
	Path string
	// Version is the release read there. It is "" when the place does not
	// tell: a binary that is a plain file, a link that leads out of the
	// tree it is in, a package whose manifest cannot be read. No program
	// is ever run to ask it.
	Version string
	// AdminOnly is set for a machine-wide place that only the
	// administrator can change: the place and every directory above it
	// are owned by root and writable by nobody else (group-writable only
	// for root's group, or macOS's admin group). A Homebrew or Linuxbrew
	// prefix owned by the account that installed it is machine-wide but
	// not AdminOnly. Where the OS reports no owner (Windows ACLs are not
	// read) a machine-wide place counts as AdminOnly.
	AdminOnly bool
	// Launched is set when a command the search found leads to the place
	// or is the place itself: a link in a bin directory or on the searched
	// PATH, or the link npm made for the package (<prefix>/bin/<name> for
	// a global package, node_modules/.bin/<name> for a local one). A place
	// without one may be left over from an earlier install. An npm package
	// whose own command leads somewhere else is not listed at all: what
	// that command runs is listed instead.
	Launched bool
	// Elsewhere is set for such a command when the place it leads to does
	// not tell its release: it lies outside the layouts the search reads,
	// and was seen only because of the package beside it. Version is then
	// empty.
	Elsewhere bool
}

// Installations finds where one catalog product is installed, machine-wide
// and in the home of each user in Options.Users, and which release each
// place holds. Only install locations are read (bin directories, package
// roots, the catalog's install paths): no settings, no projects.
//
// incomplete is "" when every location could be looked at, and otherwise
// says in a few words why not. A caller that needs to know that no other
// release exists (hook registration does) must not conclude it from a
// partial list. Everything under a home is the user's to write: a version
// there is what the files say, not proof of what runs.
func Installations(ctx context.Context, o Options, productID string) (found []Installation, incomplete string, err error) {
	defer func() {
		if r := recover(); r != nil {
			found, incomplete, err = nil, "", fmt.Errorf("discovery: internal error: %v", safeText(fmt.Sprint(r), 200))
		}
	}()
	o.Projects, o.Prev, o.Processes = false, nil, nil
	s, cancel, err := newScanner(ctx, o)
	if err != nil {
		return nil, "", err
	}
	defer cancel()
	defer s.g.close()
	i, ok := s.byID[productID]
	if !ok {
		return nil, "", errors.New("discovery: product is not in the catalog: " + safeText(productID, 64))
	}
	// Every lookup table is built from the product list, so cutting the
	// list to the one product keeps the search to its locations.
	s.products = []catalog.Product{s.products[i]}
	s.byID = map[string]int{productID: 0}
	s.binNames = nil
	s.indexPackages()
	s.sitesOnly = true

	s.users = s.resolveUsers()
	cut := false
	func() {
		defer s.g.scope("machine-wide install locations", maxEntries, maxHashBytes)()
		s.led.root()
		s.detectSystem()
	}()
	found, cut = appendSites(found, s.sysEv[productID], "", s.goos)
	for i := range found {
		found[i].AdminOnly = s.adminOnly(found[i].Path)
	}
	for _, uc := range s.users {
		if !s.g.alive() {
			break
		}
		func() {
			defer s.g.scope("install locations in "+uc.home, maxEntries, maxHashBytes)()
			s.led.root()
			if !s.g.isDir(loc{root: uc.home, user: true, home: true, uid: uc.u.UID}) {
				s.led.denied()
				s.homeDenied = true
				return
			}
			s.detectUser(uc)
			if len(s.o.Users) == 1 {
				s.scanSearchPath(uc)
			}
		}()
		var c bool
		found, c = appendSites(found, s.userEv[uc][productID], uc.home, s.goos)
		cut = cut || c
	}
	sort.SliceStable(found, func(a, b int) bool {
		if found[a].Home != found[b].Home {
			return found[a].Home < found[b].Home
		}
		return found[a].Path < found[b].Path
	})
	led := s.led.snapshot()
	switch {
	case !s.g.alive() || led.Truncated:
		incomplete = "the search ran out of time"
	case s.homeDenied:
		incomplete = "a home directory could not be read"
	case s.usersPartial != "":
		incomplete = s.usersPartial
	case led.Denied > 0:
		incomplete = "a location was refused"
	case led.Skipped > 0 || cut:
		incomplete = "a listing was cut short"
	case led.Errors > 0:
		incomplete = "a file could not be read or parsed"
	}
	return found, incomplete, nil
}

// SearchedLayouts says in a few words where Installations looks, for a
// person reading why a release was or was not taken into account.
// withPath adds the directories of Options.SearchPath.
func SearchedLayouts(withPath bool) string {
	s := "the machine-wide and per-home bin directories; npm global packages of the system Node.js, Homebrew, Linuxbrew, /opt/*, nvm, fnm, volta, asdf, mise, nodenv, pnpm, yarn and bun, and of npm prefixes set in npmrc files; Homebrew cellars, pipx, uv and the agent's own install directories"
	if withPath {
		s += "; the directories of the caller's PATH"
	}
	return s
}

// adminOnly reports whether a machine-wide place and every directory
// above it (up to the root of the scanned tree) belong to the
// administrator and nobody else can write them. It stops at the first
// that does not, and at 64 levels.
func (s *scanner) adminOnly(p string) bool {
	p = cleanLogical(p)
	// The manifest the release was read from counts as well.
	if m, err := s.g.stat(systemLoc(joinLogical(p, "package.json"))); err == nil && !s.adminMeta(m) {
		return false
	}
	for i := 0; i < 64 && p != ""; i++ {
		m, err := s.g.stat(systemLoc(p))
		if err != nil || !s.adminMeta(m) {
			return false
		}
		up := dirName(p)
		if up == p {
			return true
		}
		p = up
	}
	return false
}

// adminMeta reports whether one file or directory belongs to the
// administrator and nobody else can write it. A link's own mode bits mean
// nothing (always 0777 on Linux): who can replace it is decided by its
// owner and the directory above. Without an owner (Windows) it counts.
func (s *scanner) adminMeta(m fmeta) bool {
	if !m.hasOwner {
		return true
	}
	switch {
	case m.owner != s.adminUID:
		return false
	case m.kind == kindSymlink:
		return true
	case m.perm&0o002 != 0:
		return false
	case m.perm&0o020 != 0 && m.group != "0" && !(s.goos == "darwin" && m.group == "80"):
		return false
	}
	return true
}

// appendSites turns the places recorded for one owner into installations.
// A place without a release is dropped when it is only the link through
// which another, better described place was reached, and an npm package
// is dropped when its own command leads elsewhere and no other command
// found leads to it.
func appendSites(out []Installation, e *evidence, home, goos string) ([]Installation, bool) {
	if e == nil {
		return out, false
	}
	led := map[string]bool{}
	for _, st := range e.sites {
		if st.via != "" {
			led[st.via] = true
		}
	}
	for _, st := range e.sites {
		if st.version == "" && st.via == "" && led[st.path] {
			continue
		}
		run := st.run || st.via != "" || e.leadsInto(st.path, goos)
		if st.orphan && !run {
			continue
		}
		out = append(out, Installation{Home: home, Path: safeText(st.path, 1024), Version: st.version,
			Launched: run, Elsewhere: st.aside && st.version == ""})
	}
	return out, e.sitesCut
}
