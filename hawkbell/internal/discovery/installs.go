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
	// Home is the home the place lies in, "" for a machine-wide one.
	Home string
	// Path is the package directory, version directory or binary, as seen
	// inside Options.HostRoot.
	Path string
	// Version is the release read there. It is "" when the place does not
	// tell: a binary that is a plain file, a link that leads out of the
	// tree it is in, a package whose manifest cannot be read. No program
	// is ever run to ask it.
	Version string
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
	found, cut = appendSites(found, s.sysEv[productID], "")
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
		}()
		var c bool
		found, c = appendSites(found, s.userEv[uc][productID], uc.home)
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
	case led.Denied > 0:
		incomplete = "a location was refused"
	case led.Skipped > 0 || cut:
		incomplete = "a listing was cut short"
	case led.Errors > 0:
		incomplete = "a file could not be read or parsed"
	}
	return found, incomplete, nil
}

// appendSites turns the places recorded for one owner into installations.
// A place without a release is dropped when it is only the link through
// which another, better described place was reached.
func appendSites(out []Installation, e *evidence, home string) ([]Installation, bool) {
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
		out = append(out, Installation{Home: home, Path: safeText(st.path, 1024), Version: st.version})
	}
	return out, e.sitesCut
}
