package discovery

import (
	"sort"
	"strconv"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Evidence classes recorded in Asset.Evidence. They fall into independent
// channels; Confidence "high" needs two channels, as the event contract
// asks ("two independent classes").
const (
	evPackage   = "package:" // + manager: npm, pipx, uv, brew, cask ...
	evBundleID  = "bundle_id"
	evDesktopID = "desktop_id"
	evRegistry  = "registry"
	evExtension = "extension_id"
	evJetBrains = "jetbrains_id"
	evPath      = "path"      // a catalogued install path exists
	evBinary    = "binary"    // the product's executable is in a well-known bin directory
	evStateDir  = "state_dir" // the product's state directory exists
	evProcess   = "process"   // a running process matched the product
)

func channelOf(class string) string {
	switch {
	case strings.HasPrefix(class, evPackage), class == evBundleID, class == evDesktopID,
		class == evRegistry, class == evExtension, class == evJetBrains:
		return "installer"
	case class == evPath, class == evBinary:
		return "filesystem"
	case class == evStateDir:
		return "state"
	case class == evProcess:
		return "runtime"
	}
	return class
}

// Path and version preference: the most specific source wins.
const (
	rankState   = 1
	rankBinary  = 2
	rankInstall = 3
	rankPackage = 4

	vrankLayout   = 1 // a version-shaped directory name in an install layout
	vrankCellar   = 2
	vrankManifest = 3 // package.json, Info.plist, registry, dist-info
)

// evidence accumulates what was seen of one product for one owner.
type evidence struct {
	classes  map[string]bool
	weak     map[string]bool // classes that do not identify on their own
	path     string
	pathRank int
	version  string
	verRank  int
	// verAt is the place version was read from when it was read from an
	// npm package, "" otherwise.
	verAt string
	// notRunBy, on merged evidence, is the name of the command that does
	// not run the package version is from (scanner.notRunBy).
	notRunBy string
	pids     []int
	// sites are the places the product was found installed at, each with
	// the release read there. version above is the best single answer for
	// the inventory; a caller that must know every release (Installations)
	// reads these.
	sites    []site
	sitesCut bool
	// leads are where the links among the commands found lead, as written:
	// a place one of them lies in is run by that command.
	leads []string
}

// site is one place a product is installed at.
type site struct {
	// path is the package directory, version directory or binary.
	path string
	// via is the link in a bin directory that led to path, if one did.
	via string
	// version is the release read there, "" when the place does not tell.
	version string
	// run is set when a command the search found leads to the place, or is
	// the place itself.
	run bool
	// orphan is set for an npm package whose own command (the link npm made
	// for it) leads somewhere else: that command does not run it. cmd is
	// that command's name.
	orphan bool
	cmd    string
	// aside is set for a place seen only through the command of such a
	// package, outside the layouts the search reads.
	aside bool
}

// maxSites bounds the places kept per owner and product: a home can hold
// any number of planted ones.
const maxSites = 32

// addSite records a place once; a second sighting of the same place fills
// in what the first did not know.
func (e *evidence) addSite(path, via, version string) {
	e.putSite(path, via, version, false, false)
}

// addRunSite is addSite for a place a command leads to, or that is the
// command itself. aside marks a place seen only through the command of an
// orphaned npm package; it stops being aside once it is seen any other way.
func (e *evidence) addRunSite(path, via, version string, aside bool) {
	e.putSite(path, via, version, true, aside)
}

func (e *evidence) putSite(path, via, version string, run, aside bool) {
	if path == "" {
		return
	}
	version = safeVersion(version)
	for i := range e.sites {
		st := &e.sites[i]
		if st.path != path {
			continue
		}
		if st.version == "" {
			st.version = version
		}
		if st.via == "" {
			st.via = via
		}
		st.run = st.run || run
		st.aside = st.aside && aside
		return
	}
	if len(e.sites) >= maxSites {
		e.sitesCut = true
		return
	}
	e.sites = append(e.sites, site{path: path, via: via, version: version, run: run, aside: aside})
}

// orphanSite marks the npm package recorded at path as one its own command
// (named cmd) does not run.
func (e *evidence) orphanSite(path, cmd string) {
	for i := range e.sites {
		if e.sites[i].path == path {
			e.sites[i].orphan, e.sites[i].cmd = true, cmd
		}
	}
}

// addLead records where a command that is a link leads.
func (e *evidence) addLead(target string) {
	if target == "" || len(e.leads) >= maxSites {
		return
	}
	for _, l := range e.leads {
		if l == target {
			return
		}
	}
	e.leads = append(e.leads, target)
}

// leadsInto reports whether a command found leads into the place at path.
func (e *evidence) leadsInto(path, goos string) bool {
	for _, l := range e.leads {
		if withinLogical(path, l, goos) {
			return true
		}
	}
	return false
}

func (e *evidence) add(class string, weak bool) {
	if e.classes == nil {
		e.classes = map[string]bool{}
		e.weak = map[string]bool{}
	}
	if weak {
		if !e.classes[class] {
			e.weak[class] = true
		}
		e.classes[class] = true
		return
	}
	e.classes[class] = true
	delete(e.weak, class)
}

func (e *evidence) setPath(p string, rank int) {
	if p != "" && rank > e.pathRank {
		e.path, e.pathRank = p, rank
	}
}

func (e *evidence) setVersion(v string, rank int) { e.setVersionAt(v, rank, "") }

// setVersionAt is setVersion for a version read from the npm package at
// path.
func (e *evidence) setVersionAt(v string, rank int, path string) {
	v = safeVersion(v)
	if v != "" && rank > e.verRank {
		e.version, e.verRank, e.verAt = v, rank, path
	}
}

func (e *evidence) empty() bool { return e == nil || len(e.classes) == 0 }

// merge combines machine-wide and per-user evidence.
func mergeEvidence(parts ...*evidence) *evidence {
	out := &evidence{}
	for _, p := range parts {
		if p == nil {
			continue
		}
		for c := range p.classes {
			out.add(c, p.weak[c])
		}
		out.setPath(p.path, p.pathRank)
		if p.verRank > out.verRank {
			out.version, out.verRank = p.version, p.verRank
		}
		out.pids = append(out.pids, p.pids...)
	}
	return out
}

// qualifies decides whether the evidence identifies the product at all. A
// weak class (an ambiguous binary name such as goose or q in a bin
// directory, a state directory several products share) needs a second
// class from another channel.
func (e *evidence) qualifies() bool {
	if e.empty() {
		return false
	}
	weakChannels := map[string]bool{}
	for c := range e.classes {
		if !e.weak[c] {
			return true
		}
		weakChannels[channelOf(c)] = true
	}
	return len(weakChannels) >= 2
}

func (e *evidence) channels() int {
	ch := map[string]bool{}
	for c := range e.classes {
		ch[channelOf(c)] = true
	}
	return len(ch)
}

func (e *evidence) confidence() string {
	n := e.channels()
	switch {
	case n >= 2:
		return "high"
	case e.classes[evStateDir] && len(e.classes) == 1:
		return "low"
	default:
		return "medium"
	}
}

func (e *evidence) list() []string {
	out := make([]string, 0, len(e.classes))
	for c := range e.classes {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// hostKinds are catalogued kinds that are installed on the host (as
// opposed to editor extensions, found in extension directories, and CI
// agents, found in workflow files).
func hostKind(p *catalog.Product) bool {
	switch event.AssetKind(p.Kind) {
	case event.AssetIDEExtension, event.AssetBrowserExtension, event.AssetCIAgent:
		return false
	}
	return true
}

// versionLike reports whether a directory or file name looks like a
// version ("2.1.3", "1.0.0-beta.2", "v0.9").
func versionLike(s string) bool {
	s = strings.TrimPrefix(s, "v")
	if s == "" || s[0] < '0' || s[0] > '9' {
		return false
	}
	return safeVersion(s) != "" && strings.Contains(s, ".")
}

// compareVersions orders dotted versions numerically where it can.
func compareVersions(a, b string) int {
	as := strings.FieldsFunc(a, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == '+' })
	bs := strings.FieldsFunc(b, func(r rune) bool { return r == '.' || r == '-' || r == '_' || r == '+' })
	for i := 0; i < len(as) && i < len(bs); i++ {
		ai, aerr := strconv.Atoi(as[i])
		bi, berr := strconv.Atoi(bs[i])
		if aerr == nil && berr == nil {
			if ai != bi {
				if ai < bi {
					return -1
				}
				return 1
			}
			continue
		}
		if c := strings.Compare(as[i], bs[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// pep503 normalizes a Python distribution name.
func pep503(name string) string {
	var b strings.Builder
	prevSep := false
	for _, c := range strings.ToLower(name) {
		if c == '-' || c == '_' || c == '.' {
			if !prevSep {
				b.WriteByte('-')
			}
			prevSep = true
			continue
		}
		prevSep = false
		b.WriteRune(c)
	}
	return b.String()
}
