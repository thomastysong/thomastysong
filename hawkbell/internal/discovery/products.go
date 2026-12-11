package discovery

import (
	"path"
	"sort"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Package-manager install locations. All of them are read as files only:
// no package manager is ever run.
var (
	systemBinDirs = map[string][]string{
		"linux":  {"/usr/local/bin", "/usr/bin", "/bin", "/opt/homebrew/bin", "/home/linuxbrew/.linuxbrew/bin", "/snap/bin", "/opt/local/bin"},
		"darwin": {"/usr/local/bin", "/opt/homebrew/bin", "/usr/bin", "/opt/local/bin"},
	}
	userBinDirs = map[string][]string{
		"posix": {"~/.local/bin", "~/bin", "~/.cargo/bin", "~/go/bin", "~/.npm-global/bin", "~/.npm-packages/bin",
			"~/.bun/bin", "~/.deno/bin", "~/.volta/bin", "~/.yarn/bin", "~/.local/share/pnpm", "~/Library/pnpm",
			"~/.linuxbrew/bin", "~/.opencode/bin"},
		"windows": {"~/.local/bin", "%LOCALAPPDATA%/Microsoft/WinGet/Links", "~/scoop/shims", "%APPDATA%/npm",
			"~/.cargo/bin", "~/go/bin", "~/.bun/bin", "%LOCALAPPDATA%/pnpm"},
	}
	systemNpmRoots = map[string][]string{
		"posix": {"/usr/local/lib/node_modules", "/opt/homebrew/lib/node_modules", "/usr/lib/node_modules", "/home/linuxbrew/.linuxbrew/lib/node_modules",
			"/opt/*/lib/node_modules"},
		"windows": {"%ProgramFiles%/nodejs/node_modules"},
	}
	userNpmRoots = map[string][]string{
		"posix": {"~/.npm-global/lib/node_modules", "~/.npm-packages/lib/node_modules", "~/.local/lib/node_modules",
			"~/.nvm/versions/node/*/lib/node_modules", "~/.local/share/fnm/node-versions/*/installation/lib/node_modules",
			"~/Library/Application Support/fnm/node-versions/*/installation/lib/node_modules",
			"~/.volta/tools/image/packages/*/lib/node_modules", "~/.bun/install/global/node_modules",
			"~/.local/share/pnpm/global/5/node_modules", "~/Library/pnpm/global/5/node_modules",
			"~/.config/yarn/global/node_modules", "~/node_modules",
			"~/.asdf/installs/nodejs/*/lib/node_modules", "~/.local/share/mise/installs/node/*/lib/node_modules",
			"~/.nodenv/versions/*/lib/node_modules"},
		"windows": {"%APPDATA%/npm/node_modules", "%LOCALAPPDATA%/pnpm/global/5/node_modules", "~/.bun/install/global/node_modules"},
	}
	userPipxVenvs = map[string][]string{
		"posix":   {"~/.local/pipx/venvs", "~/.local/share/pipx/venvs"},
		"windows": {"~/pipx/venvs", "%LOCALAPPDATA%/pipx/pipx/venvs", "~/.local/pipx/venvs"},
	}
	userUVTools = map[string][]string{
		"posix":   {"~/.local/share/uv/tools"},
		"windows": {"%APPDATA%/uv/data/tools"},
	}
	systemCellars  = []string{"/opt/homebrew/Cellar", "/usr/local/Cellar", "/home/linuxbrew/.linuxbrew/Cellar"}
	systemCasks    = []string{"/opt/homebrew/Caskroom", "/usr/local/Caskroom"}
	systemDesktops = []string{"/usr/share/applications", "/usr/local/share/applications",
		"/var/lib/flatpak/exports/share/applications", "/var/lib/snapd/desktop/applications"}
	userDesktops = []string{"~/.local/share/applications", "~/.local/share/flatpak/exports/share/applications"}
)

func forOS(m map[string][]string, goos string) []string {
	if l, ok := m[goos]; ok {
		return l
	}
	if goos != "windows" {
		return m["posix"]
	}
	return nil
}

// indexPackages builds lookups from installed-package names to products.
func (s *scanner) indexPackages() {
	s.brew = map[string][]int{}
	s.shared = map[string]int{}
	for i := range s.products {
		p := &s.products[i]
		for _, pk := range p.Packages {
			mgr, name, ok := strings.Cut(pk, ":")
			if !ok {
				continue
			}
			switch mgr {
			case "brew", "cask":
				k := mgr + ":" + strings.ToLower(lastSegment(name))
				s.brew[k] = append(s.brew[k], i)
			}
		}
		for _, d := range p.StateDirs.For(s.goos) {
			s.shared[d]++
		}
	}
}

func lastSegment(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return name
}

func (s *scanner) ev(uc *userCtx, i int) *evidence {
	id := s.products[i].ID
	if uc == nil {
		e := s.sysEv[id]
		if e == nil {
			e = &evidence{}
			s.sysEv[id] = e
		}
		return e
	}
	m := s.userEv[uc]
	if m == nil {
		m = map[string]*evidence{}
		s.userEv[uc] = m
	}
	e := m[id]
	if e == nil {
		e = &evidence{}
		m[id] = e
	}
	return e
}

func (s *scanner) productByPackage(mgr, name string) (int, bool) {
	p, ok := s.cat.ByPackage(mgr, name)
	if !ok {
		return 0, false
	}
	i, ok := s.byID[p.ID]
	return i, ok && hostKind(&s.products[i])
}

// detectSystem gathers machine-wide install evidence.
func (s *scanner) detectSystem() {
	for _, d := range systemBinDirs[s.goos] {
		s.scanBinDir(d, nil)
	}
	var npmRoots []string
	for _, r := range forOS(systemNpmRoots, s.goos) {
		if e, ok := s.expand(r, nil); ok {
			for _, root := range s.glob(e, nil, "", 64) {
				s.scanNpmRoot(root, nil)
				npmRoots = append(npmRoots, root)
			}
		}
	}
	if s.goos != "windows" {
		s.scanNpmrcPrefixes(append([]string{"/etc/npmrc"}, npmrcFiles(npmRoots)...), nil)
	}
	if s.goos != "windows" {
		for _, c := range systemCellars {
			s.scanCellar(c, "brew", nil)
		}
		for _, c := range systemCasks {
			s.scanCellar(c, "cask", nil)
		}
	}
	switch s.goos {
	case "darwin":
		s.scanApps("/Applications", nil)
	case "linux":
		for _, d := range systemDesktops {
			s.scanDesktopDir(d, nil)
		}
	case "windows":
		s.scanRegistry(nil)
	}
	for i := range s.products {
		p := &s.products[i]
		if !hostKind(p) {
			continue
		}
		for _, ip := range p.InstallPaths.For(s.goos) {
			if isHomePath(ip) {
				continue
			}
			if e, ok := s.expand(ip, nil); ok {
				s.installPath(i, e, ip, nil)
			}
		}
		for _, sd := range p.StateDirs.For(s.goos) {
			if isHomePath(sd) {
				continue
			}
			if e, ok := s.expand(sd, nil); ok && s.g.isDir(systemLoc(e)) {
				ev := s.ev(nil, i)
				ev.add(evStateDir, s.shared[sd] > 1)
				ev.setPath(e, rankState)
			}
		}
	}
}

// detectUser gathers per-user install evidence.
func (s *scanner) detectUser(uc *userCtx) {
	for _, d := range forOS(userBinDirs, s.goos) {
		if e, ok := s.expand(d, uc); ok {
			s.scanBinDir(e, uc)
		}
	}
	var npmRoots []string
	for _, r := range forOS(userNpmRoots, s.goos) {
		e, ok := s.expand(r, uc)
		if !ok {
			continue
		}
		for _, root := range s.glob(e, uc, "", 64) {
			s.scanNpmRoot(root, uc)
			npmRoots = append(npmRoots, root)
		}
	}
	if s.goos != "windows" {
		if e, ok := s.expand("~/.npmrc", uc); ok {
			s.scanNpmrcPrefixes(append([]string{e}, npmrcFiles(npmRoots)...), uc)
		}
	}
	for _, r := range forOS(userPipxVenvs, s.goos) {
		if e, ok := s.expand(r, uc); ok {
			s.scanPipx(e, uc)
		}
	}
	for _, r := range forOS(userUVTools, s.goos) {
		if e, ok := s.expand(r, uc); ok {
			s.scanUVTools(e, uc)
		}
	}
	switch s.goos {
	case "darwin":
		if e, ok := s.expand("~/Applications", uc); ok {
			s.scanApps(e, uc)
		}
	case "linux":
		if e, ok := s.expand("~/.linuxbrew/Cellar", uc); ok {
			s.scanCellar(e, "brew", uc)
		}
		for _, d := range userDesktops {
			if e, ok := s.expand(d, uc); ok {
				s.scanDesktopDir(e, uc)
			}
		}
	case "windows":
		s.scanRegistry(uc)
	}
	for i := range s.products {
		p := &s.products[i]
		if !hostKind(p) {
			continue
		}
		for _, ip := range p.InstallPaths.For(s.goos) {
			if !isHomePath(ip) {
				continue
			}
			if e, ok := s.expand(ip, uc); ok {
				s.installPath(i, e, ip, uc)
			}
		}
		for _, sd := range p.StateDirs.For(s.goos) {
			if !isHomePath(sd) {
				continue
			}
			e, ok := s.expand(sd, uc)
			if !ok {
				continue
			}
			if s.g.isDir(s.locFor(e, uc, "")) {
				ev := s.ev(uc, i)
				ev.add(evStateDir, s.shared[sd] > 1)
				ev.setPath(e, rankState)
			}
		}
	}
}

// installPath records a catalogued install location (possibly a glob such
// as ~/.local/share/claude/versions/*).
func (s *scanner) installPath(i int, expanded, raw string, uc *userCtx) {
	matches := s.glob(expanded, uc, "", 64)
	if len(matches) == 0 {
		return
	}
	ev := s.ev(uc, i)
	ev.add(evPath, false)
	best := matches[0]
	found := ""
	if strings.HasSuffix(raw, "/*") {
		// A version layout: the newest version directory is the install.
		for _, m := range matches {
			if versionLike(baseName(m)) && (!versionLike(baseName(best)) || compareVersions(baseName(m), baseName(best)) > 0) {
				best = m
			}
		}
		if versionLike(baseName(best)) {
			ev.setVersion(baseName(best), vrankLayout)
			found = baseName(best)
		}
	} else if s.sitesOnly && s.g.isDir(s.locFor(best, uc, "")) {
		// An install directory that holds the product as an npm package
		// (Claude Code's former ~/.claude/local) tells its release there,
		// and npm's command for it (node_modules/.bin) whether it is run.
		var pkgDir string
		found, pkgDir = s.npmVersionIn(i, best, uc)
		if pkgDir != "" {
			in, _ := s.npmCommands(i, joinLogical(best, "node_modules"), pkgDir, uc)
			if in {
				ev.addRunSite(best, "", found, false)
			}
		}
	}
	ev.addSite(best, "", found)
	ev.setPath(best, rankInstall)
	if s.goos == "darwin" && strings.HasSuffix(strings.ToLower(best), ".app") {
		if id, ver := s.bundleInfo(best, uc); id != "" {
			if p, ok := s.cat.ByBundleID(id); ok && p.ID == s.products[i].ID {
				ev.add(evBundleID, false)
			}
			ev.setVersion(ver, vrankManifest)
			ev.addSite(best, "", ver)
		}
	}
}

// npmVersionIn reads the release of product i from dir/node_modules, for
// the npm packages the catalog lists for it, with the package directory it
// was read from.
func (s *scanner) npmVersionIn(i int, dir string, uc *userCtx) (version, pkgDir string) {
	for _, pk := range s.products[i].Packages {
		mgr, name, ok := strings.Cut(pk, ":")
		if !ok || mgr != "npm" {
			continue
		}
		pd := joinLogical(joinLogical(dir, "node_modules"), name)
		if v := s.npmVersion(&evidence{}, pd, name, uc); v != "" {
			return v, pd
		}
	}
	return "", ""
}

// binaryNames maps executable basenames to products, built once.
func (s *scanner) binaryNames() map[string][]int {
	if s.binNames != nil {
		return s.binNames
	}
	m := map[string][]int{}
	for i := range s.products {
		p := &s.products[i]
		if !hostKind(p) {
			continue
		}
		for _, b := range p.Binaries {
			m[b] = append(m[b], i)
		}
	}
	s.binNames = m
	return m
}

// maxNpmrcFiles bounds the npm configuration files read per owner.
const maxNpmrcFiles = 16

// npmrcFiles lists the global npm configuration file (<prefix>/etc/npmrc)
// of the npm each global package root belongs to, for a root of the form
// <prefix>/lib/node_modules.
func npmrcFiles(roots []string) []string {
	var out []string
	for _, r := range roots {
		if prefix, ok := strings.CutSuffix(cleanLogical(r), "/lib/node_modules"); ok && prefix != "" {
			out = append(out, joinLogical(prefix, "etc/npmrc"))
		}
	}
	return out
}

// scanNpmrcPrefixes reads the prefix setting of each npm configuration
// file and searches the global package root and bin directory it names
// (<prefix>/lib/node_modules, <prefix>/bin). A prefix from an account's
// file is searched as that account's place (uc), wherever it lies, so a
// directory an account chose never counts as machine-wide. The prefix's
// own configuration is not followed in turn.
func (s *scanner) scanNpmrcPrefixes(files []string, uc *userCtx) {
	home := ""
	if uc != nil {
		home = uc.home
	}
	seen := map[string]bool{}
	for i, f := range dedupe(files) {
		if i >= maxNpmrcFiles || !s.g.alive() {
			return
		}
		l := s.locFor(f, uc, "")
		raw := s.npmrcPrefix(l, ownerFor(l, uc))
		prefix, ok := expandNpmPrefix(raw, home)
		if !ok || seen[prefix] {
			continue
		}
		seen[prefix] = true
		s.scanNpmRoot(joinLogical(prefix, "lib/node_modules"), uc)
		s.scanBinDir(joinLogical(prefix, "bin"), uc)
	}
}

// npmrcPrefix returns the value of the last prefix setting in an npm
// configuration file (npm takes the last), or "". The file is read up to
// 64 KiB.
func (s *scanner) npmrcPrefix(l loc, owner string) string {
	if !s.g.exists(l) {
		return ""
	}
	data, _, err := s.g.readFile(l, owner, 64<<10)
	if err != nil {
		return ""
	}
	prefix := ""
	for _, line := range strings.SplitN(string(data), "\n", 4096) {
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "prefix" {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		prefix = v
	}
	return prefix
}

// expandNpmPrefix turns an npm prefix setting into an absolute path. In an
// account's file (home set) a leading ~ or $HOME stands for the home; any
// other variable leaves the value unknown, as does a relative path.
func expandNpmPrefix(v, home string) (string, bool) {
	if v == "" || len(v) > 1024 {
		return "", false
	}
	if home != "" {
		for _, h := range []string{"${HOME}", "$HOME", "~"} {
			if rest, ok := strings.CutPrefix(v, h); ok && (rest == "" || rest[0] == '/') {
				v = home + rest
				break
			}
		}
	}
	if strings.ContainsAny(v, "$%~") || strings.IndexByte(v, 0) >= 0 || !isAbsLogical(v) {
		return "", false
	}
	return cleanLogical(v), true
}

// maxSearchPath bounds the PATH entries searched.
const maxSearchPath = 64

// scanSearchPath looks for the product in each directory of the account's
// PATH (Options.SearchPath): the agent the account starts by name is the
// one there. Each directory is read as the account's place, and a link in
// one outside the home is followed within the directory's parent
// (/opt/node/bin/claude to /opt/node/lib/node_modules/...), never further.
func (s *scanner) scanSearchPath(uc *userCtx) {
	seen := map[string]bool{}
	for i, d := range s.o.SearchPath {
		if i >= maxSearchPath || !s.g.alive() {
			return
		}
		d = cleanLogical(d)
		if len(d) > 4096 || !isAbsLogical(d) || seen[d] {
			continue
		}
		seen[d] = true
		s.linkTree = ""
		if up := dirName(d); up != "/" && up != "" && !(len(up) == 3 && up[1] == ':') {
			s.linkTree = up
		}
		s.scanBinDir(d, uc)
	}
	s.linkTree = ""
}

// scanBinDir looks up every catalogued binary name in one directory. Names
// are looked up rather than listed: /usr/bin can hold more entries than the
// listing cap, and lookups cost one fstatat each.
func (s *scanner) scanBinDir(dir string, uc *userCtx) {
	if !s.g.isDir(s.locFor(dir, uc, "")) {
		return
	}
	names := s.binaryNames()
	for _, name := range sortedKeys(names) {
		if !s.g.alive() {
			return
		}
		cands := []string{name}
		if s.goos == "windows" {
			cands = []string{name + ".exe", name + ".cmd"}
		}
		for _, c := range cands {
			full := joinLogical(dir, c)
			l := s.locFor(full, uc, "")
			m, err := s.g.stat(l)
			if err != nil || (m.kind != kindRegular && m.kind != kindSymlink) {
				continue
			}
			for _, i := range names[name] {
				s.binaryHit(i, name, full, l, m, uc)
			}
			break
		}
	}
}

func (s *scanner) binaryHit(i int, name, full string, l loc, m fmeta, uc *userCtx) {
	ev := s.ev(uc, i)
	ev.add(evBinary, s.cat.IsAmbiguousName(name))
	ev.setPath(full, rankBinary)
	// Whatever follows, the binary is a place the product runs from; where
	// the link leads to a package or a version directory, that place is
	// recorded instead, with its release.
	where, release := full, ""
	defer func() {
		via := ""
		if where != full {
			via = full
		}
		// A command followed for an orphaned npm package (s.aside) lies
		// outside the layouts searched: unless it told its release, it is
		// recorded as such.
		ev.addRunSite(where, via, release, s.aside && release == "")
	}()
	if m.kind != kindSymlink {
		return
	}
	target, err := s.g.readlink(l)
	if err != nil || target == "" {
		return
	}
	t := cleanLogical(target)
	if !isAbsLogical(t) {
		t = cleanLogical(joinLogical(dirName(full), target))
	}
	ev.addLead(t)
	// A link in a user's bin directory may point anywhere; only targets in
	// the same tree are read (a link into /etc is not a package).
	if uc != nil {
		_, inHome := relLogical(uc.home, t, s.goos)
		inTree := false
		if s.linkTree != "" {
			_, inTree = relLogical(s.linkTree, t, s.goos)
		}
		if !inHome && !inTree {
			return
		}
	}
	if pkg, root := npmPackageOf(t); pkg != "" {
		if j, ok := s.productByPackage("npm", pkg); ok && j == i {
			ev.add(evPackage+"npm", false)
			ev.setPath(joinLogical(root, pkg), rankPackage)
			where = joinLogical(root, pkg)
			release = s.npmVersion(ev, where, pkg, uc)
		}
		return
	}
	// Native installers keep one directory (or file) per version and link
	// the binary to the current one.
	for _, c := range []string{baseName(t), baseName(dirName(t))} {
		if versionLike(c) {
			ev.setVersion(c, vrankLayout)
			ev.setPath(t, rankInstall)
			ev.add(evPath, false)
			where, release = t, c
			break
		}
	}
}

// npmPackageOf extracts "<name>" or "@scope/name" after the last
// node_modules element of a path, with the node_modules directory.
func npmPackageOf(p string) (pkg, root string) {
	i := strings.LastIndex(p, "/node_modules/")
	if i < 0 {
		return "", ""
	}
	root = p[:i+len("/node_modules")]
	rest := strings.Split(p[i+len("/node_modules/"):], "/")
	if len(rest) == 0 || rest[0] == "" {
		return "", ""
	}
	if strings.HasPrefix(rest[0], "@") {
		if len(rest) < 2 || rest[1] == "" {
			return "", ""
		}
		return rest[0] + "/" + rest[1], root
	}
	return rest[0], root
}

// npmVersion reads the release from the package.json of the package in dir
// and returns it ("" when the file is missing, is not this package's or
// holds nothing version-shaped).
func (s *scanner) npmVersion(ev *evidence, dir, pkg string, uc *userCtx) string {
	l := s.locFor(joinLogical(dir, "package.json"), uc, "")
	d := s.doc(l, ownerFor(l, uc), "json")
	if d.err != nil || d.doc == nil {
		return ""
	}
	if getString(d.doc, "name") != pkg {
		return ""
	}
	v := getString(d.doc, "version")
	ev.setVersionAt(v, vrankManifest, dir)
	return safeVersion(v)
}

// npmScopes lists the scopes of catalogued npm packages, so a node_modules
// directory is only descended into scopes that can matter.
func (s *scanner) npmScopes() map[string]bool {
	out := map[string]bool{}
	for i := range s.products {
		for _, pk := range s.products[i].Packages {
			mgr, name, _ := strings.Cut(pk, ":")
			if (mgr == "npm" || mgr == "pnpm" || mgr == "yarn" || mgr == "bun") && strings.HasPrefix(name, "@") {
				if sc, _, ok := strings.Cut(name, "/"); ok {
					out[strings.ToLower(sc)] = true
				}
			}
		}
	}
	return out
}

func (s *scanner) scanNpmRoot(root string, uc *userCtx) {
	ents, err := s.g.readDir(s.locFor(root, uc, ""))
	if err != nil {
		return
	}
	scopes := s.npmScopes()
	var names []string
	for _, e := range ents {
		if e.kind != kindDir {
			continue
		}
		if strings.HasPrefix(e.name, "@") {
			if !scopes[strings.ToLower(e.name)] {
				continue
			}
			sub, err := s.g.readDir(s.locFor(joinLogical(root, e.name), uc, ""))
			if err != nil {
				continue
			}
			for _, x := range sub {
				if x.kind == kindDir {
					names = append(names, e.name+"/"+x.name)
				}
			}
			continue
		}
		names = append(names, e.name)
	}
	for _, n := range names {
		i, ok := s.productByPackage("npm", n)
		if !ok {
			continue
		}
		ev := s.ev(uc, i)
		ev.add(evPackage+"npm", false)
		ev.setPath(joinLogical(root, n), rankPackage)
		ev.addSite(joinLogical(root, n), "", s.npmVersion(ev, joinLogical(root, n), n, uc))
		if s.sitesOnly {
			s.npmRun(ev, i, root, joinLogical(root, n), uc)
		} else if in, out := s.npmCommands(i, root, joinLogical(root, n), uc); !in && len(out) > 0 {
			// The inventory keeps the package (it is on disk, and can be
			// started directly) but marks it: its own command runs
			// something else. That command is not followed here.
			ev.orphanSite(joinLogical(root, n), out[0].name)
		}
	}
}

// npmCommandDir is where npm puts the commands of the packages in the
// node_modules directory root: <prefix>/bin for a global root
// (<prefix>/lib/node_modules), root/.bin for any other. It is "" on
// Windows, where npm writes command files that say nothing unless read.
func (s *scanner) npmCommandDir(root string) string {
	if s.goos == "windows" {
		return ""
	}
	root = cleanLogical(root)
	if prefix, ok := strings.CutSuffix(root, "/lib/node_modules"); ok && prefix != "" {
		return joinLogical(prefix, "bin")
	}
	if baseName(root) != "node_modules" {
		return ""
	}
	return joinLogical(root, ".bin")
}

// npmCmd is a command npm made, as found in its directory.
type npmCmd struct {
	name, full string
	l          loc
	m          fmeta
}

// npmCommands looks at the commands npm made for product i's package at
// dir (in the node_modules directory root). in is set when one of them is
// a link into the package; out lists those that are links leading
// anywhere else. A command that is a plain file or is missing tells
// neither. Only the link itself is read, never what it leads to.
func (s *scanner) npmCommands(i int, root, dir string, uc *userCtx) (in bool, out []npmCmd) {
	bin := s.npmCommandDir(root)
	if bin == "" {
		return false, nil
	}
	for _, name := range s.products[i].Binaries {
		if !s.g.alive() {
			break
		}
		full := joinLogical(bin, name)
		l := s.locFor(full, uc, "")
		m, err := s.g.stat(l)
		if err != nil || m.kind != kindSymlink {
			continue
		}
		target, err := s.g.readlink(l)
		if err != nil || target == "" {
			continue
		}
		t := cleanLogical(target)
		if !isAbsLogical(t) {
			t = cleanLogical(joinLogical(bin, target))
		}
		if withinLogical(dir, t, s.goos) {
			in = true
			continue
		}
		out = append(out, npmCmd{name: name, full: full, l: l, m: m})
	}
	return in, out
}

// npmRun records whether the package of product i at dir (in the
// node_modules directory root) is what its own command runs. When that
// command leads somewhere else, the package is left over from an earlier
// install and counts for nothing: what the command runs is recorded
// instead, as the bin directory search would record it, and as a place
// outside the layouts searched when no release can be read there. A
// package without a command it leads into stays listed, not as run.
func (s *scanner) npmRun(ev *evidence, i int, root, dir string, uc *userCtx) {
	in, out := s.npmCommands(i, root, dir, uc)
	if in {
		ev.addRunSite(dir, "", "", false)
		return
	}
	if len(out) == 0 {
		return
	}
	ev.orphanSite(dir, out[0].name)
	saved := s.linkTree
	// A link in an account's prefix outside the home is followed within
	// that prefix only, as on the account's PATH.
	s.linkTree = ""
	if up := dirName(dirName(out[0].full)); up != "/" && up != "" {
		s.linkTree = up
	}
	s.aside = true
	for _, c := range out {
		s.binaryHit(i, c.name, c.full, c.l, c.m, uc)
	}
	s.aside, s.linkTree = false, saved
}

func (s *scanner) scanPipx(venvs string, uc *userCtx) {
	ents, err := s.g.readDir(s.locFor(venvs, uc, ""))
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.kind != kindDir {
			continue
		}
		i, ok := s.productByPackage("pipx", e.name)
		if !ok {
			continue
		}
		dir := joinLogical(venvs, e.name)
		ev := s.ev(uc, i)
		ev.add(evPackage+"pipx", false)
		ev.setPath(dir, rankPackage)
		found := ""
		l := s.locFor(joinLogical(dir, "pipx_metadata.json"), uc, "")
		if d := s.doc(l, ownerFor(l, uc), "json"); d.err == nil {
			if pep503(getString(d.doc, "main_package", "package")) == pep503(e.name) {
				found = getString(d.doc, "main_package", "package_version")
				ev.setVersion(found, vrankManifest)
			}
		}
		ev.addSite(dir, "", found)
	}
}

func (s *scanner) scanUVTools(tools string, uc *userCtx) {
	ents, err := s.g.readDir(s.locFor(tools, uc, ""))
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.kind != kindDir {
			continue
		}
		i, ok := s.productByPackage("uv", e.name)
		if !ok {
			continue
		}
		dir := joinLogical(tools, e.name)
		ev := s.ev(uc, i)
		ev.add(evPackage+"uv", false)
		ev.setPath(dir, rankPackage)
		v := s.distInfoVersion(dir, e.name, uc)
		if v != "" {
			ev.setVersion(v, vrankManifest)
		}
		ev.addSite(dir, "", v)
	}
}

// distInfoVersion finds "<name>-<version>.dist-info" in a venv.
func (s *scanner) distInfoVersion(venv, name string, uc *userCtx) string {
	want := strings.ReplaceAll(pep503(name), "-", "_")
	var sites []string
	if s.goos == "windows" {
		sites = []string{joinLogical(venv, "Lib/site-packages")}
	} else {
		for _, py := range s.glob(joinLogical(venv, "lib/python*"), uc, "", 8) {
			sites = append(sites, joinLogical(py, "site-packages"))
		}
	}
	for _, site := range sites {
		ents, err := s.g.readDir(s.locFor(site, uc, ""))
		if err != nil {
			continue
		}
		for _, e := range ents {
			n := strings.ToLower(e.name)
			if e.kind != kindDir || !strings.HasSuffix(n, ".dist-info") {
				continue
			}
			base := strings.TrimSuffix(n, ".dist-info")
			if dn, ver, ok := strings.Cut(base, "-"); ok && strings.ReplaceAll(pep503(dn), "-", "_") == want {
				return ver
			}
		}
	}
	return ""
}

// scanCellar reads Homebrew's Cellar (formulae) or Caskroom (casks).
func (s *scanner) scanCellar(dir, mgr string, uc *userCtx) {
	ents, err := s.g.readDir(s.locFor(dir, uc, ""))
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.kind != kindDir {
			continue
		}
		for _, i := range s.brew[mgr+":"+strings.ToLower(e.name)] {
			if !hostKind(&s.products[i]) {
				continue
			}
			pdir := joinLogical(dir, e.name)
			ev := s.ev(uc, i)
			ev.add(evPackage+mgr, false)
			ev.setPath(pdir, rankPackage)
			best := ""
			if vers, err := s.g.readDir(s.locFor(pdir, uc, "")); err == nil {
				for _, v := range vers {
					if v.kind == kindDir && versionLike(v.name) && (best == "" || compareVersions(v.name, best) > 0) {
						best = v.name
					}
				}
				ev.setVersion(best, vrankCellar)
			}
			if best != "" {
				ev.addSite(joinLogical(pdir, best), "", best)
			} else {
				ev.addSite(pdir, "", "")
			}
		}
	}
}

// bundleInfo reads an app bundle's identifier and version.
func (s *scanner) bundleInfo(app string, uc *userCtx) (id, version string) {
	l := s.locFor(joinLogical(app, "Contents/Info.plist"), uc, "")
	d := s.doc(l, ownerFor(l, uc), "plist")
	if d.err != nil {
		return "", ""
	}
	id = getString(d.doc, "CFBundleIdentifier")
	version = getString(d.doc, "CFBundleShortVersionString")
	if version == "" {
		version = getString(d.doc, "CFBundleVersion")
	}
	return id, version
}

func (s *scanner) scanApps(dir string, uc *userCtx) {
	ents, err := s.g.readDir(s.locFor(dir, uc, ""))
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.kind != kindDir || !strings.HasSuffix(strings.ToLower(e.name), ".app") {
			continue
		}
		app := joinLogical(dir, e.name)
		id, ver := s.bundleInfo(app, uc)
		if id == "" {
			continue
		}
		p, ok := s.cat.ByBundleID(id)
		if !ok {
			continue
		}
		i, ok := s.byID[p.ID]
		if !ok || !hostKind(&s.products[i]) {
			continue
		}
		ev := s.ev(uc, i)
		ev.add(evBundleID, false)
		ev.setPath(app, rankPackage)
		ev.setVersion(ver, vrankManifest)
		ev.addSite(app, "", ver)
	}
}

func (s *scanner) scanDesktopDir(dir string, uc *userCtx) {
	ents, err := s.g.readDir(s.locFor(dir, uc, ""))
	if err != nil {
		return
	}
	for _, e := range ents {
		if (e.kind != kindRegular && e.kind != kindSymlink) || !strings.HasSuffix(e.name, ".desktop") {
			continue
		}
		id := strings.TrimSuffix(e.name, ".desktop")
		p, ok := s.cat.ByDesktopID(id)
		if !ok {
			continue
		}
		i, ok := s.byID[p.ID]
		if !ok || !hostKind(&s.products[i]) {
			continue
		}
		ev := s.ev(uc, i)
		ev.add(evDesktopID, false)
		ev.setPath(joinLogical(dir, e.name), rankBinary)
	}
}

// scanRegistry reads Windows Uninstall keys (machine-wide for uc nil, the
// user's hive otherwise).
func (s *scanner) scanRegistry(uc *userCtx) {
	sid := ""
	if uc != nil {
		sid = uc.u.UID
	}
	for _, w := range windowsInstalls(sid) {
		p, ok := s.cat.ByWinDisplay(w.display)
		if !ok {
			continue
		}
		i, ok := s.byID[p.ID]
		if !ok || !hostKind(&s.products[i]) {
			continue
		}
		ev := s.ev(uc, i)
		ev.add(evRegistry, false)
		ev.setVersion(w.version, vrankManifest)
		if loc := cleanLogical(w.location); isAbsLogical(loc) {
			ev.setPath(loc, rankPackage)
			ev.addSite(loc, "", w.version)
		} else {
			ev.addSite("uninstall entry "+safeText(w.display, 80), "", w.version)
		}
	}
}

// procHit is one running process of a product.
type procHit struct {
	pid  int
	user string // account name the process table reported ("" when unknown)
}

// procIndex maps product id -> uid -> matching processes.
type procIndex map[string]map[string][]procHit

func (s *scanner) indexProcesses() {
	s.procs = procIndex{}
	for _, p := range s.o.Processes {
		m, ok := s.cat.MatchProcessDetail(p.Name, p.Exe, p.Args)
		if !ok {
			continue
		}
		byUID := s.procs[m.Product.ID]
		if byUID == nil {
			byUID = map[string][]procHit{}
			s.procs[m.Product.ID] = byUID
		}
		byUID[p.UID] = append(byUID[p.UID], procHit{pid: p.PID, user: p.User})
	}
}

// buildProducts turns evidence into agent/app/runtime assets: one per user
// who has the product, plus one machine-wide asset when it is installed but
// nobody's home shows it.
func (s *scanner) buildProducts() {
	// Several scanned homes can share a uid (a home directory without a
	// passwd entry is reported with its owner's uid; containers often run
	// everyone as root). A process is then attributed by account name, and
	// one that matches none of them is reported machine-wide instead of
	// marking every such home as running it.
	homesByUID := map[string]map[string]bool{}
	for _, uc := range s.users {
		if homesByUID[uc.u.UID] == nil {
			homesByUID[uc.u.UID] = map[string]bool{}
		}
		homesByUID[uc.u.UID][uc.u.Name] = true
	}
	pidsFor := func(id string, uc *userCtx) []int {
		var out []int
		shared := len(homesByUID[uc.u.UID]) > 1
		for _, h := range s.procs[id][uc.u.UID] {
			if !shared || h.user == uc.u.Name {
				out = append(out, h.pid)
			}
		}
		return out
	}
	for i := range s.products {
		p := &s.products[i]
		if !hostKind(p) {
			continue
		}
		sysE := s.sysEv[p.ID]
		emitted := false
		for _, uc := range s.users {
			ue := s.userEv[uc][p.ID]
			pids := pidsFor(p.ID, uc)
			if ue.empty() && len(pids) == 0 {
				continue
			}
			e := mergeEvidence(sysE, ue)
			if len(pids) > 0 {
				e.add(evProcess, false)
				e.pids = append(e.pids, pids...)
			}
			if !e.qualifies() {
				continue
			}
			e.notRunBy = s.notRunBy(sysE, ue)
			s.addProduct(i, e, uc)
			emitted = true
		}
		var orphan []int
		for uid, hits := range s.procs[p.ID] {
			homes := homesByUID[uid]
			for _, h := range hits {
				if len(homes) == 0 || len(homes) > 1 && !homes[h.user] {
					orphan = append(orphan, h.pid)
				}
			}
		}
		if emitted && len(orphan) == 0 {
			continue
		}
		e := mergeEvidence(sysE)
		if len(orphan) > 0 {
			e.add(evProcess, false)
			e.pids = append(e.pids, orphan...)
		}
		if !emitted && e.qualifies() || emitted && len(orphan) > 0 {
			e.notRunBy = s.notRunBy(sysE)
			s.addProduct(i, e, nil)
		}
	}
}

// detailLaunch is the asset detail that says, for an agent whose version
// is that of a package no command runs (Asset.Launched false), what the
// version is not.
const detailLaunch = "launch"

// notRunBy returns the name of the command of the npm package whose
// version the merge of parts reports (the one mergeEvidence takes) when
// that command leads to another installation and no command found leads
// to the package, or to a place of the same release: the package is on
// disk, but it is not what the agent's command runs. It returns ""
// otherwise, also when nothing tells either way.
func (s *scanner) notRunBy(parts ...*evidence) string {
	var from *evidence
	for _, p := range parts {
		if p != nil && p.verRank > 0 && (from == nil || p.verRank > from.verRank) {
			from = p
		}
	}
	if from == nil || from.verAt == "" {
		return ""
	}
	cmd := ""
	for _, st := range from.sites {
		if st.path == from.verAt && st.orphan {
			cmd = st.cmd
		}
	}
	if cmd == "" {
		return ""
	}
	for _, p := range parts {
		if p == nil {
			continue
		}
		if p.leadsInto(from.verAt, s.goos) {
			return ""
		}
		for _, st := range p.sites {
			if (st.path == from.verAt || st.version == from.version) && (st.run || st.via != "" || p.leadsInto(st.path, s.goos)) {
				return ""
			}
		}
	}
	return cmd
}

func (s *scanner) addProduct(i int, e *evidence, uc *userCtx) {
	p := &s.products[i]
	a := &event.Asset{
		Kind:       event.AssetKind(p.Kind),
		Name:       p.Name,
		Vendor:     p.Vendor,
		Version:    e.version,
		CatalogID:  p.ID,
		Path:       safeText(e.path, 1024),
		Evidence:   e.list(),
		Confidence: e.confidence(),
		Scope:      event.ScopeSystem,
	}
	if uc != nil {
		a.Scope = event.ScopeUser
		a.Owner = uc.u.Name
	}
	if len(e.pids) > 0 {
		sort.Ints(e.pids)
		a.Running, a.PID = true, e.pids[0]
	}
	if p.Status == catalog.StatusDeprecated || p.Status == catalog.StatusDiscontinued {
		a.Detail = map[string]string{"status": p.Status}
	}
	if cmd := e.notRunBy; cmd != "" {
		launched := false
		a.Launched = &launched
		if a.Detail == nil {
			a.Detail = map[string]string{}
		}
		a.Detail[detailLaunch] = "not the version the " + cmd + " command runs: the package's own " + cmd + " command leads to another installation"
	}
	flags := flagSet{}
	if mf := s.managed[p.ID]; mf != nil {
		flags.add(mf.flags...)
	}
	if uc != nil {
		user := s.settingsFlags(i, uc)
		flags.add(user...)
		disabled := false
		for _, f := range user {
			disabled = disabled || f == "hooks_disabled"
		}
		a.Telemetry = s.telemetry(i, uc, disabled)
		if a.Telemetry != nil && a.Telemetry.Hooks == hooksModified && s.managedHooksShadowed(p) {
			if a.Detail == nil {
				a.Detail = map[string]string{}
			}
			a.Detail["hooks_shadowed_by"] = "mdm_policy"
		}
	} else if p.Hooks != nil && p.Hooks.Dialect != "" {
		// A system-scope row (a machine-wide install that no account has a
		// state directory for, or agent processes of an account whose home
		// was not scanned): there is no user's settings to read, so the
		// hooks status is the managed tier's alone (managed, modified,
		// disabled by a system file, or missing). Without it the row would
		// read as having no hooks status, and Fleet's managed-hooks policy
		// fails on a host whose managed hooks are in place.
		a.Telemetry = &event.Telemetry{Hooks: s.hookStatus(p, nil, false)}
		if a.Telemetry.Hooks == hooksModified && s.managedHooksShadowed(p) {
			if a.Detail == nil {
				a.Detail = map[string]string{}
			}
			a.Detail["hooks_shadowed_by"] = "mdm_policy"
		}
	}
	a.RiskFlags = flags.list()
	s.recs = append(s.recs, &record{a: a, uc: uc})
}

func pathExt(p string) string { return strings.ToLower(path.Ext(p)) }
