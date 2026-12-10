package discovery

import (
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/mcpconf"
)

// Gemini CLI extensions. `gemini extensions install` puts one directory per
// extension under <gemini dir>/extensions:
//
//	<name>/gemini-extension.json           manifest: name, version, mcpServers ...
//	<name>/hooks/hooks.json                {"hooks": {...}} in the settings schema
//	<name>/skills, agents, commands        more of what a plugin brings
//	<name>/.gemini-extension-install.json  {"source", "type": local|git|github-release|link, "ref", "autoUpdate"}
//	extension-enablement.json              {"<name>": {"overrides": ["/dir/*", "!/dir/*"]}}
//
// The CLI loads every directory with a manifest, starts the MCP servers it
// declares next to the ones in settings.json and runs its hooks, in an
// untrusted folder too. A linked extension (`gemini extensions link`, type
// "link") has only the install record there and is loaded from its source.
// VERIFIED against @google/gemini-cli 0.71.1 (extension-manager
// _buildExtension, loadExtensionConfig, loadExtensionHooks and
// extensionEnablement, read 2026-11-28) and against the tree a real
// install left, kept in testdata/gemini-extensions.
const (
	geminiManifest      = "gemini-extension.json"
	geminiInstallRecord = ".gemini-extension-install.json"
	geminiEnablement    = "extension-enablement.json"
	// The CLI skips directories it is still installing into.
	geminiInstallLock = ".lock"
	maxEnablementRule = 256
)

// scanGeminiExtensions records one plugin asset per installed extension,
// and the MCP servers, hooks, skills, subagents and commands each brings.
func (s *scanner) scanGeminiExtensions(dir, parent string, uc *userCtx) {
	if uc == nil {
		return
	}
	ents, err := s.g.readDir(s.locFor(dir, uc, ""))
	if err != nil {
		return
	}
	el := s.locFor(joinLogical(dir, geminiEnablement), uc, "")
	enablement, _ := asMap(s.doc(el, ownerFor(el, uc), "json").doc)
	n := 0
	for _, e := range ents {
		if strings.HasPrefix(e.name, ".") || strings.HasSuffix(e.name, geminiInstallLock) {
			continue
		}
		p := joinLogical(dir, e.name)
		if e.kind == kindSymlink {
			s.skipLink(p)
			continue
		}
		if e.kind != kindDir {
			continue
		}
		n++
		if n > maxPlugins {
			s.led.capped("extension directory truncated: " + homeRelOf(dir, uc))
			return
		}
		if !s.g.alive() {
			return
		}
		s.addGeminiExtension(p, e.name, parent, enablement, uc)
	}
}

func (s *scanner) addGeminiExtension(dir, dirName, parent string, enablement map[string]any, uc *userCtx) {
	a := &event.Asset{
		Kind:   event.AssetPlugin,
		Parent: parent,
		Scope:  event.ScopeUser,
		Detail: map[string]string{},
	}
	if uc != nil {
		a.Owner = uc.u.Name
	}

	// Where it came from. The record is a file in the user's directory:
	// nothing in it is trusted beyond naming what the user installed.
	il := s.locFor(joinLogical(dir, geminiInstallRecord), uc, "")
	install := s.doc(il, ownerFor(il, uc), "json").doc
	typ := getString(install, "type")
	source := getString(install, "source")
	if typ != "" {
		a.Detail["install_type"] = safeText(typ, 32)
	}
	switch {
	case source == "":
	case strings.Contains(source, "://") || strings.HasPrefix(source, "git@"):
		// A URL can carry a credential: only the host is kept.
		a.Detail["source_host"] = safeText(urlHost(source), 256)
	case isAbsLogical(cleanLogical(source)):
		a.Detail["source_path"] = safeText(cleanLogical(source), 1024)
	}
	if ref := getString(install, "ref"); ref != "" || typ == "git" || typ == "github-release" {
		// A branch or tag moves; only a full commit id names one content.
		a.Detail["pinned"] = boolText(isFullSHA(ref))
	}
	if v, ok := getPath(install, "autoUpdate"); ok {
		if b, ok := v.(bool); ok {
			a.Detail["auto_update"] = boolText(b)
		}
	}

	// A linked extension lives at its source. That path comes from a
	// user-writable file, so it is followed only inside the user's home.
	root := dir
	if typ == "link" {
		root = ""
		src := cleanLogical(source)
		if _, inHome := relLogical(uc.home, src, s.goos); inHome && isAbsLogical(src) {
			sl := s.locFor(src, uc, "")
			m, err := s.g.stat(sl)
			switch {
			case err != nil:
			case m.kind == kindSymlink:
				s.skipLink(src)
			case m.kind == kindDir:
				root = src
			}
		}
		if root == "" {
			a.Detail["contents"] = "not_read:outside_home"
		}
	}

	name := dirName
	var manifestPath string
	if root != "" {
		manifestPath = joinLogical(root, geminiManifest)
		ml := s.locFor(manifestPath, uc, "")
		d := s.doc(ml, ownerFor(ml, uc), "json")
		manifest, ok := asMap(d.doc)
		if d.err != nil || !ok {
			if typ == "" {
				// Neither a manifest nor an install record: not an
				// extension, just a directory.
				return
			}
			a.Detail["contents"] = "not_read:no_manifest"
			root = ""
		} else {
			if n := getString(manifest, "name"); n != "" {
				name = n
			}
			a.Version = safeVersion(scalarString(manifest["version"]))
		}
	}
	a.Name = safeText(name, 256)
	a.Detail["plugin"] = safeText(name, 128)
	if on, rules := geminiExtensionEnabled(enablement, name, uc.home); rules >= 0 {
		a.Detail["enabled"] = boolText(on)
		if rules > 0 {
			a.Detail["enablement_rules"] = itoa(rules)
		}
	}
	if root != "" {
		a.Path = safeText(root, 1024)
		if sum, _, reason := s.folderHash(root, uc, ""); reason == "" {
			a.SHA256 = sum
		} else {
			a.Detail["hash"] = "none:" + reason
		}
	}
	s.add(&record{a: a, uc: uc})
	if root == "" {
		return
	}

	// What it brings. The MCP servers are declared in the manifest itself.
	ml := s.locFor(manifestPath, uc, "")
	if data, _, err := s.g.readFile(ml, ownerFor(ml, uc), maxConfigBytes); err == nil {
		servers, perr := mcpconf.Parse(manifestPath, data, mcpconf.FormatMCPServers)
		if perr != nil {
			s.led.errored()
			s.led.note("MCP config not fully read: " + homeRelNote(ml) + ": " + perr.Error())
		}
		if i, ok := s.byID[parent]; ok {
			site := &mcpSite{path: manifestPath, format: string(mcpconf.FormatMCPServers), scope: event.ScopePlugin, readers: []int{i}, plugin: a.Name}
			for _, srv := range servers {
				s.addMCP(site, srv, uc, "")
			}
		}
	}
	s.scanPluginContents(root, a.Name, parent, uc)
}

// geminiExtensionEnabled applies the enablement file the way the CLI does
// for a session started in the user's home directory: an extension is on
// unless a rule says otherwise, rules are checked in order and the last one
// that matches wins. A rule is a directory, with a trailing "*" for
// everything below it and a leading "!" to disable. Whether an extension is
// on depends on the folder, so this is the answer for the home directory;
// rules counts the rules there are, so that "true" with rules can be told
// from "never touched". rules is -1 when home is unknown.
func geminiExtensionEnabled(enablement map[string]any, name, home string) (on bool, rules int) {
	if home == "" {
		return false, -1
	}
	on = true
	here := "/" + strings.Trim(strings.ReplaceAll(home, `\`, "/"), "/") + "/"
	entry, _ := asMap(enablement[name])
	list, _ := entry["overrides"].([]any)
	for i, r := range list {
		if i >= maxEnablementRule {
			break
		}
		rule, ok := r.(string)
		if !ok {
			continue
		}
		rules++
		disable := strings.HasPrefix(rule, "!")
		base := strings.TrimPrefix(rule, "!")
		var match bool
		if sub, ok := strings.CutSuffix(base, "*"); ok {
			sub = strings.TrimSuffix(sub, "/")
			match = strings.TrimSuffix(here, "/") == sub || strings.HasPrefix(here, sub+"/")
		} else {
			match = here == base
		}
		if match {
			on = !disable
		}
	}
	return on, rules
}
