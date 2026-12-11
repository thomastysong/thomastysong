package discovery

import (
	"errors"
	"io/fs"
	"slices"
	"sort"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookinstall/hookswitch"
)

// Telemetry.Hooks values.
const (
	hooksManaged     = "managed"
	hooksUser        = "user"
	hooksMissing     = "missing"
	hooksModified    = "modified"
	hooksUnsupported = "unsupported"
	hooksDisabled    = "disabled"
)

// hookFile is one file an agent reads hooks from.
type hookFile struct {
	path     string
	syntax   string
	scope    event.Scope
	fallback bool // a dedicated hook file of an agent without a dialect
}

// hookFilesOf lists the existing hook-bearing files of a product for one
// scope. Managed drop-in directories (managed-settings.d, policy.d) are
// read whole, and Claude Code's managed-settings.json is included because
// it can carry hooks next to the drop-ins. A file in managed-settings.d
// that Claude Code does not merge (hookswitch.Ignored: a hidden name, or
// an extension other than ".json" in that letter case) is left out.
func (s *scanner) hookFilesOf(p *catalog.Product, scope event.Scope, uc *userCtx, project string) []hookFile {
	if p.Hooks == nil {
		return nil
	}
	var pats []string
	switch scope {
	case event.ScopeManaged:
		for _, f := range p.Hooks.ManagedPaths.For(s.goos) {
			pats = append(pats, f)
			if d := dirName(cleanLogical(f)); strings.HasSuffix(d, ".d") {
				pats = append(pats, d+"/*.json")
			}
		}
		if p.Hooks.Dialect == catalog.DialectClaude || p.Hooks.Dialect == catalog.DialectGemini {
			for _, st := range p.Settings {
				if st.Format != "json" && st.Format != "jsonc" {
					continue
				}
				for _, f := range st.File.For(s.goos) {
					if classifySettingPath(f) == scopeManagedFile {
						pats = append(pats, f)
					}
				}
			}
		}
	case event.ScopeUser:
		pats = p.Hooks.UserPaths.For(s.goos)
	case event.ScopeProject:
		for _, f := range p.Hooks.ProjectPaths {
			pats = append(pats, "./"+strings.TrimPrefix(f, "./"))
		}
	}
	claudeManaged := scope == event.ScopeManaged && p.Hooks.Dialect == catalog.DialectClaude
	var out []hookFile
	seen := map[string]bool{}
	for _, pat := range pats {
		var e string
		if strings.HasPrefix(pat, "./") {
			if project == "" {
				continue
			}
			e = joinLogical(project, strings.TrimPrefix(pat, "./"))
		} else {
			var ok bool
			if e, ok = s.expand(pat, uc); !ok {
				continue
			}
		}
		for _, m := range s.glob(e, uc, project, 256) {
			if seen[m] {
				continue
			}
			seen[m] = true
			syntax := hookSyntax(m)
			if syntax == "plist" || claudeManaged && hookswitch.Ignored(m) {
				continue
			}
			if l := s.locFor(m, uc, project); s.g.isDir(l) {
				continue
			}
			base := strings.ToLower(baseName(m))
			fallback := p.Hooks.Dialect == "" && !strings.HasPrefix(base, "settings") && !strings.HasPrefix(base, "config")
			out = append(out, hookFile{path: m, syntax: syntax, scope: scope, fallback: fallback})
		}
	}
	return out
}

// handlersIn parses one hook file (cached through s.doc). A file that is
// not a config (Cline keeps one executable script per hook event) is itself
// the handler.
func (s *scanner) handlersIn(f hookFile, uc *userCtx, project string) ([]hookHandler, fmeta, bool) {
	l := s.locFor(f.path, uc, project)
	owner := ""
	if f.scope != event.ScopeManaged {
		owner = ownerFor(l, uc)
	}
	if f.syntax == "script" {
		data, meta, err := s.g.readFile(l, owner, maxCommandLen)
		if err != nil {
			return nil, meta, false
		}
		h := hookHandler{event: safeText(baseName(f.path), 128), typ: "script", command: string(data)}
		h.hawkbell, h.hawkbellAgent = hawkbellHook(h.command)
		return []hookHandler{h}, meta, true
	}
	d := s.doc(l, owner, f.syntax)
	if d.err != nil || d.doc == nil {
		return nil, d.meta, false
	}
	hs := extractHooks(d.doc, f.fallback)
	if len(hs) >= maxHandlers {
		s.led.capped("hook handlers truncated: " + homeRelNote(l))
	}
	return hs, d.meta, true
}

// hookSyntax picks how a hook file is read: a config syntax by extension,
// or "script" for an extensionless or script file.
func hookSyntax(p string) string {
	switch pathExt(p) {
	case ".json", ".jsonc":
		return "json"
	case ".toml":
		return "toml"
	case ".yaml", ".yml":
		return "yaml"
	case ".plist":
		return "plist"
	}
	return "script"
}

func matchesAgent(p *catalog.Product, id string) bool {
	if id == "" || id == p.ID {
		return id == p.ID
	}
	for _, a := range p.Aliases {
		if strings.EqualFold(a, id) {
			return true
		}
	}
	return false
}

// telemetry states how well hawkbell can see one agent for one user.
func (s *scanner) telemetry(i int, uc *userCtx, disabled bool) *event.Telemetry {
	p := &s.products[i]
	t := &event.Telemetry{Hooks: s.hookStatus(p, uc, disabled)}
	if p.Transcript != nil {
		t.Transcript = s.transcriptStatus(p, uc)
	}
	t.NativeOTel = s.nativeOTel(p, uc)
	if t.Hooks == hooksUnsupported && t.Transcript == "" && t.NativeOTel == "" {
		if p.Kind != string(event.AssetAgent) {
			return nil
		}
	}
	return t
}

func (s *scanner) hookStatus(p *catalog.Product, uc *userCtx, disabled bool) string {
	if p.Hooks == nil || p.Hooks.Dialect == "" {
		return hooksUnsupported
	}
	// managedOff: a managed file turns every hook off, managed ones
	// included. unsure: a managed file that takes part in the switch was
	// not read or is not trustworthy.
	managedOff, unsure := false, false
	switch p.Hooks.Dialect {
	case catalog.DialectGemini:
		disabled = s.geminiHooksOff(p, uc)
	case catalog.DialectClaude:
		// disableAllHooks set in the managed files decides; the user's
		// own is then void.
		sw := s.claudeHooksOff(p)
		if sw.set {
			disabled, managedOff = sw.off, sw.off
		}
		unsure = sw.unsure
	}
	managed, user, modified := false, false, false
	for _, f := range s.hookFilesOf(p, event.ScopeManaged, nil, "") {
		hs, _, ok := s.handlersIn(f, nil, "")
		if !ok {
			continue
		}
		for _, h := range hs {
			if !h.hawkbell {
				continue
			}
			if matchesAgent(p, h.hawkbellAgent) {
				managed = true
				if mf := s.managed[p.ID]; mf != nil && mf.insecure[systemLoc(f.path).String()] {
					modified = true
				}
			} else {
				modified = true
			}
		}
	}
	for _, f := range s.hookFilesOf(p, event.ScopeUser, uc, "") {
		hs, _, ok := s.handlersIn(f, uc, "")
		if !ok {
			continue
		}
		for _, h := range hs {
			if h.hawkbell && matchesAgent(p, h.hawkbellAgent) {
				user = true
			}
		}
	}
	if managed && s.managedHooksShadowed(p) {
		// hawkbell's entry is in a managed file the agent does not read: a
		// higher-precedence managed source wins outright.
		modified = true
	}
	if managed && unsure {
		// Whether the managed hooks run is decided in part by a file that
		// was not read, or that a non-administrator can change; hooks
		// status does not pass them either.
		modified = true
	}
	switch {
	case managed && !modified:
		// Managed hooks survive the user-level kill switches of Claude Code
		// and Copilot (disableAllHooks), not Claude Code's managed one; for
		// the others the switch is reported.
		if managedOff || disabled && p.Hooks.Dialect != catalog.DialectClaude && p.Hooks.Dialect != catalog.DialectCopilot {
			return hooksDisabled
		}
		return hooksManaged
	case modified:
		return hooksModified
	case disabled:
		return hooksDisabled
	case user:
		return hooksUser
	}
	return hooksMissing
}

// claudeSwitch is Claude Code's managed-level disableAllHooks as
// hookswitch decides it, the rule hooks status applies too. set is false
// when no managed settings file sets it. unsure is set when a file that
// takes part is a link (Claude Code follows it, the scan does not) or can
// be changed by a non-administrator (the test checkManagedFile applies),
// or so can a directory one is in or would be created in, which hooks
// status reports as insecure_permissions; or when a file is refused by
// the scan, does not parse or is larger than hookswitch.MaxFileSize, or
// managed-settings.d is not listed whole (claudeManagedFiles), which hooks
// status lists as not checked. What was read still counts.
type claudeSwitch struct {
	off, set, unsure bool
}

// claudeHooksOff reads Claude Code's managed settings files for the
// switch. As in hooks status, the files count even when an MDM policy is
// present; hookStatus then reports the managed hooks as modified first.
// The answer is kept for the rest of the scan: every user row would
// otherwise list managed-settings.d again from the scan's entry budget.
func (s *scanner) claudeHooksOff(p *catalog.Product) claudeSwitch {
	if sw, ok := s.claudeSw[p.ID]; ok {
		return sw
	}
	var sw claudeSwitch
	paths, dirs, more := s.claudeManagedFiles(p)
	sw.unsure = more
	// A non-administrator who can change a directory a managed settings
	// file is in, or would be created in, can add one that sets the
	// switch; hooks status checks the same directories.
	for _, d := range dirs {
		if s.managedDirInsecure(d) {
			sw.unsure = true
		}
	}
	var files []hookswitch.File
	for _, path := range paths {
		l := systemLoc(path)
		d := s.doc(l, "", "json")
		if errors.Is(d.err, fs.ErrNotExist) || errors.Is(d.err, errNotDir) {
			continue
		}
		if d.err != nil || d.meta.size > hookswitch.MaxFileSize || s.managedInsecure(l, d.meta) {
			sw.unsure = true
		}
		if d.err != nil {
			continue
		}
		hf := hookswitch.File{Path: path}
		if v, ok := getPath(d.doc, "disableAllHooks"); ok {
			if b, ok := v.(bool); ok {
				hf.Off = &b
			}
		}
		files = append(files, hf)
	}
	sw.off, _, sw.set = hookswitch.ManagedOff(files)
	if s.claudeSw == nil {
		s.claudeSw = map[string]claudeSwitch{}
	}
	s.claudeSw[p.ID] = sw
	return sw
}

// claudeManagedFiles lists the paths of Claude Code's managed settings
// files that take part in the switch: managed-settings.json, then the
// drop-ins of managed-settings.d that hookswitch.DropIn accepts (regular
// files and links), the first hookswitch.MaxDropIns by name, as hooks
// status lists them. dirs are the directories these files are in or would
// be created in. more is set when managed-settings.d holds more drop-ins,
// hookswitch.MaxEntries entries or more, or cannot be listed.
func (s *scanner) claudeManagedFiles(p *catalog.Product) (paths, dirs []string, more bool) {
	seen, listed := map[string]bool{}, map[string]bool{}
	add := func(path string) {
		if !seen[path] {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	for _, st := range p.Settings {
		if st.Format != "json" && st.Format != "jsonc" {
			continue
		}
		for _, f := range st.File.For(s.goos) {
			if classifySettingPath(f) != scopeManagedFile {
				continue
			}
			if e, ok := s.expand(f, nil); ok && !hasWild(e) {
				add(cleanLogical(e))
				dirs = append(dirs, dirName(cleanLogical(e)))
			}
		}
	}
	for _, f := range p.Hooks.ManagedPaths.For(s.goos) {
		e, ok := s.expand(f, nil)
		if !ok {
			continue
		}
		dir := dirName(cleanLogical(e))
		if !strings.EqualFold(baseName(dir), "managed-settings.d") || listed[dir] {
			continue
		}
		listed[dir] = true
		dirs = append(dirs, dir)
		ents, err := s.g.readDir(systemLoc(dir))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errNotDir) {
				more = true
			}
			continue
		}
		if len(ents) >= hookswitch.MaxEntries {
			more = true
		}
		var names []string
		for _, ent := range ents {
			if hookswitch.DropIn(ent.name) && (ent.kind == kindRegular || ent.kind == kindSymlink) {
				names = append(names, ent.name)
			}
		}
		sort.Strings(names)
		if len(names) > hookswitch.MaxDropIns {
			names, more = names[:hookswitch.MaxDropIns], true
		}
		for _, n := range names {
			add(joinLogical(dir, n))
		}
	}
	return paths, dedupe(dirs), more
}

// geminiHooksOff reports whether Gemini CLI's own switches keep hawkbell's
// hooks from running for this user. The catalog's hooks_disabled probes
// say that a user's file flips a switch; whether that takes effect depends
// on the other files:
//
//   - hooksConfig.enabled is decided by the highest-ranked file that sets
//     it, and the system file outranks the user's. A system file that sets
//     it to true (hooks install does) makes the user's false void; one
//     that sets it to false turns every hook off.
//   - hooksConfig.disabled is a list of hook names that merges across all
//     settings files. A hook is known by its "name", or by its command when
//     it has none; hawkbell's hook does not run when any list holds it.
//
// Project settings take part in both rules per folder; they are reported
// on the project's own asset.
func (s *scanner) geminiHooksOff(p *catalog.Product, uc *userCtx) bool {
	var sysEnabled, userEnabled *bool
	var lists []any
	keys := map[string]bool{}
	read := func(f hookFile, fuc *userCtx) {
		l := s.locFor(f.path, fuc, "")
		owner := ""
		if f.scope != event.ScopeManaged {
			owner = ownerFor(l, fuc)
		}
		d := s.doc(l, owner, f.syntax)
		if d.err != nil || d.doc == nil {
			return
		}
		if v, ok := getPath(d.doc, "hooksConfig", "enabled"); ok {
			if b, ok := v.(bool); ok {
				if f.scope == event.ScopeManaged {
					sysEnabled = &b
				} else {
					userEnabled = &b
				}
			}
		}
		if v, ok := getPath(d.doc, "hooksConfig", "disabled"); ok {
			lists = append(lists, v)
		}
		hs, _, ok := s.handlersIn(f, fuc, "")
		if !ok {
			return
		}
		for _, h := range hs {
			if !h.hawkbell || !matchesAgent(p, h.hawkbellAgent) {
				continue
			}
			if h.name != "" {
				keys[h.name] = true
			} else {
				keys[h.command] = true
			}
		}
	}
	for _, f := range s.hookFilesOf(p, event.ScopeManaged, nil, "") {
		read(f, nil)
	}
	for _, f := range s.hookFilesOf(p, event.ScopeUser, uc, "") {
		read(f, uc)
	}
	switch {
	case sysEnabled != nil:
		if !*sysEnabled {
			return true
		}
	case userEnabled != nil && !*userEnabled:
		return true
	}
	for k := range keys {
		for _, l := range lists {
			if disabledHolds(l, k) {
				return true
			}
		}
	}
	return false
}

// disabledHolds reports whether a hooksConfig.disabled value switches the
// hook known as name off. Gemini CLI calls includes on whatever the key
// holds: an element of a list, or, when the value is one string, a part of
// it. Any other shape names nothing. The whole list is looked at: the
// document is already decoded within the config size cap, and stopping
// early would let a long list hide the one entry that matters.
func disabledHolds(v any, name string) bool {
	if name == "" {
		return false
	}
	switch t := v.(type) {
	case string:
		return strings.Contains(t, name)
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && s == name {
				return true
			}
		}
	}
	return false
}

// managedHooksShadowed reports a Claude Code managed-settings file drop
// that the agent ignores. Claude Code reads managed sources in precedence
// order (server-managed, then MDM: the macOS managed preferences domain
// com.anthropic.claudecode or the Windows policy key
// HKLM\SOFTWARE\Policies\ClaudeCode, then managed-settings.json with
// managed-settings.d), and with the default managedSourcesBehavior
// "first-wins" only the first source present applies. The catalog's
// managed_policy_present probes detect the MDM sources; a macOS profile
// that sets managedSourcesBehavior to "merge" is honoured, the Windows
// policy value is not read (only its presence) and counts as shadowing.
// Server-managed policy cannot be seen from disk and is not considered.
func (s *scanner) managedHooksShadowed(p *catalog.Product) bool {
	if p.Hooks == nil || p.Hooks.Dialect != catalog.DialectClaude {
		return false
	}
	mf := s.managed[p.ID]
	if mf == nil || !slices.Contains(mf.flags, flagManagedPolicyPresent) {
		return false
	}
	for _, st := range p.Settings {
		if st.Format != "plist" || st.Flag != flagManagedPolicyPresent || s.goos != "darwin" {
			continue
		}
		for _, f := range st.File.For(s.goos) {
			e, ok := s.expand(f, nil)
			if !ok {
				continue
			}
			if d := s.doc(systemLoc(e), "", "plist"); d.err == nil && strings.EqualFold(getString(d.doc, "managedSourcesBehavior"), "merge") {
				return false
			}
		}
	}
	return true
}

// Telemetry.Transcript values.
const (
	transcriptFound     = "found"
	transcriptNone      = "none"
	transcriptRelocated = "relocated"
)

func (s *scanner) transcriptStatus(p *catalog.Product, uc *userCtx) string {
	tr := p.Transcript
	relocated := false
	if tr.HomeEnv != "" {
		if v := uc.env[tr.HomeEnv]; v != "" {
			relocated = true
		}
	}
	for _, g := range tr.Globs.For(s.goos) {
		e, ok := s.expand(g, uc)
		if !ok {
			continue
		}
		if len(s.glob(e, uc, "", 1)) > 0 {
			if relocated {
				return transcriptRelocated
			}
			return transcriptFound
		}
		if !s.g.alive() {
			break
		}
	}
	if relocated {
		return transcriptRelocated
	}
	return transcriptNone
}

// Telemetry.NativeOTel values.
const (
	otelEnabled     = "enabled"
	otelDisabled    = "disabled"
	otelUnsupported = "unsupported"
)

// nativeOTel reports whether the agent's own OpenTelemetry export is
// switched on in a settings file hawkbell can see (the environment of a
// running process is the process monitor's business).
func (s *scanner) nativeOTel(p *catalog.Product, uc *userCtx) string {
	if p.Hooks == nil {
		return ""
	}
	var check func(doc any) bool
	switch p.Hooks.Dialect {
	case catalog.DialectClaude:
		check = func(doc any) bool {
			v, ok := getPath(doc, "env", "CLAUDE_CODE_ENABLE_TELEMETRY")
			if !ok {
				return false
			}
			t := scalarString(v)
			return t == "1" || strings.EqualFold(t, "true")
		}
	case catalog.DialectCodex:
		check = func(doc any) bool {
			ex, ok := getPath(doc, "otel", "exporter")
			if !ok {
				return false
			}
			if str, ok := ex.(string); ok {
				return str != "" && str != "none"
			}
			return true
		}
	case catalog.DialectGemini:
		check = func(doc any) bool {
			v, ok := getPath(doc, "telemetry", "enabled")
			b, _ := asBool(v)
			return ok && b
		}
	default:
		return otelUnsupported
	}
	files := append(s.hookFilesOf(p, event.ScopeManaged, nil, ""), s.hookFilesOf(p, event.ScopeUser, uc, "")...)
	for _, f := range files {
		var l loc
		owner := ""
		if f.scope == event.ScopeManaged {
			l = systemLoc(f.path)
		} else {
			l = s.locFor(f.path, uc, "")
			owner = ownerFor(l, uc)
		}
		if d := s.doc(l, owner, f.syntax); d.err == nil && d.doc != nil && check(d.doc) {
			return otelEnabled
		}
	}
	if p.Hooks.Dialect == catalog.DialectCodex {
		// Codex keeps [otel] in config.toml next to hooks.json.
		for _, m := range p.MCP {
			// The machine-wide files (/etc/codex/config.toml,
			// requirements.toml, managed_config.toml) are root's, not the
			// user's: read them as the managed hook files above and the MCP
			// scan do, with the machine's environment and no owner check
			// (their ownership is reported as posture). A user-scope file
			// must still belong to the user.
			machine := m.Scope == string(event.ScopeManaged) || m.Scope == string(event.ScopeSystem)
			for _, f := range m.Paths.For(s.goos) {
				var e string
				var ok bool
				if machine {
					e, ok = s.expand(f, nil)
				} else {
					e, ok = s.expand(f, uc)
				}
				if !ok || !strings.HasSuffix(e, ".toml") {
					continue
				}
				var l loc
				owner := ""
				if machine {
					l = systemLoc(e)
				} else {
					l = s.locFor(e, uc, "")
					owner = ownerFor(l, uc)
				}
				if d := s.doc(l, owner, "toml"); d.err == nil && d.doc != nil && check(d.doc) {
					return otelEnabled
				}
			}
		}
	}
	return otelDisabled
}
