// Package hookswitch decides whether Claude Code's managed settings files
// turn every hook off with disableAllHooks, managed hooks included.
//
// Two packages need the answer: hookinstall (hooks status reports the
// managed hooks as shadowed) and discovery (the inventory reports the
// agent's hooks as disabled). Each reads the files its own way; which files
// take part, their order, which one wins and how many and how large files
// are read are decided here and nowhere else. The package imports nothing
// of hawkbell's and never touches a file.
//
// Claude Code merges managed-settings.json first and the drop-ins of
// managed-settings.d on top of it in name order, so the last file that sets
// the key decides. Only a JSON boolean counts: Claude Code drops any other
// value with a warning. Only the managed level can turn managed hooks off;
// a user's disableAllHooks turns off user hooks, and is void when the
// managed level sets the key (sources: the catalog's claude-code entry for
// the user and project levels; @anthropic-ai/claude-code 2.1.100 cli.js for
// the managed level and the precedence. Older releases differ: 2.1.42
// skips every hook when the merged settings set the key at any level).
//
// The drop-ins are the entries of managed-settings.d that are regular files
// or symbolic links (followed), whose name ends in ".json", in that letter
// case, and does not start with a dot; Claude Code reads every one, of any
// size. VERIFIED in @anthropic-ai/claude-code 2.1.100 cli.js
// (loadManagedFileSettings), read 2026-12-11.
package hookswitch

import (
	"sort"
	"strings"
)

// Limits both readers apply. Claude Code has none; a directory or file
// beyond them is not a settings tier, and what it says is unknown: hooks
// status lists it as not checked, discovery does not vouch for managed
// hooks. A managed-settings.d is read up to MaxDropIns drop-ins, and not
// whole when it holds MaxEntries entries or more of any kind. MaxFileSize
// and MaxEntries are hookinstall's caps on every file it reads and every
// directory it lists.
const (
	MaxDropIns  = 64
	MaxEntries  = 512
	MaxFileSize = 4 << 20
)

// File is one managed settings file and what it says.
type File struct {
	// Path is managed-settings.json or a file in managed-settings.d,
	// with either separator.
	Path string
	// Off is the file's disableAllHooks when it is a JSON boolean, nil
	// otherwise.
	Off *bool
}

// DropIn reports whether Claude Code merges a file of this name found in
// managed-settings.d: a name ending in ".json", compared with its letter
// case on every OS, that does not start with a dot.
func DropIn(name string) bool {
	return len(name) > len(".json") && strings.HasSuffix(name, ".json") && !strings.HasPrefix(name, ".")
}

// Ignored reports whether path is a file in managed-settings.d that
// Claude Code does not merge (DropIn rejects its name). Any other path,
// managed-settings.json included, is not ignored.
func Ignored(path string) bool {
	dropIn, name := place(path)
	return dropIn && !DropIn(name)
}

// ManagedOff returns the managed level's disableAllHooks and the file that
// decides it, from the managed settings files in any order. set is false
// when no file sets the key. A file that Ignored reports takes no part.
func ManagedOff(files []File) (off bool, path string, set bool) {
	type ranked struct {
		f      File
		dropIn bool
		name   string
	}
	var rs []ranked
	for _, f := range files {
		if Ignored(f.Path) {
			continue
		}
		dropIn, name := place(f.Path)
		rs = append(rs, ranked{f: f, dropIn: dropIn, name: name})
	}
	sort.SliceStable(rs, func(i, j int) bool {
		if rs[i].dropIn != rs[j].dropIn {
			return !rs[i].dropIn
		}
		return rs[i].dropIn && rs[i].name < rs[j].name
	})
	for _, r := range rs {
		if r.f.Off != nil {
			off, path, set = *r.f.Off, r.f.Path, true
		}
	}
	return off, path, set
}

// place reports whether path lies in a managed-settings.d directory, and
// its file name.
func place(path string) (dropIn bool, name string) {
	dir, name := split(path)
	_, dirName := split(dir)
	return strings.EqualFold(dirName, "managed-settings.d"), name
}

// split cuts a path at its last separator, / or \.
func split(p string) (dir, name string) {
	p = strings.TrimRight(p, `/\`)
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		return "", p
	}
	return p[:i], p[i+1:]
}
