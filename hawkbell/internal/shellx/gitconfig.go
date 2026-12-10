package shellx

import "strings"

// What a long option of "git config" means for the question "does this
// command line set a value".
const (
	gcFlag  uint8 = iota // nothing
	gcValue              // takes a value: the next word, unless "=value" is attached
	gcOther              // the command reads, lists, removes or edits instead of setting
)

type gitConfigOpt struct {
	name string
	kind uint8
}

// gitConfigOpts are the long options of "git config", of its classic form
// and of the get/set/unset/list subcommands of git 2.46 and later. The
// table is complete on purpose: git accepts any unambiguous prefix of a
// long option, and an option that takes a value takes the next word
// whatever it looks like ("--comment --get" is a comment, not a read), so
// a word can only be called an action after the options before it are
// read as git reads them. It is an array of plain structs so that linking
// the package builds nothing.
var gitConfigOpts = [...]gitConfigOpt{
	{"global", gcFlag}, {"system", gcFlag}, {"local", gcFlag}, {"worktree", gcFlag},
	{"file", gcValue}, {"blob", gcValue}, {"type", gcValue}, {"default", gcValue},
	{"comment", gcValue}, {"value", gcValue}, {"url", gcValue},
	{"get", gcOther}, {"get-all", gcOther}, {"get-regexp", gcOther}, {"get-urlmatch", gcOther},
	{"get-color", gcOther}, {"get-colorbool", gcOther}, {"unset", gcOther}, {"unset-all", gcOther},
	{"list", gcOther}, {"edit", gcOther}, {"rename-section", gcOther}, {"remove-section", gcOther},
	{"add", gcFlag}, {"replace-all", gcFlag}, {"all", gcFlag}, {"append", gcFlag},
	{"fixed-value", gcFlag}, {"bool", gcFlag}, {"int", gcFlag}, {"bool-or-int", gcFlag},
	{"bool-or-str", gcFlag}, {"path", gcFlag}, {"expiry-date", gcFlag}, {"null", gcFlag},
	{"name-only", gcFlag}, {"includes", gcFlag}, {"show-origin", gcFlag}, {"show-scope", gcFlag},
	{"show-names", gcFlag}, {"regexp", gcFlag},
}

// gitConfigLong returns the kind of a long option (given without its
// dashes), resolving an unambiguous abbreviation as git does. git stops
// with an error on an unknown or ambiguous name and sets nothing; such a
// name is read as a plain flag, so the line is at worst reported as a
// write that did not happen.
func gitConfigLong(name string) uint8 {
	if name == "" {
		return gcFlag
	}
	kind, n := gcFlag, 0
	for i := range gitConfigOpts {
		o := &gitConfigOpts[i]
		if o.name == name {
			return o.kind
		}
		if strings.HasPrefix(o.name, name) {
			kind = o.kind
			n++
		}
	}
	if n == 1 {
		return kind
	}
	return gcFlag
}

// gitConfigSkipOpts steps over the options at rest[i:] and returns the
// index of the first word that is not an option or an option's value.
// other reports an option that makes the command read, list, remove or
// edit. unsure reports an option the analysis could not resolve, whose
// meaning (and whether it takes the next word) is therefore unknown.
func gitConfigSkipOpts(rest []arg, i int) (next int, other, unsure bool) {
	for i < len(rest) {
		s := rest[i].s
		if s == "--" {
			i++
			break
		}
		if len(s) < 2 || s[0] != '-' {
			break
		}
		if rest[i].dyn {
			unsure = true
		}
		i++
		if s[1] != '-' {
			// Short options: -l and -e are actions, -f and -t take a
			// value (the rest of the word or the next word).
			for j := 1; j < len(s); j++ {
				switch s[j] {
				case 'l', 'e':
					other = true
				case 'f', 't':
					if j+1 == len(s) {
						i++
					}
					j = len(s)
				}
			}
			continue
		}
		name, _, attached := strings.Cut(s[2:], "=")
		switch gitConfigLong(name) {
		case gcValue:
			if !attached {
				i++
			}
		case gcOther:
			other = true
		}
	}
	if i > len(rest) {
		i = len(rest)
	}
	return i, other, unsure
}

// gitConfigWrite is what a "git config" command line sets.
type gitConfigWrite struct {
	name, val arg
	// alt is a second reading of the value, for the set subcommand when
	// options follow the name (see gitConfigSet).
	alt    arg
	hasAlt bool
}

// gitConfigSet reads the words after "git config" as git does and returns
// what the command sets. ok is false when it sets nothing: a read, a
// list, a removal, an edit, or a name without a value.
//
// git stops reading options at the first word that is not one, so in
// "git config core.fsmonitor /tmp/x.sh --get" the flag is a value pattern
// and the key is set, while "git config --get core.fsmonitor" reads. The
// subcommands of git 2.46 (get, set, unset, list, edit, rename-section,
// remove-section) are recognised as the first positional; older versions
// reject those words as key names, so reading them as subcommands hides
// nothing there.
//
// unsure is true when a word the analysis could not resolve stands where
// git reads an option or the name: the split of the remaining words
// cannot be trusted then, and the caller falls back to looking at all of
// them.
func gitConfigSet(rest []arg) (w gitConfigWrite, ok, unsure bool) {
	i, other, unsure := gitConfigSkipOpts(rest, 0)
	if unsure || i < len(rest) && rest[i].dyn {
		return w, false, true
	}
	if other || i >= len(rest) {
		return w, false, false
	}
	switch rest[i].s {
	case "get", "unset", "list", "edit", "rename-section", "remove-section":
		return w, false, false
	case "set":
		// Options, then the name and the value. Versions differ on
		// whether options may also follow the name, so the value is
		// read both ways: the word after the name, and the first word
		// after it that is not an option.
		rest = rest[i+1:]
		i, _, unsure = gitConfigSkipOpts(rest, 0)
		if unsure || i < len(rest) && rest[i].dyn {
			return w, false, true
		}
		if i+1 >= len(rest) {
			return w, false, false
		}
		w.name, w.val = rest[i], rest[i+1]
		if j, _, _ := gitConfigSkipOpts(rest, i+1); j > i+1 && j < len(rest) {
			w.alt, w.hasAlt = rest[j], true
		}
		return w, true, false
	}
	// Classic form: every word from the name on is positional. A name
	// alone is a read; a third word is a value pattern.
	if i+1 >= len(rest) {
		return w, false, false
	}
	w.name, w.val = rest[i], rest[i+1]
	return w, true, false
}

// gitExecKey reports whether k (lower-case) is a configuration key whose
// value git runs as a command without being asked to: on a status or diff
// an editor or agent runs in the background, on a fetch or a checkout.
// Aliases are judged by their value (gitAliasRuns).
func gitExecKey(k string) bool {
	switch k {
	case "core.fsmonitor", "core.sshcommand", "core.gitproxy", "uploadpack.packobjectshook":
		return true
	}
	return gitSubKey(k, "diff.", ".textconv") || gitSubKey(k, "diff.", ".command") ||
		gitSubKey(k, "filter.", ".clean") || gitSubKey(k, "filter.", ".smudge") || gitSubKey(k, "filter.", ".process")
}

// gitSubKey reports a key of the form <section><something><key>.
func gitSubKey(k, section, key string) bool {
	return len(k) > len(section)+len(key) && strings.HasPrefix(k, section) && strings.HasSuffix(k, key)
}

// gitConfigRuns reports whether setting key to val gives git a command to
// run. A value the analysis could not resolve counts.
func gitConfigRuns(key string, val arg) bool {
	k := strings.ToLower(key)
	if gitSubKey(k, "alias.", "") {
		return val.dyn || gitAliasRuns(val.s)
	}
	if !gitExecKey(k) {
		return false
	}
	if val.dyn {
		return true
	}
	switch {
	case k == "core.fsmonitor":
		// A boolean turns git's built-in file system monitor on or off;
		// any other value is the path of a hook to run.
		return !gitBool(val.s)
	case strings.HasPrefix(k, "filter.lfs."):
		return !gitLFSFilter(val.s)
	}
	return true
}

// gitBool reports a value git reads as a boolean: the usual words, an
// empty value or a whole number.
func gitBool(v string) bool {
	switch strings.ToLower(v) {
	case "", "true", "false", "yes", "no", "on", "off":
		return true
	}
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return true
}

// gitLFSFilter reports the filter commands "git lfs install" writes
// (git-lfs clean -- %f, git-lfs smudge -- %f, git-lfs filter-process, with
// or without --skip). git hands a filter value to a shell, so a value
// with anything a shell would act on is not one of them.
func gitLFSFilter(v string) bool {
	if strings.ContainsAny(v, ";|&`$()<>{}\\\"'\n\r") {
		return false
	}
	f := strings.Fields(v)
	if len(f) >= 2 && f[0] == "git" && f[1] == "lfs" {
		f = f[1:] // "git lfs clean" is the same program
	} else if len(f) < 1 || f[0] != "git-lfs" {
		return false
	}
	return len(f) >= 2 && (f[1] == "clean" || f[1] == "smudge" || f[1] == "filter-process")
}

// gitAliasRuns reports whether an alias value makes git run a command of
// the writer's choosing: a shell alias ("!cmd"), or a git command line
// that carries configuration or a program directory of its own
// (-c key=value, --config-env, --exec-path). Before the subcommand -c
// always sets configuration; after it, it does only for some subcommands
// (clone -c key=value), and for others it is an ordinary option (switch
// -c, commit -c HEAD), so there it counts only when a key=value follows.
func gitAliasRuns(v string) bool {
	v = strings.TrimLeft(v, " \t\r\n")
	if strings.HasPrefix(v, "!") {
		return true
	}
	words := strings.Fields(v)
	global := true
	for i, w := range words {
		w = strings.Trim(w, `"'`)
		switch {
		case w == "-c":
			if global || i+1 < len(words) && strings.Contains(words[i+1], "=") {
				return true
			}
		case strings.HasPrefix(w, "--config-env"), strings.HasPrefix(w, "--exec-path"):
			return true
		}
		if !strings.HasPrefix(w, "-") {
			global = false
		}
	}
	return false
}
