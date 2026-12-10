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
// value names a program git runs: on a status or diff an editor or agent
// runs in the background, on a fetch, a checkout, a merge or a signed
// commit, or when the user opens an editor, a pager or a merge tool
// (gitProgramKey). Aliases are judged by their value (gitAliasRuns).
func gitExecKey(k string) bool {
	return gitProgramKey(k) != gkNone
}

// gitSubKey reports a key of the form <section><something><key>.
func gitSubKey(k, section, key string) bool {
	return len(k) > len(section)+len(key) && strings.HasPrefix(k, section) && strings.HasSuffix(k, key)
}

// gitConfigRuns reports whether setting key to val gives git a command to
// run (gitProgramRuns). A value the analysis could not resolve counts.
func gitConfigRuns(key string, val arg) bool {
	k := strings.ToLower(key)
	if gitSubKey(k, "alias.", "") {
		return val.dyn || gitAliasRuns(val.s)
	}
	kind := gitProgramKey(k)
	if kind == gkNone {
		return false
	}
	if val.dyn {
		// The user's own editor or pager from the environment
		// ("git config --global core.editor "$EDITOR"", or
		// "${EDITOR:-vim}") is the ordinary choice; a variable the command
		// line sets is resolved and judged by its value instead, and the
		// default of an unset one by gitSetRuns.
		if kind == gkEditor || kind == gkPager {
			if def, ok := gitUserProgramVar(val.s); ok {
				return def != "" && gitProgramRuns(kind, k, def)
			}
		}
		return true
	}
	return gitProgramRuns(kind, k, val.s)
}

// gitUserProgramVar reports a value that is only the user's editor or
// pager variable, unresolved: $EDITOR, ${EDITOR}, or ${EDITOR:-default}
// and ${EDITOR-default}, whose default it returns.
func gitUserProgramVar(s string) (def string, ok bool) {
	name := ""
	switch {
	case strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}"):
		name = s[2 : len(s)-1]
		if i := strings.IndexByte(name, '-'); i >= 0 {
			name, def = strings.TrimSuffix(name[:i], ":"), name[i+1:]
		}
	case strings.HasPrefix(s, "$"):
		name = s[1:]
	}
	switch name {
	case "EDITOR", "VISUAL", "PAGER", "GIT_EDITOR", "GIT_PAGER":
		return def, true
	}
	return "", false
}

// GitConfigRuns reports whether setting the git configuration key to value
// makes git run a program of the writer's choosing: a hook, a driver or
// filter, a shell alias, a credential helper, or an editor, pager, signing
// program or password prompt that is not an ordinary one. It is the
// judgement the shell analysis makes for "git config", for package
// features to make on configuration files written by a file tool.
func GitConfigRuns(key, value string) bool {
	return gitConfigRuns(key, arg{s: value})
}

// gitBool reports a value git reads as a boolean (git_parse_maybe_bool):
// the usual words, an empty value or a number gitInt accepts. git takes
// any other value of core.fsmonitor, "08" and "3000000000" included, as
// the hook to run.
func gitBool(v string) bool {
	switch strings.ToLower(v) {
	case "", "true", "false", "yes", "no", "on", "off":
		return true
	}
	return gitInt(v)
}

// gitInt reports whether git_parse_int accepts v: strtoimax in base 0
// (leading space and sign skipped, 0x for hex, a leading 0 for octal),
// then nothing or one of k, m, g in either case, and the scaled value
// within a 32-bit int.
func gitInt(v string) bool {
	i := 0
	for i < len(v) && (v[i] == ' ' || v[i] >= '\t' && v[i] <= '\r') {
		i++
	}
	if i < len(v) && (v[i] == '+' || v[i] == '-') {
		i++
	}
	base := uint64(10)
	switch {
	case i+2 < len(v) && v[i] == '0' && (v[i+1] == 'x' || v[i+1] == 'X') && hexVal(v[i+2]) < 16:
		base = 16
		i += 2
	case i < len(v) && v[i] == '0':
		base = 8
	}
	start := i
	var n uint64
	for ; i < len(v); i++ {
		d := hexVal(v[i])
		if d >= base {
			break
		}
		if n <= 1<<32 {
			n = n*base + d
		}
	}
	if i == start {
		return false
	}
	var factor uint64
	switch strings.ToLower(v[i:]) {
	case "":
		factor = 1
	case "k":
		factor = 1 << 10
	case "m":
		factor = 1 << 20
	case "g":
		factor = 1 << 30
	default:
		return false
	}
	return n <= (1<<31-1)/factor
}

// hexVal is the value of a hex digit, or 16 for any other byte.
func hexVal(c byte) uint64 {
	switch {
	case c >= '0' && c <= '9':
		return uint64(c - '0')
	case c >= 'a' && c <= 'f':
		return uint64(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return uint64(c-'A') + 10
	}
	return 16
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
// the writer's choosing: a shell alias ("!cmd"), a git command line
// that carries configuration or a program directory of its own
// (-c key=value, --config-env, --exec-path), or a subcommand handed a
// command by an option or operand (gitSubRuns). Before the subcommand -c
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
	sub := -1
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
		if global && !strings.HasPrefix(w, "-") && (i == 0 || !gitGlobalTakesValue(words[i-1])) {
			global = false
			sub = i
		}
	}
	if sub < 0 {
		return false
	}
	args := make([]string, 0, len(words)-sub-1)
	for _, w := range words[sub+1:] {
		args = append(args, strings.Trim(w, `"'`))
	}
	return gitSubRuns(strings.Trim(words[sub], `"'`), args)
}

// gitGlobalTakesValue reports a git option, written before the subcommand,
// whose value is the next word.
func gitGlobalTakesValue(w string) bool {
	switch strings.Trim(w, `"'`) {
	case "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env", "--exec-path":
		return true
	}
	return false
}

// gitSubRuns reports whether git subcommand sub, given args, runs a
// command named in them: the upload or receive pack of a fetch, clone,
// ls-remote, archive or push (git starts it as a program), rebase -x,
// difftool -x, grep -O<pager>, submodule foreach, bisect run and the
// filters of filter-branch. An option that needs the command and has none
// takes it from whoever runs the alias, so it does not count.
func gitSubRuns(sub string, args []string) bool {
	// valued reports option long (--name, with =value or the next word)
	// or short (-x, with the value attached or the next word).
	valued := func(long, short string) bool {
		for i, w := range args {
			if long != "" && (w == long && i+1 < len(args) || strings.HasPrefix(w, long+"=") && len(w) > len(long)+1) {
				return true
			}
			if short != "" && !strings.HasPrefix(w, "--") && strings.HasPrefix(w, "-") && len(w) > 1 &&
				(strings.HasPrefix(w, short) && len(w) > len(short) || strings.HasSuffix(w, short[1:]) && i+1 < len(args)) {
				return true
			}
		}
		return false
	}
	// operandAfter reports a word that is not an option after word kw.
	operandAfter := func(kw string) bool {
		seen := false
		for _, w := range args {
			if !seen {
				seen = w == kw
				continue
			}
			if !strings.HasPrefix(w, "-") {
				return true
			}
		}
		return false
	}
	switch sub {
	case "clone":
		return valued("--upload-pack", "-u")
	case "fetch", "pull":
		return valued("--upload-pack", "")
	case "ls-remote", "fetch-pack":
		return valued("--upload-pack", "") || valued("--exec", "")
	case "archive":
		return valued("--exec", "")
	case "push", "send-pack":
		return valued("--receive-pack", "") || valued("--exec", "")
	case "rebase":
		return valued("--exec", "-x")
	case "difftool":
		return valued("--extcmd", "-x")
	case "grep":
		for _, w := range args {
			if strings.HasPrefix(w, "-O") && len(w) > 2 || strings.HasPrefix(w, "--open-files-in-pager=") && len(w) > len("--open-files-in-pager=") {
				return true
			}
		}
	case "submodule":
		return operandAfter("foreach")
	case "bisect":
		return len(args) > 0 && args[0] == "run" && operandAfter("run")
	case "filter-branch":
		for _, f := range [...]string{"--setup", "--env-filter", "--tree-filter", "--index-filter", "--parent-filter",
			"--msg-filter", "--commit-filter", "--tag-name-filter"} {
			if valued(f, "") {
				return true
			}
		}
	}
	return false
}
