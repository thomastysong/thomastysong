package shellx

import (
	"strconv"
	"strings"
)

// How git uses the value of a configuration key that names a program.
const (
	gkNone      uint8 = iota
	gkRuns            // git runs it on its own (fetch, push, diff, merge, send-email): any value counts
	gkFSMonitor       // a boolean (the built-in monitor) or a hook git runs on every status
	gkFilter          // a clean, smudge or process filter; git lfs writes its own
	gkEditor          // an editor, or a merge or diff tool the user opens
	gkPager           // a pager or a display filter; pager.<cmd> may also be a boolean
	gkSigner          // a signing program, run by its path without a shell
	gkAskpass         // a password prompt, run by its path without a shell
	gkHelper          // a credential helper: "!" and a shell command, or a program path
	gkBang            // a command only after "!" (submodule.<name>.update)
	gkKeyCmd          // the command that lists the SSH signing key ("ssh-add -L")
)

// gitProgramKey returns how git uses the value of key k (lower-case).
func gitProgramKey(k string) uint8 {
	switch k {
	case "core.fsmonitor":
		return gkFSMonitor
	case "core.sshcommand", "core.gitproxy", "uploadpack.packobjectshook", "diff.external",
		"core.alternaterefscommand",
		"sendemail.sendmailcmd", "sendemail.tocmd", "sendemail.cccmd", "sendemail.headercmd":
		return gkRuns
	case "core.editor", "sequence.editor":
		return gkEditor
	case "core.pager", "interactive.difffilter":
		return gkPager
	case "gpg.program":
		return gkSigner
	case "core.askpass":
		return gkAskpass
	case "credential.helper":
		return gkHelper
	case "gpg.ssh.defaultkeycommand":
		return gkKeyCmd
	}
	switch {
	// A remote's uploadpack and receivepack run on every fetch from it
	// and push to it; diff and merge drivers on a diff or a merge of the
	// paths .gitattributes gives them.
	case gitSubKey(k, "remote.", ".uploadpack"), gitSubKey(k, "remote.", ".receivepack"),
		gitSubKey(k, "diff.", ".textconv"), gitSubKey(k, "diff.", ".command"),
		gitSubKey(k, "merge.", ".driver"), gitSubKey(k, "trailer.", ".cmd"), gitSubKey(k, "trailer.", ".command"),
		gitSubKey(k, "browser.", ".cmd"), gitSubKey(k, "man.", ".cmd"), gitSubKey(k, "guitool.", ".cmd"):
		return gkRuns
	case gitSubKey(k, "filter.", ".clean"), gitSubKey(k, "filter.", ".smudge"), gitSubKey(k, "filter.", ".process"):
		return gkFilter
	case gitSubKey(k, "mergetool.", ".cmd"), gitSubKey(k, "mergetool.", ".path"),
		gitSubKey(k, "difftool.", ".cmd"), gitSubKey(k, "difftool.", ".path"):
		return gkEditor
	case gitSubKey(k, "pager.", ""):
		return gkPager
	case gitSubKey(k, "gpg.", ".program"):
		return gkSigner
	case gitSubKey(k, "credential.", ".helper"):
		return gkHelper
	case gitSubKey(k, "submodule.", ".update"):
		return gkBang
	}
	return gkNone
}

// gitProgramRuns reports whether value v of key k, used as kind says,
// makes git run a program of the writer's choosing. Editors, pagers,
// signing programs and password prompts are set by hand all the time, so
// an ordinary one (gitOrdinary) does not count; a path in a temporary or a
// repository directory, an unknown program or a shell snippet does.
func gitProgramRuns(kind uint8, k, v string) bool {
	if kind != gkFSMonitor && gitNoop(v) {
		return false
	}
	switch kind {
	case gkFSMonitor:
		// A boolean turns git's built-in file system monitor on or off;
		// any other value is the path of a hook to run.
		return !gitBool(v)
	case gkFilter:
		if strings.HasPrefix(k, "filter.lfs.") {
			return !gitLFSFilter(v)
		}
		return true
	case gkRuns:
		return true
	case gkEditor:
		if strings.HasSuffix(k, ".path") {
			// mergetool.<tool>.path and difftool.<tool>.path are the path
			// of the tool's program, quoted where git uses it.
			return !gitOrdinaryProgram(strings.TrimSpace(v), gitEditorName)
		}
		return !gitOrdinary(v, gitEditorName, true, false)
	case gkPager:
		if strings.HasPrefix(k, "pager.") && gitBool(v) {
			return false // paging switched on or off
		}
		return !gitOrdinary(v, gitPagerName, false, true)
	case gkSigner:
		// git starts the program by its path with no shell, so the whole
		// value is the path ("C:\Program Files (x86)\GnuPG\bin\gpg.exe").
		return !gitOrdinaryProgram(strings.TrimSpace(v), gitSignerName)
	case gkAskpass:
		return !gitOrdinaryProgram(strings.TrimSpace(v), func(n string) bool { return strings.Contains(n, "askpass") })
	case gkHelper:
		s := strings.TrimSpace(v)
		if rest, ok := strings.CutPrefix(s, "!"); ok {
			return !gitVendorHelper(rest)
		}
		if !gitAbsPath(s) {
			return false // a name: git runs its own git-credential-<name>
		}
		return !gitOrdinary(s, func(n string) bool { return strings.HasPrefix(n, "git-credential-") }, false, false)
	case gkBang:
		return strings.HasPrefix(strings.TrimSpace(v), "!")
	case gkKeyCmd:
		return !gitOrdinary(v, func(n string) bool { return n == "ssh-add" }, false, false)
	}
	return false
}

// gitNoop reports a value that runs nothing of anyone's choosing: empty
// (which resets most of these keys) or a shell builtin that does nothing
// ("git config merge.ours.driver true", sequence.editor ":").
func gitNoop(v string) bool {
	switch strings.TrimSpace(v) {
	case "", "true", "false", ":":
		return true
	}
	return false
}

// maxGitProgramValue bounds the value gitOrdinary reads; a longer one is
// judged not ordinary.
const maxGitProgramValue = 1024

// gitOrdinary reports whether v, a command line git hands to a shell, only
// runs ordinary programs: one command (or, with pipes, a pipeline such as
// "diff-so-fancy | less --tabs=4 -RFX") whose program is named by isName
// and installed where programs are (gitOrdinaryProgram), with plain
// arguments (gitPlainArg). toolVars allows the variables git sets for a
// merge or diff tool ($LOCAL, $REMOTE, $MERGED, $BASE).
func gitOrdinary(v string, isName func(string) bool, toolVars, pipes bool) bool {
	cmds, ok := gitPlainCommands(v, toolVars)
	if !ok || len(cmds) == 0 || len(cmds) > 1 && !pipes {
		return false
	}
	for _, words := range cmds {
		if len(words) == 0 || !gitOrdinaryProgram(words[0], isName) {
			return false
		}
		name := gitProgramName(words[0])
		if !gitPlainArgs(name, words[1:]) {
			return false
		}
		if name == "sed" && !gitPlainSed(words[1:]) {
			return false
		}
	}
	return true
}

// gitPlainCommands splits v as sh would split a plain command line: words
// separated by blanks, quotes and backslash escapes removed, and commands
// separated by "|". ok is false when v holds anything else a shell acts on:
// a separator, "&", a redirection, a substitution, a variable (other than
// git's tool variables when toolVars), a glob, a comment or a newline.
func gitPlainCommands(v string, toolVars bool) (cmds [][]string, ok bool) {
	if len(v) > maxGitProgramValue {
		return nil, false
	}
	var words []string
	var cur strings.Builder
	inWord := false
	end := func() {
		if inWord {
			words = append(words, cur.String())
			cur.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch c {
		case ' ', '\t':
			end()
		case '|':
			end()
			if len(words) == 0 || i+1 < len(v) && v[i+1] == '|' {
				return nil, false
			}
			cmds = append(cmds, words)
			words = nil
		case '\'':
			j := strings.IndexByte(v[i+1:], '\'')
			if j < 0 {
				return nil, false
			}
			cur.WriteString(v[i+1 : i+1+j])
			inWord = true
			i += j + 1
		case '"':
			j := i + 1
			for ; j < len(v) && v[j] != '"'; j++ {
				switch v[j] {
				case '`':
					return nil, false
				case '\\':
					// Inside double quotes a backslash escapes only $ ` " \
					// and a newline; before anything else it stays
					// ("C:\Program Files\...").
					if j+1 < len(v) && strings.IndexByte("$`\"\\\n", v[j+1]) >= 0 {
						return nil, false
					}
				case '$':
					n := gitToolVar(v[j:], toolVars)
					if n == 0 {
						return nil, false
					}
					cur.WriteString(v[j : j+n])
					j += n - 1
					continue
				}
				cur.WriteByte(v[j])
			}
			if j >= len(v) {
				return nil, false
			}
			inWord = true
			i = j
		case '$':
			n := gitToolVar(v[i:], toolVars)
			if n == 0 {
				return nil, false
			}
			cur.WriteString(v[i : i+n])
			inWord = true
			i += n - 1
		case '\\':
			// Outside quotes a backslash makes the next character a
			// plain one ("C:/Program\ Files/...").
			if i+1 >= len(v) || v[i+1] == '\n' || v[i+1] == '\r' {
				return nil, false
			}
			cur.WriteByte(v[i+1])
			inWord = true
			i++
		case ';', '&', '<', '>', '(', ')', '`', '\n', '\r', '*', '?', '[', '#', '{', '}':
			if c == '#' && inWord {
				cur.WriteByte(c) // only a comment at the start of a word
				continue
			}
			return nil, false
		default:
			cur.WriteByte(c)
			inWord = true
		}
		if len(words) > 64 {
			return nil, false
		}
	}
	end()
	if len(words) == 0 {
		return nil, false
	}
	return append(cmds, words), true
}

// gitToolVar returns the length of the git tool variable s starts with
// ($LOCAL, ${REMOTE}, ...), or 0.
func gitToolVar(s string, allowed bool) int {
	if !allowed {
		return 0
	}
	for _, n := range [...]string{"LOCAL", "REMOTE", "MERGED", "BASE"} {
		switch {
		case strings.HasPrefix(s, "${"+n+"}"):
			return len(n) + 3
		case strings.HasPrefix(s, "$"+n) && (len(s) == len(n)+1 || !isIdentByte(s[len(n)+1])):
			return len(n) + 1
		}
	}
	return 0
}

// gitRunOptions are option prefixes, in any program, that make it run a
// command or load code: a pager of its own (bat, delta --pager), an
// evaluated expression or script, an editor's start-up command or server
// commands, an extension to install, a key binding file of less (which can
// set LESSOPEN) or a log file it writes.
var gitRunOptions = [...]string{"--pager", "--exec", "--eval", "--command", "--cmd", "--script", "--load", "--funcall",
	"--batch", "--listen", "--remote-send", "--remote-expr", "--install-extension", "--extensions-dir",
	"--user-data-dir", "--inspect", "--lesskey", "--log-file", "--rcfile", "--init"}

// gitViSafe are the vi and Vim short options that neither run commands nor
// read a script: -c, -S, -s, -u and the rest are not among them.
const gitViSafe = "fgnbRMmNXdoOpyZeElLrAFHVhv0123456789"

// gitPlainArgs reports arguments that only set options or name files: no
// shell escape ("!" of vi and less), no "+command" other than a line
// number, no Lisp form, none of gitRunOptions, and none of the short
// options that make vi run a command (-c, -S, -s, -u), emacs load or
// evaluate code (-l, -f, -e), emacsclient start another editor (-a, unless
// empty) or less read a key file or write a log (-k, -o, -O).
func gitPlainArgs(prog string, args []string) bool {
	for i := 0; i < len(args); i++ {
		w := args[i]
		if strings.ContainsAny(w, "!()`") {
			return false
		}
		if strings.HasPrefix(w, "+") {
			if w == "+startinsert" || len(w) > 1 && strings.Trim(w[1:], "0123456789") == "" {
				continue
			}
			return false
		}
		l := strings.ToLower(w)
		for _, p := range gitRunOptions {
			if strings.HasPrefix(l, p) {
				return false
			}
		}
		short := len(w) > 1 && w[0] == '-' && w[1] != '-'
		switch prog {
		case "vi", "vim", "nvim", "gvim", "mvim", "vimx", "view", "ex", "nvim-qt", "neovide", "vimdiff", "nvimdiff", "gvimdiff":
			if (w == "-u" || w == "-U") && i+1 < len(args) && (args[i+1] == "NONE" || args[i+1] == "NORC" || args[i+1] == "DEFAULTS") {
				i++ // no start-up file at all
				continue
			}
			if short && strings.Trim(w[1:], gitViSafe) != "" {
				return false
			}
		case "nvr":
			if short && strings.HasPrefix(w, "-c") {
				return false
			}
		case "emacs", "emacsclient", "xemacs":
			switch {
			case w == "-a" && i+1 < len(args) && args[i+1] == "":
				i++ // start the Emacs daemon when none runs
			case w == "--alternate-editor=":
			case w == "-l", w == "-f", w == "-e", w == "-a", strings.HasPrefix(w, "--alternate-editor"):
				return false
			}
		case "less":
			if short && strings.ContainsAny(w[1:], "kOo") {
				return false
			}
		}
	}
	return true
}

// gitPlainSed reports sed arguments that only edit text: options that do
// not write or run anything, and scripts of s///, d and p commands with
// numeric or $ addresses and the substitution flags g, p, i, I and a
// count. "sed -i 's/^pick/fixup/'" as sequence.editor is how a rebase is
// scripted; the e command, the e flag and the w command are not plain.
func gitPlainSed(args []string) bool {
	script := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		switch {
		case w == "-e" || w == "--expression":
			if i+1 >= len(args) || !gitSedScript(args[i+1]) {
				return false
			}
			script = true
			i++
		case strings.HasPrefix(w, "--expression="):
			if !gitSedScript(w[len("--expression="):]) {
				return false
			}
			script = true
		case w == "-i" || strings.HasPrefix(w, "-i.") || w == "--in-place" || strings.HasPrefix(w, "--in-place=") ||
			w == "-E" || w == "-r" || w == "-n" || w == "-s" || w == "-z" || w == "-u" ||
			w == "--regexp-extended" || w == "--quiet" || w == "--silent" || w == "--separate" || w == "--null-data":
		case strings.HasPrefix(w, "-"):
			return false
		case w == "" && i > 0 && args[i-1] == "-i":
			// BSD sed: -i '' edits in place with no backup.
		default:
			if script || !gitSedScript(w) {
				return false
			}
			script = true
		}
	}
	return script
}

// gitSedScript reports a sed script made of "s/re/text/flags", "d" and "p"
// commands separated by ";", each with an optional numeric, $ or numeric
// range address.
func gitSedScript(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for s != "" {
		s = strings.TrimLeft(s, " ")
		// Address: N, $, N,M, N,$.
		for s != "" && (s[0] >= '0' && s[0] <= '9' || s[0] == '$' || s[0] == ',') {
			s = s[1:]
		}
		if s == "" {
			return false
		}
		switch s[0] {
		case 'd', 'p':
			s = s[1:]
		case 's':
			if len(s) < 2 || s[1] != '/' {
				return false
			}
			rest := s[2:]
			for part := 0; part < 2; part++ {
				j := 0
				for ; j < len(rest) && rest[j] != '/'; j++ {
					if rest[j] == '\\' {
						j++
					}
				}
				if j >= len(rest) {
					return false
				}
				rest = rest[j+1:]
			}
			for rest != "" && strings.IndexByte("gpiI0123456789", rest[0]) >= 0 {
				rest = rest[1:]
			}
			s = rest
		default:
			return false
		}
		s = strings.TrimLeft(s, " ")
		if s == "" {
			return true
		}
		if s[0] != ';' {
			return false
		}
		s = s[1:]
	}
	return false
}

// gitOrdinaryProgram reports whether p names a program isName accepts,
// either by its name alone (found on PATH) or by an absolute path outside a
// temporary directory and outside a repository's .git directory.
func gitOrdinaryProgram(p string, isName func(string) bool) bool {
	if p == "" || !isName(gitProgramName(p)) {
		return false
	}
	if !strings.ContainsAny(p, `/\`) {
		return true
	}
	if !gitAbsPath(p) && !strings.HasPrefix(p, "~/") {
		return false // relative to wherever git happens to run
	}
	l := "/" + strings.ToLower(strings.ReplaceAll(p, `\`, "/")) + "/"
	for _, d := range [...]string{"/tmp/", "/var/tmp/", "/dev/shm/", "/private/tmp/", "/private/var/folders/",
		"/appdata/local/temp/", "/windows/temp/", "/.git/", "/../"} {
		if strings.Contains(l, d) {
			return false
		}
	}
	return !strings.HasPrefix(p, `\\`) && !strings.HasPrefix(p, "//")
}

// gitProgramName is the lower-case base name of program path p without a
// Windows executable extension.
func gitProgramName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	p = strings.ToLower(p)
	for _, ext := range [...]string{".exe", ".cmd", ".bat", ".com"} {
		if strings.HasSuffix(p, ext) {
			return p[:len(p)-len(ext)]
		}
	}
	return p
}

// gitAbsPath reports a path git treats as absolute: rooted at "/" or "\",
// or a drive path (is_absolute_path on Windows).
func gitAbsPath(v string) bool {
	switch {
	case strings.HasPrefix(v, "/"), strings.HasPrefix(v, `\`):
		return true
	case len(v) >= 3 && v[1] == ':' && (v[2] == '\\' || v[2] == '/'):
		c := v[0] | 0x20
		return c >= 'a' && c <= 'z'
	}
	return false
}

// gitVendorHelper reports the shell credential helpers that the GitHub
// and GitLab command-line tools and the AWS CLI write for themselves
// ("!/usr/bin/gh auth git-credential", "!aws codecommit credential-helper
// $@").
func gitVendorHelper(cmd string) bool {
	cmd = strings.TrimSpace(cmd)
	tail := ""
	if strings.HasSuffix(cmd, " $@") {
		cmd, tail = strings.TrimSuffix(cmd, " $@"), "$@"
	}
	cmds, ok := gitPlainCommands(cmd, false)
	if !ok || len(cmds) != 1 {
		return false
	}
	w := cmds[0]
	switch {
	case !gitOrdinaryProgram(w[0], func(n string) bool { return n == "gh" || n == "glab" || n == "aws" }):
		return false
	case gitProgramName(w[0]) == "aws":
		return len(w) == 3 && w[1] == "codecommit" && w[2] == "credential-helper"
	}
	return tail == "" && len(w) == 3 && w[1] == "auth" && w[2] == "git-credential"
}

// gitEditorName reports editors and merge or diff tools people set as
// core.editor, sequence.editor or a mergetool/difftool command, and the
// non-interactive stand-ins a scripted rebase uses (cat, sed).
func gitEditorName(n string) bool {
	switch n {
	case "vi", "vim", "nvim", "gvim", "mvim", "vimx", "view", "nvim-qt", "neovide", "nvr", "nano", "pico", "micro",
		"emacs", "emacsclient", "xemacs", "mg", "jed", "joe", "ne", "kak", "hx", "helix", "ed",
		"code", "code-insiders", "codium", "vscodium", "cursor", "windsurf", "subl", "sublime_text", "atom", "mate",
		"bbedit", "zed", "zeditor", "idea", "idea64", "webstorm", "webstorm64", "pycharm", "pycharm64", "goland",
		"goland64", "clion", "clion64", "rider", "rider64", "phpstorm", "phpstorm64", "rubymine", "rubymine64",
		"charm", "fleet", "gedit", "gnome-text-editor", "kate", "kwrite", "mousepad", "pluma", "xed", "geany",
		"leafpad", "featherpad", "notepad", "notepad++", "notepad2", "notepad3", "wordpad", "textmate",
		"meld", "kdiff3", "vimdiff", "nvimdiff", "gvimdiff", "opendiff", "p4merge", "bcompare", "bcomp",
		"tortoisemerge", "tortoisegitmerge", "tortoisegitudiff", "winmergeu", "winmerge", "smerge",
		"sublime_merge", "diffmerge", "sgdm", "kompare", "xxdiff", "tkdiff", "diffuse", "ksdiff", "difft",
		"delta", "icdiff", "araxis", "compare", "deltawalker", "codecompare", "ecmerge", "guiffy",
		"git-interactive-rebase-tool", "interactive-rebase-tool", "cat", "sed":
		return true
	}
	return false
}

// gitPagerName reports pagers and the display filters used as pagers.
func gitPagerName(n string) bool {
	switch n {
	case "less", "more", "most", "pg", "lv", "cat", "bat", "batcat", "delta", "git-delta", "diff-so-fancy",
		"diff-highlight", "ydiff", "riff", "moar", "moor", "ov", "nvimpager", "vimpager", "page":
		return true
	}
	return false
}

// gitSignerName reports the signing programs gpg.program and
// gpg.<format>.program name.
func gitSignerName(n string) bool {
	switch n {
	case "gpg", "gpg2", "gpgsm", "gpg-sq", "ssh-keygen", "op-ssh-sign", "op-ssh-sign-wsl", "smimesign", "gitsign":
		return true
	}
	return false
}

// gitRunConfigCap bounds the GIT_CONFIG_<n> pairs and GIT_CONFIG_PARAMETERS
// items read for one git command.
const gitRunConfigCap = 16

// gitOneRunConfig reports whether a setting that applies to this one git
// run makes git run a program of the writer's choosing (gitConfigRuns):
// -c key=value and --config-env before the subcommand, and the
// GIT_CONFIG_COUNT, GIT_CONFIG_KEY_<n> and GIT_CONFIG_VALUE_<n> or
// GIT_CONFIG_PARAMETERS environment variables. A value the analysis
// cannot see (an unresolved expansion, or an environment variable the
// command line does not set) counts, as it does for "git config".
func (a *analyzer) gitOneRunConfig(c *simple, args []arg) bool {
	for i := 0; i < len(args); i++ {
		s := args[i].s
		if args[i].dyn || s == "--" || !strings.HasPrefix(s, "-") {
			break // the subcommand, after which -c is the subcommand's own option
		}
		switch {
		case s == "-c" && i+1 < len(args):
			i++
			if k, v, ok := strings.Cut(args[i].s, "="); ok && a.gitSetRuns(k, arg{s: v, dyn: args[i].dyn}) {
				return true
			}
		case s == "--config-env" && i+1 < len(args):
			i++
			if a.gitConfigEnvRuns(c, args[i].s) {
				return true
			}
		case strings.HasPrefix(s, "--config-env="):
			if a.gitConfigEnvRuns(c, s[len("--config-env="):]) {
				return true
			}
		case gitGlobalTakesValue(s):
			i++
		}
	}
	if cnt, ok := a.gitEnvVar(c, "GIT_CONFIG_COUNT"); ok {
		n := gitRunConfigCap
		if !cnt.dyn {
			v, err := strconv.Atoi(strings.TrimSpace(cnt.s))
			if err != nil || v < 0 {
				v = 0 // git refuses to run
			}
			n = min(v, gitRunConfigCap)
		}
		for j := 0; j < n; j++ {
			k, ok := a.gitEnvVar(c, "GIT_CONFIG_KEY_"+strconv.Itoa(j))
			if !ok || k.dyn {
				continue
			}
			v, ok := a.gitEnvVar(c, "GIT_CONFIG_VALUE_"+strconv.Itoa(j))
			if !ok {
				v.dyn = true
			}
			if a.gitSetRuns(k.s, v) {
				return true
			}
		}
	}
	if p, ok := a.gitEnvVar(c, "GIT_CONFIG_PARAMETERS"); ok && !p.dyn {
		for _, kv := range gitConfigParams(p.s) {
			if gitConfigRuns(kv[0], arg{s: kv[1]}) {
				return true
			}
		}
	}
	return false
}

// gitSetRuns is gitConfigRuns for a value on this command line, judging
// also the default an unset variable falls back to: the tokeniser reads
// "${PAGER:-/tmp/p}" as "$PAGER" and notes "/tmp/p" as where it lands.
func (a *analyzer) gitSetRuns(key string, val arg) bool {
	if gitConfigRuns(key, val) {
		return true
	}
	if !val.dyn {
		return false
	}
	for _, v := range a.unsetAs[val.s] {
		if v != "" && !strings.ContainsAny(v, "$`") && gitConfigRuns(key, arg{s: v}) {
			return true
		}
	}
	return false
}

// gitConfigEnvRuns judges --config-env key=ENVVAR: the value is that of
// the environment variable.
func (a *analyzer) gitConfigEnvRuns(c *simple, w string) bool {
	k, name, ok := strings.Cut(w, "=")
	if !ok {
		return false // git refuses to run
	}
	v, ok := a.gitEnvVar(c, name)
	if !ok {
		v = arg{dyn: true}
	}
	return gitConfigRuns(k, v)
}

// gitEnvVar returns an environment variable as the command sees it: set in
// front of the command, or earlier on the command line.
func (a *analyzer) gitEnvVar(c *simple, name string) (arg, bool) {
	for i := len(c.env) - 1; i >= 0; i-- {
		if c.env[i].name == name {
			return c.env[i].val, true
		}
	}
	if v, ok := a.getVar(name); ok {
		return arg{s: v.s, dyn: !v.static}, true
	}
	return arg{}, false
}

// gitConfigParams reads GIT_CONFIG_PARAMETERS the way git writes it:
// single-quoted items separated by spaces, 'key'='value' or 'key=value',
// a quote inside written the way a shell writes one in single quotes
// (close, backslash and quote, open). Reading stops at anything else.
func gitConfigParams(s string) [][2]string {
	if len(s) > 4096 {
		s = s[:4096]
	}
	i := 0
	quoted := func() (string, bool) {
		var b strings.Builder
		for i < len(s) && s[i] == '\'' {
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return "", false
			}
			b.WriteString(s[i+1 : i+1+j])
			i += j + 2
			if !strings.HasPrefix(s[i:], "\\'") {
				return b.String(), true
			}
			b.WriteByte('\'')
			i += 2
		}
		return b.String(), true
	}
	var out [][2]string
	for len(out) < gitRunConfigCap {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n') {
			i++
		}
		if i >= len(s) || s[i] != '\'' {
			break
		}
		item, ok := quoted()
		if !ok {
			break
		}
		if i < len(s) && s[i] == '=' {
			i++
			v := ""
			if i < len(s) && s[i] == '\'' {
				if v, ok = quoted(); !ok {
					break
				}
			}
			out = append(out, [2]string{item, v})
			continue
		}
		k, v, _ := strings.Cut(item, "=")
		out = append(out, [2]string{k, v})
	}
	return out
}
