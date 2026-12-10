package shellx

import (
	"strconv"
	"strings"
)

// wrapDef is the table form of a wrapper: options, then optionally some
// positionals, then the wrapped command.
type wrapDef struct {
	spec    *optSpec
	skip    int  // positionals consumed before the command (timeout DURATION)
	bg      bool // the wrapper detaches the command
	reparse bool // the remaining words are one shell string (watch)
	noStdin bool // the wrapped command does not read the wrapper's stdin
	pre     func(a *analyzer, c *simple, o *opts) bool
}

func tableWrap(d wrapDef) wrapper {
	return func(a *analyzer, c *simple, in flow) (flow, int) {
		sp := d.spec
		if sp == nil {
			sp = &optSpec{}
		}
		cp := *sp
		cp.posStop = true
		o := parseOpts(c.rest(), &cp)
		if d.pre != nil && !d.pre(a, c, &o) {
			return noFlow(), wrapNone
		}
		if d.bg {
			a.f.Background = true
		}
		if len(o.pos) <= d.skip {
			// "xargs nice", "xargs timeout 30": the command comes from
			// the words xargs appends.
			a.tailCommand(c)
			return noFlow(), wrapNone
		}
		rest := o.pos[d.skip:]
		if d.reparse {
			return a.sub(joinArgs(rest), Posix, OriginWrapper, c.depth+1, noFlow()), wrapReparsed
		}
		return a.runInnerEnv(c, rest, c.env, c.cleanEnv, in, !d.noStdin, false), wrapDelegated
	}
}

func registerWrappers() {
	plain := tableWrap(wrapDef{})
	registerWrap(plain, "builtin", "winpty", "busybox", "toybox", "eatmydata", "chronic", "unbuffer", "rlwrap", "dumb-init", "tini")
	registerWrap(tableWrap(wrapDef{bg: true}), "nohup", "setsid", "daemonize")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "n", long: longSet{"--adjustment"}}}), "nice")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "cnpPu", long: longSet{"--class", "--classdata", "--pid", "--pgid", "--uid"}}}), "ionice")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "ioe", long: longSet{"--input", "--output", "--error"}}}), "stdbuf")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "fo", long: longSet{"--format", "--output"}}}), "time", "gtime")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "ks", long: longSet{"--kill-after", "--signal"}}, skip: 1}), "timeout", "gtimeout")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{long: longSet{"--userspec", "--groups"}}, skip: 1}), "chroot")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "SG", long: longSet{"--setuid", "--setgid", "--propagation", "--setgroups", "--map-user", "--map-group", "--root", "--wd"}}}), "unshare")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "tSGW", long: longSet{"--target", "--setuid", "--setgid", "--wdns"}}, pre: func(a *analyzer, c *simple, o *opts) bool {
		// Entering the namespaces of PID 1 from a container is a host escape.
		if t, ok := o.get("-t", "--target"); ok && t.s == "1" {
			a.priv("docker_privileged")
		}
		return true
	}}), "nsenter")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "eopsuaPSXEbI", long: longSet{"--output", "--trace", "--attach"}}}), "strace", "ltrace")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "tw"}}), "caffeinate")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{oneDash: true, long: longSet{"-e", "-d"}}}), "arch")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "nsfep", long: longSet{"--server-num", "--server-args", "--error-file", "--auth-file", "--xauth-protocol"}}}), "xvfb-run")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "f"}}), "proxychains", "proxychains4")
	registerWrap(tableWrap(wrapDef{pre: func(a *analyzer, c *simple, o *opts) bool {
		a.nettool("tor")
		return true
	}}), "torsocks", "torify")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "a"}}), "exec")
	registerWrap(tableWrap(wrapDef{pre: func(a *analyzer, c *simple, o *opts) bool {
		// "command -v x" looks x up; it does not run it.
		return !o.has("-v", "-V")
	}}), "command")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "pfdP"}}), "sshpass")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "n", long: longSet{"--interval"}}, reparse: true, noStdin: true}), "watch")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "ugCh", long: longSet{"--user", "--group", "--chdir", "--host"}}, pre: func(a *analyzer, c *simple, o *opts) bool {
		a.sudo()
		return true
	}}), "pkexec", "gsudo", "run0")
	registerWrap(tableWrap(wrapDef{spec: &optSpec{short: "Cu"}, pre: func(a *analyzer, c *simple, o *opts) bool {
		a.sudo()
		return true
	}}), "doas")

	registerWrap(wrapSudo, "sudo", "sudoedit")
	registerWrap(wrapEnv, "env")
	registerWrap(wrapXargs, "xargs", "gxargs")
	registerWrap(wrapFind, "find", "gfind", "fd", "fdfind")
	registerWrap(wrapSu, "su", "runuser")
	registerWrap(wrapSSH, "ssh", "autossh", "mosh")
	registerWrap(wrapFlock, "flock")
	registerWrap(wrapScript, "script")
	registerWrap(wrapParallel, "parallel")
	registerWrap(wrapDocker, "docker", "podman", "nerdctl")
	registerWrap(wrapKubectl, "kubectl", "oc")
	// poetry and conda are package managers first; install.go routes their
	// "run" subcommand here.
	registerWrap(wrapRunner, "pipenv", "bundle", "hatch", "pdm",
		"mise", "op", "doppler", "aws-vault", "direnv", "dotenv", "infisical", "chamber", "nix-shell", "nix")
	registerWrap(wrapStart, "start")
	registerWrap(wrapCall, "call")
	registerWrap(wrapPsexec, "psexec", "psexec64", "paexec")
	registerWrap(wrapWSL, "wsl")
	registerWrap(wrapRunas, "runas")
	registerWrap(wrapForfiles, "forfiles")
}

var sudoSpec = &optSpec{
	short: "ugUpCDrtThR",
	long: longSet{"--user", "--group", "--other-user", "--prompt", "--close-from", "--chdir", "--role",
		"--type", "--command-timeout", "--host", "--chroot"},
	posStop: true,
}

func wrapSudo(a *analyzer, c *simple, in flow) (flow, int) {
	a.sudo()
	o := parseOpts(c.rest(), sudoSpec)
	if o.has("-l", "--list", "-v", "--validate", "-k", "-K", "-V", "--version") && len(o.pos) == 0 {
		return noFlow(), wrapNone
	}
	pos := o.pos
	// sudo accepts VAR=value before the command.
	for len(pos) > 0 {
		name, _, ok := splitAssign(pos[0].s)
		if !ok {
			break
		}
		a.envAssign(name)
		pos = pos[1:]
	}
	if c.name == "sudoedit" || o.has("-e", "--edit") {
		for _, p := range pos {
			a.write(p.s)
		}
		return noFlow(), wrapNone
	}
	if len(pos) == 0 {
		if c.tailT != 0 {
			// "xargs sudo", "xargs sudo -s": the appended words are the
			// command (with -s or -i, the shell's -c string).
			a.tailCommand(c)
			return noFlow(), wrapNone
		}
		if o.has("-s", "--shell", "-i", "--login") && (in.piped || c.hasIn || c.stdin != nil) {
			// The shell sudo starts reads its program from stdin.
			return a.runInner(c, []arg{{s: "sh"}}, in, true, false), wrapDelegated
		}
		return noFlow(), wrapNone
	}
	return a.runInner(c, pos, in, true, false), wrapDelegated
}

// splitAssign parses NAME=value where NAME is a valid variable name.
func splitAssign(s string) (name, val string, ok bool) {
	i := strings.IndexByte(s, '=')
	if i <= 0 {
		return "", "", false
	}
	for j := 0; j < i; j++ {
		if !isIdentByte(s[j]) || (j == 0 && s[j] >= '0' && s[j] <= '9') {
			return "", "", false
		}
	}
	return s[:i], s[i+1:], true
}

var envSpec = &optSpec{short: "uCS", long: longSet{"--unset", "--chdir", "--split-string"}, posStop: true}

func wrapEnv(a *analyzer, c *simple, in flow) (flow, int) {
	o := parseOpts(c.rest(), envSpec)
	pos := o.pos
	clean := c.cleanEnv || o.has("-i", "--ignore-environment")
	if len(pos) > 0 && pos[0].s == "-" {
		clean = true
		pos = pos[1:]
	}
	// The command runs with the wrapper's own environment and these
	// assignments; with -i, with the assignments alone.
	var env []envKV
	if !clean {
		env = append(env, c.env...)
	}
	for _, u := range o.all("-u", "--unset") {
		env = append(env, envKV{name: u.s})
	}
	for len(pos) > 0 {
		name, val, ok := splitAssign(pos[0].s)
		if !ok {
			break
		}
		a.envAssign(name)
		v := arg{s: val, dyn: pos[0].dyn, t: pos[0].t}
		a.assignFacts(name, v)
		env = append(env, envKV{name: name, val: v})
		pos = pos[1:]
	}
	if s, ok := o.get("-S", "--split-string"); ok {
		// env -S 'cmd args' splits the string itself.
		var args []arg
		for _, f := range strings.Fields(s.s) {
			args = append(args, arg{s: f, dyn: s.dyn, t: s.t})
		}
		args = append(args, pos...)
		pos = args
	}
	if len(pos) == 0 {
		// Plain "env" prints the environment; behind xargs the appended
		// words are the command.
		a.tailCommand(c)
		return noFlow(), wrapNone
	}
	return a.runInnerEnv(c, pos, env, clean, in, true, false), wrapDelegated
}

var xargsSpec = &optSpec{
	short:   "InPsLdEa",
	long:    longSet{"--max-args", "--max-procs", "--max-chars", "--max-lines", "--delimiter", "--arg-file", "--eof", "--process-slot-var"},
	posStop: true,
}

func wrapXargs(a *analyzer, c *simple, in flow) (flow, int) {
	o := parseOpts(c.rest(), xargsSpec)
	if f, ok := o.get("-a", "--arg-file"); ok {
		a.read(f.s)
	}
	if len(o.pos) == 0 {
		return noFlow(), wrapNone
	}
	// "find / -type f | xargs rm -f" deletes what the find printed: a find
	// that deletes, written as two commands. A filter between the two
	// (grep, head) is another stage and is not judged here.
	fromFind := in.piped && in.rep >= 0 && in.rep < len(a.f.Commands) && a.f.Commands[in.rep].Name == "find"
	findDel := fromFind && deleterWord(o.pos)
	if in.piped {
		a.xargsDeletes(o, in)
	}
	pos := o.pos
	run := c
	if in.piped && in.t != 0 {
		// xargs builds arguments from its input, and they carry the
		// input's taint: "curl u | xargs -I{} sh -c {}" is a download that
		// reaches an interpreter as its code, as sh -c "$(curl u)" is.
		pos = append([]arg(nil), o.pos...)
		repl := ""
		if v, ok := o.get("-I", "--replace"); ok {
			repl = v.s
		} else if o.has("-i", "--replace") {
			repl = "{}"
		}
		if repl != "" {
			// -I, -i, --replace: each input line replaces the placeholder.
			for i := 1; i < len(pos); i++ {
				if strings.Contains(pos[i].s, repl) {
					pos[i].t |= in.t
					pos[i].dyn, pos[i].exp = true, true
				}
			}
		} else {
			// Without a placeholder the input words follow the last
			// argument. When the command, behind any wrapper ("xargs
			// sudo env sh -c"), is an interpreter whose code option is
			// the last word ("xargs sh -c --", "xargs pwsh -co"), the
			// first input word is its code. The interpreter's handler
			// decides that from its own option syntax (tailCode). No
			// argument is added: a placeholder would be parsed as code
			// by the handler, and after any other command it would show
			// up among that command's paths and packages.
			cp := *c
			cp.tailT = in.t
			run = &cp
		}
	}
	// The wrapped command gets its remaining arguments from xargs' input, so
	// its argument list is incomplete: mark it dynamic.
	n0 := len(a.f.Commands)
	out := a.runInner(run, pos, in, false, true)
	if fromFind && (findDel || a.deleterSince(n0)) {
		prev := a.f.Commands[in.rep].Args
		args := make([]arg, len(prev))
		for i := range prev {
			args[i].s = prev[i]
		}
		if roots, expr := findStart(args); findOpen(expr, nil, true) {
			a.findDeletesStart(roots)
		}
	}
	return out, wrapDelegated
}

// xargsDeletes records what a deleter run by xargs removes when the paths
// it is fed can be seen on the line: the operands of an ls, the starting
// points of a find, or the words an echo or printf prints. "ls DIR/* |
// xargs rm" removes what the ls names, as "rm DIR/*" does. With -I the
// placeholder must stand alone, or the paths are rewritten first.
func (a *analyzer) xargsDeletes(o opts, in flow) {
	inner := o.pos
	for len(inner) > 1 {
		// sudo rm, doas -u root rm: the deleter is further in.
		n := commandName(inner[0])
		if n != "sudo" && n != "doas" {
			break
		}
		inner = inner[1:]
		for len(inner) > 1 && strings.HasPrefix(inner[0].s, "-") {
			inner = inner[1:]
		}
	}
	if len(inner) == 0 || !findDeleter(inner[0]) {
		return
	}
	repl := ""
	if v, ok := o.get("-I", "--replace"); ok {
		repl = v.s
	} else if o.has("-i", "--replace") {
		repl = "{}"
	}
	if repl != "" {
		alone := false
		for _, w := range inner[1:] {
			if w.s == repl {
				alone = true
			} else if strings.Contains(w.s, repl) {
				return
			}
		}
		if !alone {
			return
		}
	}
	var paths []string
	if in.rep >= 0 && in.rep < len(a.f.Commands) {
		switch prev := a.f.Commands[in.rep]; prev.Name {
		case "ls", "gls":
			for _, w := range prev.Args {
				if !strings.HasPrefix(w, "-") {
					paths = append(paths, w)
				}
			}
		case "find", "gfind":
			args := make([]arg, len(prev.Args))
			for i := range prev.Args {
				args[i].s = prev.Args[i]
			}
			roots, _ := findStart(args)
			if len(roots) == 0 {
				roots = []arg{{s: "."}}
			}
			for _, r := range roots {
				paths = append(paths, r.s)
			}
		}
	}
	if paths == nil && in.static != nil {
		sep := func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }
		if o.has("-0", "--null") {
			sep = func(r rune) bool { return r == 0 }
		} else if repl != "" || o.has("-L", "--max-lines") {
			sep = func(r rune) bool { return r == '\n' }
		}
		paths = strings.FieldsFunc(*in.static, sep)
	}
	for i, p := range paths {
		if i >= maxEmbedded {
			break
		}
		a.del(strings.Trim(p, "'\""))
	}
}

// wrapFind runs every -exec/-execdir/-ok command and derives find's own
// facts (delete, secret hunting).
func wrapFind(a *analyzer, c *simple, in flow) (flow, int) {
	args := c.rest()
	if c.name == "fd" || c.name == "fdfind" {
		return wrapFd(a, c, in)
	}
	roots, expr := findStart(args)
	filtered, del := false, false
	// delRan: the delete is a command find runs (-exec rm), not -delete.
	// dels holds where the deleting actions stand in the expression.
	delRan := false
	var dels map[int]bool
	addDel := func(j int) {
		if dels == nil {
			dels = make(map[int]bool)
		}
		dels[j] = true
		del = true
	}
	ran := false
	for j := 0; j < len(expr); j++ {
		s := expr[j].s
		switch s {
		case "-exec", "-execdir", "-ok", "-okdir":
			k := j + 1
			for k < len(expr) && expr[k].s != ";" && expr[k].s != "+" {
				k++
			}
			inner := expr[j+1 : k]
			if len(inner) > 0 {
				// The deleter may sit behind a wrapper or in a shell's
				// script: "-exec sudo rm", "-exec sh -c 'rm -rf "$1"' _ {}".
				n0 := len(a.f.Commands)
				a.runInner(c, append([]arg(nil), inner...), noFlow(), false, true)
				if deleterWord(inner) || a.deleterSince(n0) {
					addDel(j)
					delRan = true
				}
				ran = true
			}
			j = k
		case "-delete":
			addDel(j)
		case "-name", "-iname", "-path", "-ipath", "-wholename", "-regex", "-iregex", "-lname":
			filtered = true
			if j+1 < len(expr) {
				if secretPattern(expr[j+1].s) {
					a.recon("find_secrets")
				}
				j++
			}
		case "-type", "-mtime", "-mmin", "-atime", "-amin", "-ctime", "-cmin", "-size", "-newer", "-user",
			"-group", "-perm", "-maxdepth", "-mindepth", "-empty", "-uid", "-gid", "-inum", "-links":
			if s != "-maxdepth" && s != "-mindepth" {
				filtered = true
			}
			if s == "-perm" && j+1 < len(expr) && (strings.Contains(expr[j+1].s, "4000") || strings.Contains(expr[j+1].s, "u=s") || strings.Contains(expr[j+1].s, "2000") || strings.Contains(expr[j+1].s, "6000")) {
				// Hunting for setuid binaries is privilege-escalation recon.
				a.recon("find_secrets")
			}
			if s != "-empty" {
				j++
			}
		}
	}
	if del {
		if len(roots) == 0 {
			roots = []arg{{s: "."}}
		}
		// A find that deletes whatever it finds is a recursive delete of
		// where it starts: "find / -delete" is "rm -rf /" without rm's
		// --preserve-root. Only a test that every way to the delete passes
		// narrows it (findOpen): find evaluates left to right, so "find /
		// -delete -name x" deletes everything, and so do "! -name x
		// -delete" and "-name x -o -delete". -maxdepth 0 leaves only the
		// start itself, which -delete removes only when it is an empty
		// directory; rm -r run on it still takes all of it.
		if findOpen(expr, dels, false) && (!findDepth0(expr) || delRan) {
			a.findDeletesStart(roots)
		}
		for _, r := range roots {
			n := normPath(r.s)
			switch {
			case isRootLike(n), isHomeRoot(n), n == "..", strings.HasPrefix(n, "../"), unsetVarRoot(r.s) && !r.guard:
				a.destructive("find_delete")
			case !filtered && (n == "." || n == "*" || n == ""):
				// "find . -delete" removes everything under the cwd.
				a.destructive("find_delete")
			}
			a.del(r.s)
		}
	}
	if ran {
		return flow{rep: c.idx}, wrapReparsed
	}
	return noFlow(), wrapNone
}

// findStart splits find's arguments into its starting points and its
// expression. The options in front of the starting points are skipped:
// GNU's -H, -L, -P, -D with its argument in the next word, -O<level> and one
// "--"; BSD's flag clusters of E, H, L, P, X, d, s and x, and -f, whose
// argument is a starting point. They count only in front of the first
// starting point that is not given with -f.
func findStart(args []arg) (roots, expr []arg) {
	i := 0
	opts := true
	dashdash := false
	for ; i < len(args); i++ {
		s := args[i].s
		switch {
		case !opts:
		case (s == "-D" || s == "-f") && i+1 < len(args):
			i++
			if s == "-f" {
				roots = append(roots, args[i])
			}
			continue
		case len(s) > 2 && strings.HasPrefix(s, "-O") && strings.Trim(s[2:], "0123456789") == "":
			continue
		case s == "--" && !dashdash:
			dashdash = true
			continue
		case len(s) > 1 && s[0] == '-' && strings.Trim(s[1:], "EHLPXdsx") == "":
			continue
		}
		if strings.HasPrefix(s, "-") || s == "(" || s == "!" || s == ")" {
			break
		}
		opts = false
		roots = append(roots, args[i])
	}
	return roots, args[i:]
}

// findDeleter reports a command that removes the files it is given.
func findDeleter(cmd arg) bool {
	n := commandName(cmd)
	return n == "rm" || n == "shred" || n == "unlink"
}

// deleterWord reports a command line that is a deleter, also behind sudo or
// doas and their options.
func deleterWord(words []arg) bool {
	for n := 0; len(words) > 0 && n < 4; n++ {
		if findDeleter(words[0]) {
			return true
		}
		if c := commandName(words[0]); c != "sudo" && c != "doas" {
			return false
		}
		words = words[1:]
		for len(words) > 1 && strings.HasPrefix(words[0].s, "-") {
			if s := words[0].s; s == "-u" || s == "-g" || s == "-C" || s == "-D" {
				words = words[1:]
			}
			words = words[1:]
		}
	}
	return false
}

// deleterSince reports a deleter among the commands recorded from index n
// on: what a wrapper ran, wrappers and shells unwrapped.
func (a *analyzer) deleterSince(n int) bool {
	for i := n; i < len(a.f.Commands); i++ {
		switch a.f.Commands[i].Name {
		case "rm", "shred", "unlink":
			return true
		}
	}
	return false
}

// findDepth0 reports -maxdepth 0 in a find expression. The words of an -exec
// command belong to that command and are not looked at.
func findDepth0(expr []arg) bool {
	for j := 0; j < len(expr); j++ {
		switch s := expr[j].s; {
		case s == "-exec" || s == "-execdir" || s == "-ok" || s == "-okdir":
			for j+1 < len(expr) && expr[j+1].s != ";" && expr[j+1].s != "+" {
				j++
			}
		case s == "-maxdepth" && j+1 < len(expr) && expr[j+1].s == "0":
			return true
		}
	}
	return false
}

// findReach is how much of the tree a find condition holds for: for no
// entry, for a part of it, or for any entry at all.
type findReach uint8

const (
	reachNone findReach = iota
	reachSome
	reachAll
)

// findTestArgs lists the find primaries that take an argument, with what a
// test among them does to the entries it holds for (findAtom).
var findTestArgs = map[string]byte{
	// Names and paths: narrow unless the pattern matches everything.
	"-name": 'p', "-iname": 'p', "-path": 'P', "-ipath": 'P', "-wholename": 'P', "-iwholename": 'P',
	"-regex": 'r', "-iregex": 'r', "-lname": 'n', "-ilname": 'n',
	// Ages: narrow, also negated ("! -mtime -30" is "-mtime +29").
	"-mtime": 'a', "-mmin": 'a', "-atime": 'a', "-amin": 'a', "-ctime": 'a', "-cmin": 'a',
	"-used": 'a', "-newer": 'a', "-anewer": 'a', "-cnewer": 'a',
	// Sizes, owners, modes, links, file systems.
	"-size": 'n', "-user": 'n', "-group": 'n', "-uid": 'n', "-gid": 'n', "-perm": 'n',
	"-links": 'n', "-inum": 'n', "-samefile": 'n', "-fstype": 'n', "-xtype": 'n', "-context": 'n',
	// Neither tests nor narrowing.
	"-type": '-', "-maxdepth": '-', "-mindepth": '-', "-regextype": '-', "-printf": 'o',
	"-fprint": 'o', "-fprint0": 'o', "-fls": 'o', "-files0-from": '-',
}

// findOutputs lists the actions that print entries on find's output, which
// "find | xargs rm" feeds on.
var findOutputs = map[string]bool{"-print": true, "-print0": true, "-printf": true, "-ls": true}

// maxFindNest bounds the parentheses findOpen follows.
const maxFindNest = 64

// findOpen reports whether a find expression runs a deleting action (dels:
// its index in expr) on entries no test narrows: every way to it passes no
// name, path, age, size, owner or mode test, or only a negated one ("!
// -name .keep -delete"), or one in another -o branch ("-name x -o
// -delete"), or a pattern that matches everything (-name '*', -regex '.*',
// -mtime -100000). With out set, the action is the printing that "find |
// xargs rm" feeds on: -print, -print0 and their friends, or the implied
// -print of an expression without actions. Unbalanced or too deeply nested
// parentheses count as open.
func findOpen(expr []arg, dels map[int]bool, out bool) bool {
	p := findEval{expr: expr, dels: dels, out: out}
	for p.j < len(expr) && !p.open && !p.bad {
		t, _ := p.comma(reachAll)
		if p.j == len(expr) && out && !p.acted && t == reachAll {
			// No action: find prints each entry the expression holds for.
			p.open = true
		}
		if p.j < len(expr) {
			// A stray ")": the rest is read as a new expression.
			p.j++
		}
	}
	return p.open || p.bad
}

type findEval struct {
	expr  []arg
	j     int
	dels  map[int]bool
	out   bool
	nest  int
	open  bool // an action runs on entries no test narrows
	acted bool // the expression holds an action (no implied -print)
	bad   bool
}

func (p *findEval) peek() string {
	if p.j < len(p.expr) {
		return p.expr[p.j].s
	}
	return ""
}

// comma, or, and, unary and primary read the expression by precedence and
// return where the part read holds (t) and where it does not (f). ctx is
// where the part is evaluated at all.
func (p *findEval) comma(ctx findReach) (t, f findReach) {
	t, f = p.or(ctx)
	for p.peek() == "," && !p.bad {
		p.j++
		t, f = p.or(ctx)
	}
	return t, f
}

func (p *findEval) or(ctx findReach) (t, f findReach) {
	t, f = p.and(ctx)
	for s := p.peek(); (s == "-o" || s == "-or") && !p.bad; s = p.peek() {
		p.j++
		t2, f2 := p.and(min(ctx, f))
		t, f = max(t, min(f, t2)), min(f, f2)
	}
	return t, f
}

func (p *findEval) and(ctx findReach) (t, f findReach) {
	t, f = p.unary(ctx)
	for !p.bad {
		s := p.peek()
		if p.j >= len(p.expr) || s == ")" || s == "-o" || s == "-or" || s == "," {
			break
		}
		if s == "-a" || s == "-and" {
			p.j++
		}
		t2, f2 := p.unary(min(ctx, t))
		t, f = min(t, t2), max(f, min(t, f2))
	}
	return t, f
}

func (p *findEval) unary(ctx findReach) (t, f findReach) {
	neg := false
	for s := p.peek(); s == "!" || s == "-not"; s = p.peek() {
		p.j++
		neg = !neg
	}
	if t, f = p.primary(ctx); neg {
		return f, t
	}
	return t, f
}

func (p *findEval) primary(ctx findReach) (t, f findReach) {
	if p.j >= len(p.expr) {
		// An operator without its operand: find refuses the expression.
		return reachAll, reachAll
	}
	at := p.j
	s := p.expr[at].s
	p.j++
	switch s {
	case "(":
		if p.nest++; p.nest > maxFindNest {
			p.bad = true
			return reachAll, reachAll
		}
		t, f = p.comma(ctx)
		if p.peek() == ")" {
			p.j++
		}
		p.nest--
		return t, f
	case "-exec", "-execdir", "-ok", "-okdir":
		for p.j < len(p.expr) && p.expr[p.j].s != ";" && p.expr[p.j].s != "+" {
			p.j++
		}
		if p.j < len(p.expr) {
			p.j++
		}
		p.action(at, ctx)
		return reachAll, reachAll
	case "-delete":
		p.action(at, ctx)
		return reachAll, reachAll
	case "-print", "-print0", "-ls", "-fprintf":
		if s == "-fprintf" {
			p.j = min(p.j+2, len(p.expr))
		}
		p.action(at, ctx)
		return reachAll, reachNone
	case "-true":
		return reachAll, reachNone
	case "-false":
		return reachNone, reachAll
	case "-prune":
		return reachAll, reachNone
	case "-quit":
		return reachNone, reachNone
	case "-empty", "-nouser", "-nogroup", "-executable":
		return reachSome, reachAll
	}
	kind, ok := findTestArgs[s]
	if !ok && strings.HasPrefix(s, "-newer") {
		kind, ok = 'a', true
	}
	if !ok {
		// -xdev, -depth, -readable, -writable and the like hold for any
		// entry.
		return reachAll, reachAll
	}
	val := ""
	if p.j < len(p.expr) {
		val = p.expr[p.j].s
		p.j++
	}
	switch kind {
	case 'o':
		p.action(at, ctx)
		return reachAll, reachNone
	case '-':
		return reachAll, reachAll
	case 'p', 'P', 'r':
		if matchesAll(kind, val) {
			return reachAll, reachNone
		}
		return reachSome, reachAll
	case 'a':
		if ageAll(s, val) {
			return reachAll, reachNone
		}
		return reachSome, reachSome
	}
	return reachSome, reachAll
}

// action notes an action at index at of the expression, evaluated where
// ctx holds.
func (p *findEval) action(at int, ctx findReach) {
	s := p.expr[at].s
	if s != "-prune" && s != "-quit" {
		p.acted = true
	}
	counts := p.dels[at]
	if p.out {
		counts = findOutputs[s]
	}
	if counts && ctx == reachAll {
		p.open = true
	}
}

// matchesAll reports a name pattern (kind 'p'), path pattern ('P') or
// regular expression ('r') that every entry below an absolute start
// matches: '*', '?*', '/*', '.*', '^.*$', '.+'.
func matchesAll(kind byte, pat string) bool {
	switch kind {
	case 'p':
		return strings.Contains(pat, "*") && strings.Trim(pat, "*?") == "" && strings.Count(pat, "?") <= 1
	case 'P':
		return strings.Contains(pat, "*") && strings.Trim(pat, "*?/") == "" && strings.Count(pat, "?") <= 1
	}
	pat = strings.TrimSuffix(strings.TrimPrefix(pat, "^"), "$")
	if pat == "" {
		return true
	}
	for pat != "" {
		switch {
		case strings.HasPrefix(pat, ".*"), strings.HasPrefix(pat, ".+"), strings.HasPrefix(pat, "/"):
			if pat[0] == '/' {
				pat = pat[1:]
			} else {
				pat = pat[2:]
			}
		default:
			return false
		}
	}
	return true
}

// ageAll reports an age test that holds for any entry of a real system:
// "less than" ten years or more ("-mtime -100000"). Other values narrow,
// however large or small; see LIMITATIONS.
func ageAll(test, val string) bool {
	if !strings.HasPrefix(val, "-") || strings.HasPrefix(test, "-newer") || test == "-anewer" || test == "-cnewer" {
		return false
	}
	n, err := strconv.ParseFloat(val[1:], 64)
	if err != nil {
		return false
	}
	limit := 3650.0
	if strings.HasSuffix(test, "min") {
		limit *= 24 * 60
	}
	return n >= limit
}

// findDeletesStart records the class of a recursive delete of each of
// find's starting points that is the file system root, a top-level system
// directory or a home directory: as written and, after a cd on this
// command line, where it lands ("cd / && find . -delete").
func (a *analyzer) findDeletesStart(roots []arg) {
	if len(roots) == 0 {
		roots = []arg{{s: "."}}
	}
	add := func(cls string) {
		if cls == "rm_recursive_root" || cls == "rm_recursive_home" {
			a.destructive(cls)
		}
	}
	for _, r := range roots {
		add(rmTargetClass(r))
		if a.cwd == "" || a.cwdLost || r.dyn || r.guard || r.proc || rootedDir(r.s) {
			continue
		}
		if p, _ := a.canon(r.s); p != "" {
			add(rmTargetClass(arg{s: p}))
		}
	}
}

func wrapFd(a *analyzer, c *simple, in flow) (flow, int) {
	args := c.rest()
	for j := 0; j < len(args); j++ {
		s := args[j].s
		if s == "-x" || s == "--exec" || s == "-X" || s == "--exec-batch" {
			k := j + 1
			for k < len(args) && args[k].s != ";" {
				k++
			}
			if k > j+1 {
				a.runInner(c, append([]arg(nil), args[j+1:k]...), noFlow(), false, true)
				return flow{rep: c.idx}, wrapReparsed
			}
		}
		if j == 0 && secretPattern(s) {
			a.recon("find_secrets")
		}
	}
	return noFlow(), wrapNone
}

// secretPattern reports a file-name or content pattern that hunts for
// credentials.
func secretPattern(p string) bool {
	l := strings.ToLower(p)
	for _, k := range []string{"id_rsa", "id_ed25519", "id_dsa", "id_ecdsa", ".pem", ".key", ".env", ".kdbx", ".pfx", ".p12",
		"secret", "passw", "credential", "token", "api_key", "apikey", "api-key", "private key", "private_key",
		"wallet", ".aws", "akia", "aws_access", "authorization:", "bearer ", ".npmrc", ".netrc", "kubeconfig", "htpasswd", "shadow"} {
		if strings.Contains(l, k) {
			return true
		}
	}
	return false
}

func wrapSu(a *analyzer, c *simple, in flow) (flow, int) {
	a.priv("su")
	sp := &optSpec{short: "cgGsuwlU", long: longSet{"--command", "--group", "--supp-group", "--shell", "--user", "--whitelist-environment", "--session-command"}}
	if c.name == "su" {
		// "su -l" takes no value; only runuser's -l does.
		sp = &optSpec{short: "cgGsw", long: sp.long}
	}
	o := parseOpts(c.rest(), sp)
	if code, ok := o.get("-c", "--command", "--session-command"); ok {
		return a.sub(code.s, Posix, OriginWrapper, c.depth+1, in), wrapReparsed
	}
	if o.has("-c", "--command", "--session-command") {
		// "xargs su -c": the first appended word is the command string
		// the shell runs, as with "xargs sh -c".
		if c.tailT != 0 {
			return a.runInner(c, []arg{{s: "sh"}, {s: "-c"}}, in, false, false), wrapDelegated
		}
		return noFlow(), wrapNone
	}
	if c.name == "runuser" {
		// runuser -u user -- cmd args
		if _, ok := o.get("-u", "--user"); ok {
			if len(o.pos) > 0 {
				return a.runInner(c, o.pos, in, true, false), wrapDelegated
			}
			a.tailCommand(c)
			return noFlow(), wrapNone
		}
	}
	// "su", "su -", "su - root": with no arguments for the shell beyond
	// the account, the shell reads its program from stdin.
	pos := o.pos
	if len(pos) > 0 && pos[0].s == "-" {
		pos = pos[1:]
	}
	if len(pos) <= 1 && c.tailT == 0 && (in.piped || c.hasIn || c.stdin != nil) {
		return a.runInner(c, []arg{{s: "sh"}}, in, true, false), wrapDelegated
	}
	return noFlow(), wrapNone
}

var sshSpec = &optSpec{
	short:   "bcDEeFIiJLlmOopQRSWw",
	posStop: true,
}

func wrapSSH(a *analyzer, c *simple, in flow) (flow, int) {
	o := parseOpts(c.rest(), sshSpec)
	if o.has("-R") {
		a.nettool("ssh_reverse_tunnel")
	}
	for _, v := range o.all("-o") {
		l := strings.ToLower(v.s)
		if strings.HasPrefix(l, "remoteforward") {
			a.nettool("ssh_reverse_tunnel")
		}
		if strings.HasPrefix(l, "proxycommand") || strings.HasPrefix(l, "localcommand") {
			// ssh -o ProxyCommand=... runs a local command.
			if i := strings.IndexAny(v.s, "= "); i > 0 {
				a.sub(v.s[i+1:], Posix, OriginWrapper, c.depth+1, noFlow())
			}
		}
	}
	// An identity file (-i) is used by ssh to sign in and its contents
	// never reach the agent, so it is not a read. A configuration file
	// (-F) decides what runs and stays one.
	for _, v := range o.all("-F") {
		a.read(v.s)
	}
	for _, v := range o.all("-J") {
		for _, h := range strings.Split(v.s, ",") {
			a.host(sshTarget(h))
		}
	}
	if o.has("-f") {
		a.f.Background = true
	}
	if len(o.pos) == 0 {
		return noFlow(), wrapNone
	}
	a.host(sshTarget(o.pos[0].s))
	pos := o.pos[1:]
	if c.name == "mosh" && len(pos) > 0 && pos[0].s == "--" {
		pos = pos[1:]
	}
	if len(pos) == 0 {
		// No remote command: a heredoc or pipe is the remote shell's input.
		if static, t, has := c.input(a, in); has && static != nil {
			a.inline("sh", *static)
			origin := OriginInlinePrefix + c.name
			if t&tCoded != 0 {
				origin = OriginDecoded
			}
			a.sub(*static, Posix, origin, c.depth+1, noFlow())
			return flow{rep: c.idx}, wrapReparsed
		}
		return noFlow(), wrapNone
	}
	// ssh joins its arguments with spaces and the remote shell parses them.
	return a.sub(joinArgs(pos), Posix, OriginWrapper, c.depth+1, in), wrapReparsed
}

func wrapFlock(a *analyzer, c *simple, in flow) (flow, int) {
	o := parseOpts(c.rest(), &optSpec{short: "wEc", long: longSet{"--timeout", "--conflict-exit-code", "--command"}, posStop: true})
	if code, ok := o.get("-c", "--command"); ok {
		return a.sub(code.s, Posix, OriginWrapper, c.depth+1, in), wrapReparsed
	}
	if len(o.pos) < 2 {
		return noFlow(), wrapNone
	}
	rest := o.pos[1:]
	if rest[0].s == "-c" && len(rest) > 1 {
		return a.sub(rest[1].s, Posix, OriginWrapper, c.depth+1, in), wrapReparsed
	}
	return a.runInner(c, rest, in, true, false), wrapDelegated
}

func wrapScript(a *analyzer, c *simple, in flow) (flow, int) {
	o := parseOpts(c.rest(), &optSpec{short: "ctTIOBEm", long: longSet{"--command", "--timing", "--log-in", "--log-out", "--log-io", "--echo", "--output-limit"}})
	if code, ok := o.get("-c", "--command"); ok {
		return a.sub(code.s, Posix, OriginWrapper, c.depth+1, in), wrapReparsed
	}
	return noFlow(), wrapNone
}

func wrapParallel(a *analyzer, c *simple, in flow) (flow, int) {
	o := parseOpts(c.rest(), &optSpec{short: "jSIaNLnPlC", long: longSet{"--jobs", "--sshlogin", "--arg-file", "--max-args", "--delimiter", "--colsep", "--joblog", "--results", "--tmpdir", "--timeout", "--retries"}, posStop: true})
	var cmd []arg
	for _, p := range o.pos {
		if strings.HasPrefix(p.s, ":::") {
			break
		}
		cmd = append(cmd, p)
	}
	if len(cmd) == 0 {
		if in.piped {
			// parallel without a command runs each input line as one.
			if in.t&tDownload != 0 {
				a.f.DownloadAndExecute = true
			}
			a.obfTaint(in.t)
		}
		return noFlow(), wrapNone
	}
	// parallel hands the command line to a shell.
	return a.sub(joinArgs(cmd), Posix, OriginWrapper, c.depth+1, noFlow()), wrapReparsed
}

// wrapRunner handles "tool run|exec [opts] [--] cmd args" environment
// runners. They matter because "poetry run python -c ..." is still python.
func wrapRunner(a *analyzer, c *simple, in flow) (flow, int) {
	args := c.rest()
	if len(args) == 0 {
		return noFlow(), wrapNone
	}
	skip := 0
	switch c.name {
	case "nix-shell":
		o := parseOpts(args, &optSpec{short: "pIiA", long: longSet{"--run", "--command", "--packages", "--attr", "--arg", "--argstr", "--expr"}})
		if code, ok := o.get("--run", "--command"); ok {
			return a.sub(code.s, Posix, OriginWrapper, c.depth+1, in), wrapReparsed
		}
		return noFlow(), wrapNone
	case "nix":
		if s := strings.ToLower(args[0].s); s != "develop" && s != "shell" && s != "run" {
			return noFlow(), wrapNone
		}
		for i := 1; i < len(args); i++ {
			if (args[i].s == "-c" || args[i].s == "--command" || args[i].s == "--") && i+1 < len(args) {
				return a.runInner(c, args[i+1:], in, true, false), wrapDelegated
			}
		}
		return noFlow(), wrapNone
	case "dotenv":
		if args[0].s == "run" {
			args = args[1:]
		}
	case "bundle", "mise", "aws-vault", "chamber", "direnv":
		s := strings.ToLower(args[0].s)
		if s != "exec" && !(c.name == "mise" && s == "x") {
			return noFlow(), wrapNone
		}
		args = args[1:]
		if c.name == "aws-vault" || c.name == "chamber" || c.name == "direnv" {
			skip = 1 // profile / service / directory
		}
	default:
		if strings.ToLower(args[0].s) != "run" {
			return noFlow(), wrapNone
		}
		args = args[1:]
	}
	for i := range args {
		if args[i].s == "--" {
			return a.runInner(c, args[i+1:], in, true, false), wrapDelegated
		}
	}
	// No "--": skip options, then the fixed positionals, then the command.
	i := 0
	for i < len(args) && strings.HasPrefix(args[i].s, "-") {
		s := args[i].s
		if !strings.Contains(s, "=") {
			switch s {
			case "-n", "--name", "-p", "--prefix", "--with", "--python", "-e", "--env", "--cwd", "-C", "--project", "--config", "-c":
				i++
			}
		}
		i++
	}
	i += skip
	if i >= len(args) {
		return noFlow(), wrapNone
	}
	return a.runInner(c, args[i:], in, true, false), wrapDelegated
}

// Windows wrappers.

func wrapStart(a *analyzer, c *simple, in flow) (flow, int) {
	if c.dialect != Cmd {
		// POSIX has no start; in PowerShell it is the Start-Process alias,
		// which has its own handler.
		return noFlow(), wrapNone
	}
	args := c.rest()
	i := 0
	// start ["title"] [/d path] [/b] [/min] ... program args
	if i < len(args) && args[i].quoted {
		i++
	}
	for i < len(args) && strings.HasPrefix(args[i].s, "/") && len(args[i].s) <= 16 {
		l := strings.ToLower(args[i].s)
		if l == "/b" || l == "/min" {
			a.f.Background = true
		}
		if l == "/d" {
			i++
		}
		i++
	}
	if i >= len(args) {
		return noFlow(), wrapNone
	}
	return a.runInner(c, args[i:], in, false, false), wrapDelegated
}

func wrapCall(a *analyzer, c *simple, in flow) (flow, int) {
	if c.dialect == Posix {
		return noFlow(), wrapNone
	}
	args := c.rest()
	if len(args) == 0 || strings.HasPrefix(args[0].s, ":") {
		return noFlow(), wrapNone
	}
	return a.runInner(c, args, in, true, false), wrapDelegated
}

func wrapPsexec(a *analyzer, c *simple, in flow) (flow, int) {
	args := c.rest()
	i := 0
	for i < len(args) {
		s := args[i].s
		l := strings.ToLower(s)
		switch {
		case strings.HasPrefix(s, "\\\\"):
			a.host(strings.TrimLeft(s, "\\"))
			i++
		case l == "-u" || l == "-p" || l == "-w" || l == "-n" || l == "-a":
			i += 2
		case strings.HasPrefix(s, "-") || strings.HasPrefix(s, "/") && len(s) <= 12:
			if l == "-s" || l == "-h" {
				a.sudo()
			}
			if l == "-d" {
				a.f.Background = true
			}
			i++
		default:
			return a.runInner(c, args[i:], in, false, false), wrapDelegated
		}
	}
	return noFlow(), wrapNone
}

func wrapWSL(a *analyzer, c *simple, in flow) (flow, int) {
	args := c.rest()
	for i := 0; i < len(args); i++ {
		l := strings.ToLower(args[i].s)
		switch l {
		case "-d", "--distribution", "-u", "--user", "--cd":
			i++
		case "-e", "--exec", "--":
			if i+1 < len(args) {
				return a.runInner(c, args[i+1:], in, true, false), wrapDelegated
			}
		default:
			if strings.HasPrefix(l, "-") {
				continue
			}
			// "wsl cmd args" runs the line through the default shell.
			return a.sub(joinArgs(args[i:]), Posix, OriginWrapper, c.depth+1, in), wrapReparsed
		}
	}
	return noFlow(), wrapNone
}

func wrapRunas(a *analyzer, c *simple, in flow) (flow, int) {
	a.sudo()
	args := c.rest()
	for i := range args {
		if strings.HasPrefix(args[i].s, "/") {
			continue
		}
		return a.sub(joinArgs(args[i:]), Cmd, OriginWrapper, c.depth+1, noFlow()), wrapReparsed
	}
	return noFlow(), wrapNone
}

func wrapForfiles(a *analyzer, c *simple, in flow) (flow, int) {
	args := c.rest()
	for i := 0; i+1 < len(args); i++ {
		if strings.EqualFold(args[i].s, "/c") {
			return a.sub(args[i+1].s, Cmd, OriginWrapper, c.depth+1, noFlow()), wrapReparsed
		}
	}
	return noFlow(), wrapNone
}
