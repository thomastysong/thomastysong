package shellx

import "strings"

// Tools that change a file in place the way "sed -i" does, and tools that
// print a credential without naming a credential file: scripted editors,
// sponge, patch, gpg's secret-key export and core dumps of a running
// process. Each records only reads and writes, so classifyUses gives them
// the classes cat, sed -i and echo > already get.
func registerEdit() {
	register(hLineEditor, "ex", "ed", "red", "vi", "vim", "nvim", "view", "gvim", "vimdiff", "rvim")
	register(hSponge, "sponge")
	register(hPatch, "patch", "gpatch")
	register(hGpg, "gpg", "gpg2")
	register(hGcore, "gcore")
}

// hLineEditor: ex, ed and vim run editing commands given with -c, +cmd or
// --cmd, or read from standard input in Ex mode. When those commands save
// the buffer the file operands are written; otherwise they are read (an
// editor opened on a key file shows it). Commands that cannot be seen (a
// script redirected from a file, -S, -s scriptin, -u vimrc) are taken to
// save. A shell escape among the commands (!cmd, r !cmd, w !cmd) is
// analysed as the shell command it runs.
func hLineEditor(a *analyzer, c *simple, in flow, out *flow) {
	isEd := c.name == "ed" || c.name == "red"
	exMode := c.name == "ex" || isEd
	var cmds []string
	unknown := false
	var files []arg
	args := c.rest()
	// value returns the value of a short option at j in word i: the rest of
	// the word, or the next word.
	value := func(i *int, j int) (arg, bool) {
		s := args[*i].s
		if j+1 < len(s) {
			return arg{s: s[j+1:], dyn: args[*i].dyn}, true
		}
		if *i+1 < len(args) {
			*i++
			return args[*i], true
		}
		return arg{}, false
	}
	for i := 0; i < len(args) && a.tick(); i++ {
		s := args[i].s
		switch {
		case s == "--":
			files = append(files, args[i+1:]...)
			i = len(args)
		case s == "-" || args[i].proc:
			// The buffer comes from standard input.
		case isEd:
			// ed: -p takes the prompt; the rest are flags.
			if s == "-p" {
				i++
			} else if !strings.HasPrefix(s, "-") {
				files = append(files, args[i])
			}
		case len(s) > 1 && s[0] == '+':
			cmds = append(cmds, s[1:])
		case strings.HasPrefix(s, "--"):
			name, val, has := strings.Cut(s, "=")
			switch name {
			case "--cmd":
				if !has && i+1 < len(args) {
					i++
					val = args[i].s
				}
				cmds = append(cmds, val)
			case "--startuptime", "--servername", "--listen", "--remote-expr", "--remote-send", "--log":
				if !has {
					i++
				}
			case "--remote", "--remote-silent", "--remote-wait", "--remote-wait-silent", "--remote-tab":
				// The files go to another editor process.
				i = len(args)
			}
		case strings.HasPrefix(s, "-") && len(s) > 1:
		cluster:
			for j := 1; j < len(s); j++ {
				switch ch := s[j]; ch {
				case 'e', 'E':
					exMode = true
				case 'c':
					if v, ok := value(&i, j); ok {
						cmds = append(cmds, v.s)
					}
					break cluster
				case 's':
					if exMode {
						continue // silent
					}
					// -s scriptin: keys typed from a file.
					if v, ok := value(&i, j); ok {
						a.read(v.s)
						unknown = true
					}
					break cluster
				case 'S', 'u', 'U':
					// A session or start-up file sources commands.
					if v, ok := value(&i, j); ok {
						if !strings.EqualFold(v.s, "NONE") && !strings.EqualFold(v.s, "NORC") && !strings.EqualFold(v.s, "DEFAULTS") {
							a.read(v.s)
							unknown = true
						}
					}
					break cluster
				case 'w', 'W':
					// -w and -W record what is typed into a file.
					if v, ok := value(&i, j); ok {
						if ch == 'w' {
							a.appendTo(v.s)
						} else {
							a.write(v.s)
						}
					}
					break cluster
				case 'i', 't', 'T':
					value(&i, j)
					break cluster
				case 'V':
					break cluster
				}
			}
		default:
			files = append(files, args[i])
		}
	}
	if exMode {
		// In Ex mode the commands also come from standard input.
		if static, _, has := c.input(a, in); has {
			if static != nil {
				cmds = append(cmds, *static)
			} else if !(c.hasIn && pseudoPath(c.inFile.s)) {
				unknown = true
				if in.piped {
					// Another command's output becomes editor commands,
					// and "!cmd" among them runs a shell command: what an
					// interpreter printed may be run after all.
					a.outProc = true
				}
			}
		}
	}
	// vim refuses more than ten -c and ten --cmd commands; a longer list
	// is looked at in part and taken to save.
	if len(cmds) > maxEditorCmds {
		cmds = cmds[:maxEditorCmds]
		unknown = true
	}
	saves := unknown
	seen := map[string]bool{}
	for _, cmd := range cmds {
		if editorCommands(a, cmd, seen, c.depth) {
			saves = true
		}
	}
	for _, f := range files {
		if saves {
			a.write(f.s)
		} else {
			a.read(f.s)
		}
	}
}

// maxEditorCmds bounds the -c, +cmd and --cmd commands of one editor
// command line that are read.
const maxEditorCmds = 32

// exWriteCommands are the ex and ed commands that write the buffer, with
// the shortest abbreviation each accepts.
var exWriteCommands = []struct {
	name string
	min  int
}{
	{"write", 1}, {"wq", 2}, {"xit", 1}, {"exit", 3}, {"wall", 2}, {"wqall", 3}, {"xall", 2},
	{"update", 2}, {"saveas", 3}, {"wnext", 2}, {"wNext", 2}, {"wprevious", 2}, {"W", 1},
}

// editorCommands reads an ex or ed command list (separated by "|" or line
// ends) and reports whether a command saves the buffer to its own file. A
// command that writes to another file ("w /tmp/x", "w >> x", "saveas x")
// records that file instead, once (seen holds the files already recorded).
// The shell command of a shell escape is analysed at depth+1.
func editorCommands(a *analyzer, cmds string, seen map[string]bool, depth int) bool {
	if len(cmds) > maxStatic {
		cmds = cmds[:maxStatic]
	}
	saves := false
	n := 0
	for _, part := range strings.FieldsFunc(cmds, func(r rune) bool { return r == '|' || r == '\n' }) {
		if n++; n > 256 || !a.tick() {
			break
		}
		p := strings.TrimLeft(part, " \t:")
		// A line range: numbers, marks, ".", "$", "%" and offsets.
		p = strings.TrimLeft(p, "%$.,;0123456789+- \t")
		if strings.HasPrefix(p, "!") {
			// :!cmd, :.!cmd, :%!cmd run a shell command (the last two
			// filter lines through it).
			editorShell(a, p[1:], depth)
			continue
		}
		k := 0
		for k < len(p) && (p[k] >= 'a' && p[k] <= 'z' || p[k] >= 'A' && p[k] <= 'Z') {
			k++
		}
		name, rest := p[:k], p[k:]
		if name == "" {
			continue
		}
		if strings.HasPrefix("read", name) || name == "e" || strings.HasPrefix("edit", name) && len(name) > 1 {
			// :r !cmd reads a command's output into the buffer, :e !cmd
			// (ed) edits it; :r FILE reads FILE.
			r := strings.TrimLeft(rest, " \t")
			switch {
			case strings.HasPrefix(r, "!"):
				editorShell(a, r[1:], depth)
			case name[0] == 'r' && r != "":
				if f := firstField(r); f != "" && !seen["<"+f] && len(seen) < maxEmbedded {
					seen["<"+f] = true
					a.read(f)
				}
			}
			continue
		}
		if strings.HasPrefix("normal", name) && len(name) >= 4 {
			// :normal ZZ saves and quits.
			if strings.Contains(rest, "ZZ") {
				saves = true
			}
			continue
		}
		write := false
		for _, w := range exWriteCommands {
			if len(name) >= w.min && strings.HasPrefix(w.name, name) {
				write = true
				break
			}
		}
		if !write {
			continue
		}
		rest = strings.TrimPrefix(rest, "!")
		rest = strings.TrimLeft(rest, " \t")
		switch {
		case rest == "":
			saves = true
		case rest[0] == '!':
			// ":w !cmd" hands the buffer to a command.
			editorShell(a, rest[1:], depth)
		case strings.HasPrefix(rest, ">>"):
			if f := firstField(rest[2:]); f != "" && !seen[">>"+f] && len(seen) < maxEmbedded {
				seen[">>"+f] = true
				a.appendTo(f)
			}
		default:
			if f := firstField(rest); f == "" {
				saves = true
			} else if !seen[f] && len(seen) < maxEmbedded {
				seen[f] = true
				a.write(f)
			}
		}
	}
	return saves
}

// editorShell analyses the shell command of an editor's shell escape.
func editorShell(a *analyzer, cmd string, depth int) {
	if cmd = strings.TrimSpace(cmd); cmd != "" {
		a.sub(cmd, Posix, OriginWrapper, depth+1, noFlow())
	}
}

// firstField returns the first blank-separated word of s.
func firstField(s string) string {
	s = strings.TrimLeft(s, " \t")
	if i := strings.IndexAny(s, " \t"); i >= 0 {
		s = s[:i]
	}
	return s
}

// hSponge writes its operand once its input has ended (-a appends).
func hSponge(a *analyzer, c *simple, in flow, out *flow) {
	app := c.hasShort('a')
	for _, p := range c.positionals() {
		if app {
			a.appendTo(p.s)
		} else {
			a.write(p.s)
		}
	}
}

var patchSpec = &optSpec{
	short: "pidoDrBzYFVg",
	long: longSet{"--strip", "--input", "--directory", "--output", "--reject-file", "--fuzz", "--ifdef",
		"--prefix", "--suffix", "--basename-prefix", "--version-control", "--get", "--quoting-style", "--reject-format"},
}

// hPatch: "patch FILE PATCHFILE" changes FILE, "-o OUT" writes OUT instead,
// and "-d DIR" applies the patch to files below DIR, whose names only the
// patch knows. A dry run changes nothing.
func hPatch(a *analyzer, c *simple, in flow, out *flow) {
	o := parseOpts(c.rest(), patchSpec)
	if o.has("--dry-run", "--check", "-C") {
		return
	}
	for _, f := range o.all("-i", "--input") {
		a.read(f.s)
	}
	outs := o.all("-o", "--output")
	for _, f := range outs {
		a.write(f.s)
	}
	dirs := o.all("-d", "--directory")
	if len(o.pos) > 0 {
		target := o.pos[0].s
		if len(dirs) > 0 && relativePath(target) {
			target = strings.TrimRight(dirs[len(dirs)-1].s, "/") + "/" + target
		}
		if len(outs) > 0 {
			a.read(target)
		} else {
			a.write(target)
		}
	} else if len(outs) == 0 {
		for _, d := range dirs {
			a.write(d.s)
		}
	}
	if len(o.pos) > 1 {
		a.read(o.pos[1].s)
	}
}

var gpgSpec = &optSpec{
	short: "orRuzNfF",
	long: longSet{"--homedir", "--output", "--recipient", "--hidden-recipient", "--local-user", "--default-key",
		"--default-recipient", "--encrypt-to", "--hidden-encrypt-to", "--passphrase", "--passphrase-file",
		"--passphrase-fd", "--keyring", "--secret-keyring", "--primary-keyring", "--trust-model", "--pinentry-mode",
		"--status-fd", "--status-file", "--logger-fd", "--logger-file", "--attribute-fd", "--attribute-file",
		"--command-fd", "--command-file", "--keyserver", "--keyserver-options", "--compress-algo", "--cipher-algo",
		"--digest-algo", "--s2k-cipher-algo", "--s2k-digest-algo", "--s2k-mode", "--s2k-count", "--keyid-format",
		"--export-options", "--import-options", "--list-options", "--verify-options", "--auto-key-locate",
		"--set-filename", "--comment", "--trusted-key", "--max-output", "--faked-system-time", "--agent-program",
		"--dirmngr-program", "--trustdb-name", "--compliance", "--recipient-file", "--hidden-recipient-file",
		"--notation", "--sig-notation", "--cert-notation", "--set-notation", "--default-new-key-algo"},
}

// hGpg: exporting secret keys prints the private keyring, so it is a read
// of the keyring of the home directory gpg uses (--homedir, GNUPGHOME, or
// ~/.gnupg). Decrypting a file reads it; that is how a pass store entry
// is opened without pass.
func hGpg(a *analyzer, c *simple, in flow, out *flow) {
	o := parseOpts(c.rest(), gpgSpec)
	home := "~/.gnupg"
	if v, ok := a.getVar("GNUPGHOME"); ok && v.static && v.s != "" {
		home = v.s
	}
	for i := range c.env {
		if c.env[i].name == "GNUPGHOME" && c.env[i].val.s != "" {
			home = c.env[i].val.s
		}
	}
	if h, ok := o.get("--homedir"); ok && h.s != "" {
		home = h.s
	}
	secret, decrypt := false, false
	for i := range o.flags {
		switch n := o.flags[i].name; {
		case strings.HasPrefix(n, "--export-secret"):
			secret = true
		case n == "-d" || n == "--decrypt":
			decrypt = true
		}
	}
	if secret {
		a.read(strings.TrimRight(home, "/") + "/private-keys-v1.d")
	}
	if decrypt {
		for _, p := range o.pos {
			if !p.proc {
				a.read(p.s)
			}
		}
	}
	for _, f := range o.all("-o", "--output") {
		a.write(f.s)
	}
	for _, f := range o.all("--passphrase-file") {
		a.read(f.s)
	}
}

// hGcore: a core dump of a running process holds its environment, its
// heap and every secret it has decrypted, the same as reading its memory
// through /proc/<pid>/mem.
func hGcore(a *analyzer, c *simple, in flow, out *flow) {
	o := parseOpts(c.rest(), &optSpec{short: "o"})
	if len(o.pos) == 0 {
		return
	}
	a.cred("proc_environ_read")
	for _, p := range o.pos {
		if isDigits(p.s) || p.dyn {
			a.read("/proc/" + p.s + "/mem")
		}
	}
	if f, ok := o.get("-o"); ok {
		a.write(f.s)
	}
}

// gitBlobRead records the REV:PATH operands of git show and git cat-file
// as reads of PATH: they print the file as it was committed or staged,
// whether or not it is still in the work tree. ":PATH" and ":N:PATH" name
// the index; ":/text" searches commit messages and "REV:" lists the root
// tree. cat-file -t, -s and -e print the type, the size or nothing.
func (a *analyzer) gitBlobRead(sub string, rest []arg) {
	if sub == "cat-file" {
		for _, r := range rest {
			switch r.s {
			case "-t", "-s", "-e":
				return
			}
			if strings.HasPrefix(r.s, "--batch") {
				return
			}
		}
	}
	n := 0
	for _, r := range rest {
		s := r.s
		if s == "--" || n >= maxEmbedded {
			break
		}
		if strings.HasPrefix(s, "-") || strings.Contains(s, "://") {
			continue
		}
		i := strings.IndexByte(s, ':')
		if i < 0 {
			continue
		}
		p := s[i+1:]
		if i == 0 && len(p) > 2 && p[0] >= '0' && p[0] <= '3' && p[1] == ':' {
			p = p[2:]
		}
		if p == "" || strings.HasPrefix(p, "/") {
			continue
		}
		a.read(p)
		n++
	}
}
