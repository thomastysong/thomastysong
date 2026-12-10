// Package gitremote finds the remotes of the git repository a directory
// belongs to by reading the repository's own files. It never runs git.
//
// It exists for one decision: whether a session works in a repository the
// operator excluded from monitoring (privacy.exclude.repos). The hook asks
// as the account itself; the daemon asks as root about a directory named in
// a record the account wrote or caused. In both cases everything read is
// under the account's control, so it is treated as hostile input:
//
//   - only a ".git" entry, a git directory and files owned by the account
//     are used (Options.Owner), and only in a directory the account owns:
//     the directory that holds ".git" must be the account's, as git itself
//     requires (safe.directory). So a repository another local account
//     planted in a shared parent directory such as /tmp is ignored, and so
//     is a link it planted there to the account's own repository, symbolic
//     or hard. With Follow a ".git" that is a symbolic link is used only
//     when the link itself is the account's. Root never reads a file on the
//     account's say-so that the account could not have read itself;
//   - without Options.Follow (the daemon) no symbolic link is opened: not
//     ".git", not the directory a ".git" file or a "commondir" file names,
//     not the files read. Links in the directories above them are resolved
//     by the kernel, and the ownership check on the opened file decides;
//   - files are opened without blocking and must be regular, checked on
//     the open file: a FIFO or a device named "config" is refused, also one
//     swapped in for the file after its name was looked at. A ".git" or
//     "commondir" file is at most 4 KiB; of a config file the first 512 KiB
//     and 20,000 lines are read, a remote further down is not seen, and
//     Repo.Truncated says that the file was cut. The walk up visits at most
//     64 directories;
//   - nothing found is executed, included or followed further: "include"
//     and "includeIf" sections are not read, "url.<base>.insteadOf"
//     rewriting is not applied, and neither the account's nor the system's
//     git configuration is consulted.
//
// The owner of the directory that holds ".git" is read by its name before
// that ".git" is used. Where the other account can rename that directory
// itself (the account works in a directory placed in one the other account
// owns), a rename in between is not caught; git's own check has the same
// gap.
//
// What comes back is used for a yes/no answer and is not put on any record
// that is shipped.
//
// Layouts understood: a ".git" directory, and a ".git" file with a
// "gitdir:" line as linked worktrees, submodules and
// --separate-git-dir use, including the "commondir" file through which a
// linked worktree shares the main repository's config. Not understood: a
// repository found only through GIT_DIR or GIT_WORK_TREE, and a bare
// repository used as the working directory.
//
// On Windows ownership is compared by SID, and a file or directory owned
// by the Administrators group or by SYSTEM is accepted as well, by the hook
// and the daemon alike, because that is the owner Windows gives what an
// elevated process creates (git accepts it for an administrator). The owner
// of an opened file is read from its handle, the owner of a directory by
// its name. Without Follow (the daemon, which runs as LocalSystem) a path
// that names another host or the device namespace (\\host\share,
// //host/share, \\?\..., \\.\...) is refused before any file call, whether
// it comes from a record or from a ".git" or "commondir" file: opening it
// would make the machine authenticate to that host (see LocalPath). A
// directory symbolic link on a local drive that leads to such a host is
// not detected. UNVERIFIED: the Windows path was compiled, not run.
package gitremote

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// Limits on what is read.
const (
	maxDir     = 4096      // longest directory path looked at
	maxLevels  = 64        // directories visited on the way up
	maxPointer = 4096      // a ".git" file or a "commondir" file
	maxConfig  = 512 << 10 // bytes of a config file that are read
	maxLines   = 20000     // config lines parsed
	maxRemotes = 16        // remote URLs returned
	maxURL     = 2048      // longest remote URL kept
)

// Options says on whose behalf a lookup runs.
type Options struct {
	// Owner is the account the directory belongs to: its uid, on Windows
	// its SID. Only files and directories it owns are used. Empty skips
	// the check; only a caller that reads its own files may leave it empty.
	Owner string
	// Follow lets symbolic links be followed the way git follows them. Set
	// it when the process runs as the account itself (the hook). Leave it
	// unset when a privileged process looks on the account's say-so.
	Follow bool

	// configs keeps parsed config files and the read budgets between
	// lookups; set by Cache, nil for a single Lookup.
	configs *configs
}

// Repo is what Lookup found.
type Repo struct {
	// Root is the directory that holds ".git": the working tree's root.
	Root string
	// Remotes are the URLs of the remote named origin as the config file
	// spells them, or, when no remote is named origin, of every remote.
	// May be empty. Callers must not modify it.
	Remotes []string
	// Truncated is set when the config file is longer than what is read
	// (512 KiB, 20,000 lines): a remote further down was not seen.
	Truncated bool

	// unanswered: the config was not read because the account's read
	// budget was spent (Cache); not an answer to keep.
	unanswered bool
}

// Lookup returns the repository dir belongs to: the nearest directory, dir
// itself or one above it, with a ".git" entry that leads to a readable git
// config. ok is false when there is none, when dir is not an absolute
// path, and when what was found did not pass the checks in the package
// documentation.
func Lookup(dir string, o Options) (repo Repo, ok bool) {
	defer func() {
		if recover() != nil {
			repo, ok = Repo{}, false
		}
	}()
	if dir == "" || len(dir) > maxDir || strings.IndexByte(dir, 0) >= 0 || !filepath.IsAbs(dir) {
		return Repo{}, false
	}
	if !o.Follow && !o.local(dir) {
		return Repo{}, false
	}
	dir = filepath.Clean(dir)
	if o.Follow {
		// git works from the physical directory; the parents of a link
		// are not the parents of the directory it leads to.
		if real, err := filepath.EvalSymlinks(dir); err == nil && filepath.IsAbs(real) && len(real) <= maxDir {
			dir = real
		}
	}
	for i := 0; i < maxLevels; i++ {
		// A ".git" is used only in a directory of the account, as git
		// does: in a shared directory another account can plant a link
		// to the account's own repository, which is the account's in
		// every file it leads to.
		if gd, found := o.gitDir(dir); found && o.topOwned(dir) {
			cfg, res := o.remotes(gd)
			switch res {
			case readOK:
				return Repo{Root: dir, Remotes: cfg.remotes, Truncated: cfg.cut}, true
			case readLater:
				// The nearest repository decides; one further up must
				// not answer for it.
				return Repo{unanswered: true}, false
			}
		}
		// Anything that is not a usable repository here (no entry, an
		// entry of another owner, a link that may not be followed, a
		// directory without a config) is passed over, as git passes over
		// a ".git" that is not a repository.
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return Repo{}, false
}

// gitDir returns the git directory dir's ".git" entry leads to.
func (o Options) gitDir(dir string) (string, bool) {
	dotgit := filepath.Join(dir, ".git")
	fi, ok := o.stat(dotgit)
	if !ok {
		return "", false
	}
	switch {
	case fi.IsDir():
		if !o.owned(fi, dotgit) {
			return "", false
		}
		return dotgit, true
	case fi.Mode().IsRegular():
		b, ok := o.read(dotgit, maxPointer)
		if !ok {
			return "", false
		}
		target, ok := pointerTarget(firstLine(b), "gitdir:")
		if !ok {
			return "", false
		}
		return o.dirAt(dir, target)
	}
	return "", false
}

// topOwned reports whether dir, which holds a ".git", is the account's.
func (o Options) topOwned(dir string) bool {
	if o.Owner == "" {
		return true
	}
	// The directory the names below it are looked up in, so a link in
	// the path is followed here.
	fi, err := stat(dir)
	return err == nil && fi.IsDir() && o.owned(fi, dir)
}

// How reading a config went.
type readResult int

const (
	readOK    readResult = iota
	readNone             // no config that may be used
	readLater            // not read: the account's read budget is spent
)

// remotes reads the config of a git directory. A linked worktree's git
// directory holds no config of its own; its "commondir" file names the
// main repository's.
func (o Options) remotes(gitDir string) (parsedConfig, readResult) {
	common := gitDir
	if b, ok := o.read(filepath.Join(gitDir, "commondir"), maxPointer); ok {
		target, ok := pointerTarget(firstLine(b), "")
		if !ok {
			return parsedConfig{}, readNone
		}
		if common, ok = o.dirAt(gitDir, target); !ok {
			return parsedConfig{}, readNone
		}
	}
	return o.config(filepath.Join(common, "config"))
}

// config reads and parses a config file. Through a Cache a file that is
// unchanged since it was last parsed is not read again: N directories, or
// N hard links, of one repository cost one parse. It is opened and checked
// every time all the same, so that a file swapped in or given away is never
// answered for from memory.
func (o Options) config(path string) (parsedConfig, readResult) {
	f, fi, ok := o.open(path)
	if !ok {
		return parsedConfig{}, readNone
	}
	defer f.Close()
	id, known := configID{}, false
	if o.configs != nil {
		id, known = identify(f, fi)
		if known {
			if cfg, hit := o.configs.get(id); hit {
				return cfg, readOK
			}
		}
		if !o.configs.spend(o.Owner, min(fi.Size(), maxConfig)) {
			return parsedConfig{}, readLater
		}
	}
	b, ok := readAtMost(f, maxConfig, true)
	if !ok {
		return parsedConfig{}, readNone
	}
	var cfg parsedConfig
	cfg.remotes, cfg.cut = parseConfig(b)
	cfg.cut = cfg.cut || fi.Size() > maxConfig
	if o.configs != nil {
		o.configs.parsed()
		if known {
			o.configs.put(id, cfg)
		}
	}
	return cfg, readOK
}

// dirAt resolves target against base and returns it when it is a directory
// that may be used.
func (o Options) dirAt(base, target string) (string, bool) {
	if !filepath.IsAbs(target) {
		target = filepath.Join(base, target)
	}
	// Before Clean, which folds a leading "//" on some systems.
	if !o.Follow && !o.local(target) {
		return "", false
	}
	target = filepath.Clean(target)
	if len(target) > maxDir {
		return "", false
	}
	fi, ok := o.stat(target)
	if !ok || !fi.IsDir() || !o.owned(fi, target) {
		return "", false
	}
	return target, true
}

// local reports whether path may be looked at by a privileged caller,
// counting a refusal.
func (o Options) local(path string) bool {
	if LocalPath(path) {
		return true
	}
	if o.configs != nil {
		o.configs.otherHost()
	}
	return false
}

// stat describes path. With Follow a link is followed when the account
// made it; without Follow a link is "not there".
func (o Options) stat(path string) (os.FileInfo, bool) {
	fi, err := lstat(path)
	if err != nil {
		return nil, false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		// A link of another account is not followed: in a directory
		// others can write to it can lead anywhere, the account's own
		// repository included.
		if !o.Follow || !o.owned(fi, path) {
			return nil, false
		}
		if fi, err = stat(path); err != nil {
			return nil, false
		}
	}
	return fi, true
}

// read returns a regular file of at most max bytes that may be used; a
// longer one is refused.
func (o Options) read(path string, max int) ([]byte, bool) {
	f, _, ok := o.open(path)
	if !ok {
		return nil, false
	}
	defer f.Close()
	return readAtMost(f, max, false)
}

// open opens a regular file that may be used.
func (o Options) open(path string) (*os.File, os.FileInfo, bool) {
	var f *os.File
	var err error
	if o.Follow {
		// The account's own process: links are followed. The name is
		// looked at first so that a FIFO or a device is not opened at
		// all, and the open does not block either, so that one swapped
		// in after the look cannot hold the caller.
		fi, serr := stat(path)
		if serr != nil || !fi.Mode().IsRegular() {
			return nil, nil, false
		}
		f, err = openFollow(path)
	} else {
		f, err = platform.OpenNoFollow(path)
	}
	if err != nil {
		return nil, nil, false
	}
	// Checked on the open file, so a name swapped after the check above
	// cannot stand in for it. Its owner is read from the open file as
	// well (on Windows from its handle).
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !o.accepts(ownerOf(f, fi, path)) {
		f.Close()
		return nil, nil, false
	}
	return f, fi, true
}

// readAtMost reads f to its end, at most max bytes. A longer file is
// refused, or with prefix cut to its first max bytes.
func readAtMost(f *os.File, max int, prefix bool) ([]byte, bool) {
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, false
	}
	if len(b) > max {
		if !prefix {
			return nil, false
		}
		b = b[:max]
	}
	return b, true
}

// What is read about files. Variables so that tests can watch which names
// are looked at and give a file another owner without privilege.
var (
	lstat   = os.Lstat
	stat    = os.Stat
	ownerOf = fileOwner
)

// Well-known SIDs of the owners Windows gives files an elevated process
// creates: BUILTIN\Administrators and LocalSystem.
const (
	sidAdministrators = "S-1-5-32-544"
	sidSystem         = "S-1-5-18"
)

// owned reports whether what fi describes, read from path by name, belongs
// to the account.
func (o Options) owned(fi os.FileInfo, path string) bool {
	return o.accepts(ownerOf(nil, fi, path))
}

// accepts reports whether a file of owner may be used for the account.
func (o Options) accepts(owner string, known bool) bool {
	if o.Owner == "" {
		return true
	}
	if !known {
		// Ownership cannot be read on this platform. The account's own
		// process is limited by its own access rights; a privileged one
		// has nothing to go by and does not read.
		return o.Follow
	}
	return acceptedOwner(owner, o.Owner, runtime.GOOS)
}

// acceptedOwner reports whether a file owned by owner counts as the
// account want's. On Windows that includes the Administrators group and
// SYSTEM, the owner of what an elevated process creates: a checkout made
// from an elevated prompt is the account's for the hook and the daemon
// alike. Such a file could only have been written with administrative
// rights, and what it says decides only about the account's own records.
func acceptedOwner(owner, want, goos string) bool {
	return owner == want || goos == "windows" && (owner == sidAdministrators || owner == sidSystem)
}

func firstLine(b []byte) string {
	s := string(b)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

// pointerTarget takes the path out of a one-line pointer file: after the
// "gitdir:" prefix of a ".git" file, or the whole line of a "commondir"
// file.
func pointerTarget(line, prefix string) (string, bool) {
	if prefix != "" {
		if !strings.HasPrefix(line, prefix) {
			return "", false
		}
		line = line[len(prefix):]
	}
	t := strings.TrimSpace(line)
	if t == "" || strings.IndexByte(t, 0) >= 0 {
		return "", false
	}
	return filepath.FromSlash(t), true
}
