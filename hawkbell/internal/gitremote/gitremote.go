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
//     are used (Options.Owner). A repository another local account planted
//     in a shared parent directory such as /tmp is ignored, as git itself
//     does (safe.directory), and root never reads a file on the account's
//     say-so that the account could not have read itself;
//   - without Options.Follow (the daemon) no symbolic link is opened: not
//     ".git", not the directory a ".git" file or a "commondir" file names,
//     not the files read. Links in the directories above them are resolved
//     by the kernel, and the ownership check on the opened file decides;
//   - files are opened without blocking and must be regular (a FIFO or a
//     device named "config" is refused), a ".git" or "commondir" file is at
//     most 4 KiB, of a config file the first 512 KiB are read, and the walk
//     up visits at most 64 directories;
//   - nothing found is executed, included or followed further: "include"
//     and "includeIf" sections are not read, "url.<base>.insteadOf"
//     rewriting is not applied, and neither the account's nor the system's
//     git configuration is consulted.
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
// On Windows ownership is compared by SID, and with Follow a file owned by
// the Administrators group or by SYSTEM is accepted as well, because that
// is the owner Windows gives files an elevated process creates. UNVERIFIED:
// the Windows path was compiled, not run.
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
}

// Repo is what Lookup found.
type Repo struct {
	// Root is the directory that holds ".git": the working tree's root.
	Root string
	// Remotes are the URLs of the remote named origin as the config file
	// spells them, or, when no remote is named origin, of every remote.
	// May be empty. Callers must not modify it.
	Remotes []string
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
	dir = filepath.Clean(dir)
	if o.Follow {
		// git works from the physical directory; the parents of a link
		// are not the parents of the directory it leads to.
		if real, err := filepath.EvalSymlinks(dir); err == nil && filepath.IsAbs(real) && len(real) <= maxDir {
			dir = real
		}
	}
	for i := 0; i < maxLevels; i++ {
		if gd, found := o.gitDir(dir); found {
			if remotes, read := o.remotes(gd); read {
				return Repo{Root: dir, Remotes: remotes}, true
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
		b, ok := o.read(dotgit, maxPointer, false)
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

// remotes reads the config of a git directory. A linked worktree's git
// directory holds no config of its own; its "commondir" file names the
// main repository's.
func (o Options) remotes(gitDir string) ([]string, bool) {
	common := gitDir
	if b, ok := o.read(filepath.Join(gitDir, "commondir"), maxPointer, false); ok {
		target, ok := pointerTarget(firstLine(b), "")
		if !ok {
			return nil, false
		}
		if common, ok = o.dirAt(gitDir, target); !ok {
			return nil, false
		}
	}
	b, ok := o.read(filepath.Join(common, "config"), maxConfig, true)
	if !ok {
		return nil, false
	}
	return parseRemotes(b), true
}

// dirAt resolves target against base and returns it when it is a directory
// that may be used.
func (o Options) dirAt(base, target string) (string, bool) {
	if !filepath.IsAbs(target) {
		target = filepath.Join(base, target)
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

// stat describes path. With Follow a link is followed; without it a link
// is "not there".
func (o Options) stat(path string) (os.FileInfo, bool) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if !o.Follow {
			return nil, false
		}
		if fi, err = os.Stat(path); err != nil {
			return nil, false
		}
	}
	return fi, true
}

// read returns at most max bytes of a regular file that may be used. A
// longer file is refused, or with prefix cut to its first max bytes.
func (o Options) read(path string, max int, prefix bool) ([]byte, bool) {
	var f *os.File
	var err error
	if o.Follow {
		// The account's own process: links are followed, but a FIFO or a
		// device behind the name must not be opened (it could block).
		fi, serr := os.Stat(path)
		if serr != nil || !fi.Mode().IsRegular() {
			return nil, false
		}
		f, err = os.Open(path)
	} else {
		f, err = platform.OpenNoFollow(path)
	}
	if err != nil {
		return nil, false
	}
	defer f.Close()
	// Checked on the open file, so a name swapped after the check above
	// cannot stand in for it.
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !o.owned(fi, path) {
		return nil, false
	}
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

// Well-known SIDs of the owners Windows gives files an elevated process
// creates: BUILTIN\Administrators and LocalSystem.
const (
	sidAdministrators = "S-1-5-32-544"
	sidSystem         = "S-1-5-18"
)

// owned reports whether what fi describes belongs to the account.
func (o Options) owned(fi os.FileInfo, path string) bool {
	if o.Owner == "" {
		return true
	}
	owner, ok := platform.OwnerUID(fi)
	if !ok {
		owner, ok = platform.PathOwner(path)
	}
	if !ok {
		// Ownership cannot be read on this platform. The account's own
		// process is limited by its own access rights; a privileged one
		// has nothing to go by and does not read.
		return o.Follow
	}
	if owner == o.Owner {
		return true
	}
	return o.Follow && runtime.GOOS == "windows" && (owner == sidAdministrators || owner == sidSystem)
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
