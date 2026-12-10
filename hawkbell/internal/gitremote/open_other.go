//go:build !linux && !darwin

package gitremote

import (
	"os"

	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// openFollow opens path for reading, following links. On Windows a named
// pipe is not in the file namespace, so an open of a name there does not
// wait for a writer.
func openFollow(path string) (*os.File, error) { return os.Open(path) }

// identify names the open file f as it is now: the same file (on Windows
// volume and file index), size and modification time mean the same
// content. There is no change time to add here: a file rewritten with the
// same size and its modification time set back is taken for the old one
// until it leaves the cache, which only its owner can arrange.
func identify(f *os.File, fi os.FileInfo) (configID, bool) {
	id, err := platform.FileIDOf(f)
	if err != nil || id == "" {
		return configID{}, false
	}
	return configID{file: id, size: fi.Size(), mtime: fi.ModTime().UnixNano()}, true
}
