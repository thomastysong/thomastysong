//go:build !windows

package gitremote

import (
	"os"

	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// fileOwner returns the account that owns what fi describes: the open file
// f, whose Stat fi is, or path as it was looked at.
func fileOwner(_ *os.File, fi os.FileInfo, path string) (string, bool) {
	if owner, ok := platform.OwnerUID(fi); ok {
		return owner, true
	}
	return platform.PathOwner(path)
}
