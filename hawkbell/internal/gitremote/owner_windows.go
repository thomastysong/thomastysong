//go:build windows

package gitremote

import (
	"os"

	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"golang.org/x/sys/windows"
)

// fileOwner returns the SID that owns what fi describes. For an open file
// it is read from the handle, so a name swapped after the open cannot
// stand in for it; for a directory or a link, which are looked at by name,
// from the name. UNVERIFIED: compiled, not run.
func fileOwner(f *os.File, _ os.FileInfo, path string) (string, bool) {
	if f == nil {
		return platform.PathOwner(path)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return "", false
	}
	return owner.String(), true
}
