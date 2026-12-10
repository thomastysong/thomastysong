package gitremote

import (
	"runtime"
	"strings"
)

// LocalPath reports whether a privileged process may look at path without
// reaching another host. On Windows only a path that starts with a drive
// letter, a colon and a separator is local: "\\host\share\...",
// "//host/share/..." (a share on another host, or a WebDAV one written
// "\\host@80\..."), the device namespace ("\\?\...", "\\.\...", where
// "\\?\UNC\host\..." is a share again, and "\??\...") and a path with a
// second colon (relative to a drive, or naming a data stream) are not.
// Looking at such a path as LocalSystem would make the machine
// authenticate to a host the path's author picked. Elsewhere every path is
// local here: a network file system is mounted by the administrator.
func LocalPath(path string) bool { return localPath(path) }

// localPath is LocalPath; a variable so that tests can apply the Windows
// rule elsewhere.
var localPath = func(path string) bool {
	return runtime.GOOS != "windows" || driveLetterPath(path)
}

// driveLetterPath reports whether path, a Windows path, is "X:\..." or
// "X:/..." with no other colon.
func driveLetterPath(path string) bool {
	if len(path) < 3 || path[1] != ':' || (path[2] != '\\' && path[2] != '/') {
		return false
	}
	if c := path[0] | 0x20; c < 'a' || c > 'z' {
		return false
	}
	return strings.IndexByte(path[2:], ':') < 0
}
