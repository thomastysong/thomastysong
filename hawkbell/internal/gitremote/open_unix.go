//go:build linux || darwin

package gitremote

import (
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// openFollow opens path for reading, following links, without waiting for
// a writer when it is a FIFO and without taking a terminal as the
// controlling one, and refuses anything but a regular file.
func openFollow(path string) (*os.File, error) {
	for {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, &os.PathError{Op: "open", Path: path, Err: err}
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			unix.Close(fd)
			return nil, &os.PathError{Op: "open", Path: path, Err: os.ErrInvalid}
		}
		// A regular file never blocks; the runtime then treats the
		// descriptor as an ordinary file.
		_ = unix.SetNonblock(fd, false)
		return os.NewFile(uintptr(fd), path), nil
	}
}

// identify names the open file f as it is now: the same device, inode,
// size and modification and change times mean the same content.
func identify(f *os.File, fi os.FileInfo) (configID, bool) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return configID{}, false
	}
	return configID{
		file:  strconv.FormatUint(uint64(st.Dev), 10) + ":" + strconv.FormatUint(uint64(st.Ino), 10),
		size:  fi.Size(),
		mtime: st.Mtim.Nano(),
		ctime: st.Ctim.Nano(),
	}, true
}
