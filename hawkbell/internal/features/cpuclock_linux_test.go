//go:build linux && !race

package features

import (
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// ThreadClock returns a clock that reads the CPU time of the calling
// thread, and pins the calling goroutine to that thread until release is
// called. Tests that bound how long an analysis takes measure it with this
// clock: it counts the analysis's own work only, so the bound holds to the
// same number whatever else the machine runs. A wall clock failed such
// tests when other processes kept every CPU busy. Where the thread's CPU
// time cannot be read, it is the wall clock. It is exported for the
// package's external tests.
func ThreadClock() (clock func() time.Time, release func()) {
	var ts unix.Timespec
	if unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts) != nil {
		return time.Now, func() {}
	}
	runtime.LockOSThread()
	return func() time.Time {
		var ts unix.Timespec
		_ = unix.ClockGettime(unix.CLOCK_THREAD_CPUTIME_ID, &ts)
		return time.Unix(ts.Sec, ts.Nsec)
	}, runtime.UnlockOSThread
}
