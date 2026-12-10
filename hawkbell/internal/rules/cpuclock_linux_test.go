//go:build linux && !race

package rules

import (
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// threadClock returns a clock that reads the CPU time of the calling
// thread, and pins the calling goroutine to that thread until release is
// called. Tests about the per-event deadline measure it with this clock:
// it counts the evaluation's own work only, so the budget is held to the
// same number whatever else the machine runs. A wall clock failed these
// tests when other processes kept every CPU busy (an evaluation that does
// 70 ms of work took 160 to 260 ms of wall time). Where the thread's CPU
// time cannot be read, it is the wall clock.
func threadClock() (clock func() time.Time, release func()) {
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
