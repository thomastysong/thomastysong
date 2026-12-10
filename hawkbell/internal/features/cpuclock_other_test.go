//go:build !linux || race

package features

import "time"

// ThreadClock is the wall clock where a thread's CPU time is not read (see
// cpuclock_linux_test.go): other systems, and race builds.
func ThreadClock() (clock func() time.Time, release func()) {
	return time.Now, func() {}
}
