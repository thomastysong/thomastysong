//go:build !linux || race

package rules

import "time"

// threadClock is the wall clock where a thread's CPU time is not read (see
// cpuclock_linux_test.go): other systems, and race builds, which skip the
// tests that bound time.
func threadClock() (clock func() time.Time, release func()) {
	return time.Now, func() {}
}
