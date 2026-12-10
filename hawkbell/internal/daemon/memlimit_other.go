//go:build !linux

package daemon

// cgroupMemoryLimit: control groups exist on Linux only. Elsewhere the
// runtime gets no soft limit unless GOMEMLIMIT sets one.
func cgroupMemoryLimit() int64 { return 0 }

// cgroupMemoryHigh: see cgroupMemoryLimit.
func cgroupMemoryHigh() int64 { return 0 }
