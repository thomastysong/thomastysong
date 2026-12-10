package daemon

import (
	"log/slog"
	"os"
	"runtime/debug"
)

// The daemon runs under a memory limit (systemd MemoryMax=, a container's
// limits.memory). The Go runtime does not know about it: by default the heap
// may grow to twice what is live before a collection, so a burst of work
// (the session logs written while the daemon was down) takes the process
// past the limit and the kernel kills it, although most of that memory was
// garbage. A soft limit below the hard one makes the runtime collect harder
// as it gets close instead.
//
// The shipped unit also sets MemoryHigh= (cgroup v2 memory.high), half its
// MemoryMax. Above it the kernel throttles the group's allocations and
// reclaims its pages, so the daemon slows down well before it would be
// killed. The soft limit therefore stays below memory.high too.

const (
	// memLimitShare is the part of the hard limit given to the runtime as
	// its soft limit: the rest is for what the runtime does not count
	// (stacks of threads in system calls, the binary, page cache charged to
	// the cgroup by the files the daemon writes).
	memLimitShare = 0.8
	// memHighShare is the part of memory.high given to the runtime: the
	// throttling applies to the whole group (the binary, stacks, page
	// cache), not only the heap the runtime counts.
	memHighShare = 0.9
	// minMemLimit: below this a soft limit only makes the collector run
	// all the time; the hard limit is left to do its work alone.
	minMemLimit = 64 << 20
)

// applyMemoryLimit sets the runtime's soft memory limit from the memory
// limit and memory.high of the daemon's control group, unless GOMEMLIMIT
// already set one, and returns it (0: none set).
func applyMemoryLimit(log *slog.Logger) int64 {
	if os.Getenv("GOMEMLIMIT") != "" {
		return 0
	}
	hard, high := cgroupMemoryLimit(), cgroupMemoryHigh()
	soft, follows := memorySoftLimit(hard, high)
	if soft == 0 {
		return 0
	}
	debug.SetMemoryLimit(soft)
	if log != nil {
		log.Info("memory limit of the control group found; the runtime collects garbage before reaching it",
			"limit_bytes", hard, "high_bytes", high, "soft_limit_bytes", soft, "follows", follows)
	}
	return soft
}

// memorySoftLimit is the soft limit for a hard limit of hard bytes and a
// memory.high of high bytes (each 0: none): the lower of the two shares, a
// share too small to be worth it left out, and memory.high ignored when
// its share is not below the hard limit (the kernel kills before it
// throttles). follows names what it follows, "limit" or "memory.high" (""
// with no soft limit).
func memorySoftLimit(hard, high int64) (soft int64, follows string) {
	soft, follows = softMemoryLimit(hard), "limit"
	if high > 0 {
		h := int64(float64(high) * memHighShare)
		if h >= minMemLimit && (hard <= 0 || h < hard) && (soft == 0 || h < soft) {
			soft, follows = h, "memory.high"
		}
	}
	if soft == 0 {
		return 0, ""
	}
	return soft, follows
}

// softMemoryLimit is the soft limit for a hard limit of hard bytes (0: none).
func softMemoryLimit(hard int64) int64 {
	if hard <= 0 {
		return 0
	}
	soft := int64(float64(hard) * memLimitShare)
	if soft < minMemLimit {
		return 0
	}
	return soft
}
