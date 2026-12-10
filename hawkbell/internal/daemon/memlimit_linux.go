package daemon

import (
	"io"
	"os"
	"path"
	"strconv"
	"strings"
)

// cgroupMemoryLimit returns the smallest memory limit set on the daemon's
// control group or any of its ancestors, in bytes (0: none found).
func cgroupMemoryLimit() int64 {
	b, err := readKernelFile("/proc/self/cgroup")
	if err != nil {
		return 0
	}
	return memoryLimitFrom("/sys/fs/cgroup", string(b))
}

// cgroupMemoryHigh returns the smallest cgroup v2 memory.high set on the
// daemon's control group or any of its ancestors, in bytes (0: none found).
func cgroupMemoryHigh() int64 {
	b, err := readKernelFile("/proc/self/cgroup")
	if err != nil {
		return 0
	}
	return memoryHighFrom("/sys/fs/cgroup", string(b))
}

// memoryLimitFrom reads the limits below root (the cgroup file system's
// mount point) for the membership listed in procCgroup (the contents of
// /proc/self/cgroup): cgroup v2 (memory.max under root) and v1 (the memory
// controller's memory.limit_in_bytes under root/memory).
func memoryLimitFrom(root, procCgroup string) int64 {
	return smallestAlong(root, procCgroup, "memory.max", "memory.limit_in_bytes")
}

// memoryHighFrom reads cgroup v2 memory.high like memoryLimitFrom reads
// memory.max. cgroup v1 has no such throttle: its memory.soft_limit_in_bytes
// only decides which groups the kernel reclaims first when the whole
// machine is short of memory, and systemd does not set it from MemoryHigh=,
// so it is not read.
func memoryHighFrom(root, procCgroup string) int64 {
	return smallestAlong(root, procCgroup, "memory.high", "")
}

// smallestAlong returns the smallest number in the file v2file (cgroup v2)
// or v1file (the v1 memory controller; "": none) of each control group
// listed in procCgroup and of its ancestors up to root (0: none).
func smallestAlong(root, procCgroup, v2file, v1file string) int64 {
	best := int64(0)
	take := func(v int64) {
		if v > 0 && (best == 0 || v < best) {
			best = v
		}
	}
	for _, line := range strings.Split(procCgroup, "\n") {
		// hierarchy-id:controllers:path
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		if len(parts) != 3 || !strings.HasPrefix(parts[2], "/") {
			continue
		}
		var dir, file string
		switch {
		case parts[0] == "0" && parts[1] == "":
			dir, file = root, v2file
		case v1file != "" && hasController(parts[1], "memory"):
			dir, file = path.Join(root, "memory"), v1file
		default:
			continue
		}
		// The control group and each ancestor up to the mount point. In a
		// container the listed path is often the host's, which does not
		// exist in the container's view; its own group is the mount point.
		p := path.Clean(parts[2])
		for i := 0; i < 64; i++ {
			take(readLimit(path.Join(dir, p, file)))
			if p == "/" {
				break
			}
			p = path.Dir(p)
		}
	}
	return best
}

func hasController(list, name string) bool {
	for _, c := range strings.Split(list, ",") {
		if c == name {
			return true
		}
	}
	return false
}

// readLimit parses one limit file: a byte count, or "max" (none). cgroup v1
// writes "no limit" as a number close to the largest int64.
func readLimit(p string) int64 {
	b, err := readKernelFile(p)
	if err != nil {
		return 0
	}
	v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || v <= 0 || v >= 1<<62 {
		return 0
	}
	return v
}

// readKernelFile reads a small file the kernel provides.
func readKernelFile(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 64<<10))
}
