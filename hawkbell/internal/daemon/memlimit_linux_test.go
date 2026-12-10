package daemon

import (
	"path/filepath"
	"testing"
)

func TestMemoryLimitFromCgroup(t *testing.T) {
	type file struct{ path, body string }
	cases := []struct {
		name  string
		files []file
		self  string // /proc/self/cgroup
		want  int64
	}{
		{
			name: "v2 systemd service with MemoryMax=512M",
			files: []file{
				{"system.slice/hawkbell.service/memory.max", "536870912\n"},
				{"system.slice/memory.max", "max\n"},
				{"memory.max", "max\n"},
			},
			self: "0::/system.slice/hawkbell.service\n",
			want: 512 << 20,
		},
		{
			name: "v2 limit on an ancestor only",
			files: []file{
				{"kubepods.slice/pod1/memory.max", "1073741824\n"},
				{"kubepods.slice/pod1/c1/memory.max", "max\n"},
			},
			self: "0::/kubepods.slice/pod1/c1\n",
			want: 1 << 30,
		},
		{
			name:  "v2 container namespace: the listed path is the mount point",
			files: []file{{"memory.max", "536870912\n"}},
			self:  "0::/\n",
			want:  512 << 20,
		},
		{
			name: "v2 the smaller of two limits",
			files: []file{
				{"a/memory.max", "268435456\n"},
				{"a/b/memory.max", "536870912\n"},
			},
			self: "0::/a/b\n",
			want: 256 << 20,
		},
		{
			name:  "v2 no limit",
			files: []file{{"user.slice/memory.max", "max\n"}},
			self:  "0::/user.slice\n",
			want:  0,
		},
		{
			name: "v1 memory controller; host path absent in the container's view",
			files: []file{
				{"memory/memory.limit_in_bytes", "536870912\n"},
			},
			self: "12:pids:/docker/abc\n4:memory:/docker/abc\n1:name=systemd:/docker/abc\n",
			want: 512 << 20,
		},
		{
			name:  "v1 unlimited",
			files: []file{{"memory/memory.limit_in_bytes", "9223372036854771712\n"}},
			self:  "4:memory:/\n",
			want:  0,
		},
		{
			name:  "garbage in the files",
			files: []file{{"x/memory.max", "-5\n"}, {"memory.max", "lots\n"}},
			self:  "0::/x\nnot a line\n::\n0::relative\n",
			want:  0,
		},
		{
			name:  "a path that climbs out of the mount point stays inside it",
			files: []file{{"memory.max", "536870912\n"}},
			self:  "0::/../../etc\n",
			want:  512 << 20,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, f := range tc.files {
				mustWrite(t, filepath.Join(root, filepath.FromSlash(f.path)), f.body, 0o644)
			}
			if got := memoryLimitFrom(root, tc.self); got != tc.want {
				t.Errorf("memoryLimitFrom = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSoftMemoryLimit(t *testing.T) {
	for _, tc := range []struct{ hard, want int64 }{
		{0, 0},
		{-1, 0},
		{32 << 20, 0}, // too small to be worth a soft limit
		{512 << 20, 429496729},
		{8 << 30, 6871947673},
	} {
		if got := softMemoryLimit(tc.hard); got != tc.want {
			t.Errorf("softMemoryLimit(%d) = %d, want %d", tc.hard, got, tc.want)
		}
	}
	// 512 MiB, the shipped unit's MemoryMax, leaves the runtime about 410 MiB.
	if s := softMemoryLimit(512 << 20); s < 400<<20 || s > 420<<20 {
		t.Errorf("soft limit for 512 MiB = %d MiB", s>>20)
	}
}

// The real control group of the test process parses without error; what
// it holds depends on the machine.
func TestCgroupMemoryLimitHere(t *testing.T) {
	if v := cgroupMemoryLimit(); v < 0 {
		t.Errorf("cgroupMemoryLimit = %d", v)
	}
}
