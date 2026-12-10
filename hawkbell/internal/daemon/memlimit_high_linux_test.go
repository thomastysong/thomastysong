package daemon

import (
	"path/filepath"
	"testing"
)

// cgroup v2 memory.high is where the kernel starts to throttle and reclaim
// the group (systemd MemoryHigh=, the shipped unit's 256M). It is read like
// memory.max: the smallest number along the group's path; "max" is none.
// cgroup v1 has no such file.
func TestMemoryHighFromCgroup(t *testing.T) {
	type file struct{ path, body string }
	cases := []struct {
		name  string
		files []file
		self  string // /proc/self/cgroup
		want  int64
	}{
		{
			name: "v2 systemd service with MemoryHigh=256M",
			files: []file{
				{"system.slice/hawkbell.service/memory.high", "268435456\n"},
				{"system.slice/hawkbell.service/memory.max", "536870912\n"},
				{"system.slice/memory.high", "max\n"},
			},
			self: "0::/system.slice/hawkbell.service\n",
			want: 256 << 20,
		},
		{
			name:  "v2 memory.high unset",
			files: []file{{"system.slice/hawkbell.service/memory.high", "max\n"}},
			self:  "0::/system.slice/hawkbell.service\n",
			want:  0,
		},
		{
			name: "v2 on an ancestor only, the smaller of two",
			files: []file{
				{"kubepods.slice/memory.high", "1073741824\n"},
				{"kubepods.slice/pod1/memory.high", "402653184\n"},
				{"kubepods.slice/pod1/c1/memory.high", "max\n"},
			},
			self: "0::/kubepods.slice/pod1/c1\n",
			want: 384 << 20,
		},
		{
			name:  "v2 container namespace: the listed path is the mount point",
			files: []file{{"memory.high", "268435456\n"}},
			self:  "0::/\n",
			want:  256 << 20,
		},
		{
			name: "v1 only: no memory.high, soft_limit_in_bytes is not read",
			files: []file{
				{"memory/memory.limit_in_bytes", "536870912\n"},
				{"memory/memory.soft_limit_in_bytes", "268435456\n"},
				{"memory/memory.high", "268435456\n"},
			},
			self: "4:memory:/\n",
			want: 0,
		},
		{
			name:  "garbage",
			files: []file{{"x/memory.high", "-1\n"}, {"memory.high", "a lot\n"}},
			self:  "0::/x\n",
			want:  0,
		},
		{
			name:  "a path that climbs out of the mount point stays inside it",
			files: []file{{"memory.high", "268435456\n"}},
			self:  "0::/../../etc\n",
			want:  256 << 20,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			for _, f := range tc.files {
				mustWrite(t, filepath.Join(root, filepath.FromSlash(f.path)), f.body, 0o644)
			}
			if got := memoryHighFrom(root, tc.self); got != tc.want {
				t.Errorf("memoryHighFrom = %d, want %d", got, tc.want)
			}
		})
	}
}
