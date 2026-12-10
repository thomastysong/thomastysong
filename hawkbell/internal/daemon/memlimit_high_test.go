package daemon

import "testing"

// The soft limit is the lower of 80% of the hard limit and 90% of
// memory.high, so the collector works hard before the kernel throttles the
// daemon at memory.high, not only before it kills it at the hard limit.
func TestSoftMemoryLimitFollowsHigh(t *testing.T) {
	const mib = 1 << 20
	cases := []struct {
		name       string
		hard, high int64
		want       int64
		follows    string
	}{
		{"shipped unit: MemoryHigh=256M MemoryMax=512M", 512 * mib, 256 * mib, 241591910, "memory.high"},
		{"no memory.high: the hard limit as before", 512 * mib, 0, 429496729, "limit"},
		{"memory.high above the hard limit's share", 512 * mib, 500 * mib, 429496729, "limit"},
		{"memory.high equal to the hard limit", 512 * mib, 512 * mib, 429496729, "limit"},
		{"memory.high without a hard limit", 0, 256 * mib, 241591910, "memory.high"},
		{"neither", 0, 0, 0, ""},
		{"memory.high too small to be worth it: the hard limit's share", 512 * mib, 32 * mib, 429496729, "limit"},
		{"both too small", 32 * mib, 32 * mib, 0, ""},
		{"memory.high above a hard limit too small to be worth it", 32 * mib, 256 * mib, 0, ""},
		{"negative values are none", -1, -1, 0, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, follows := memorySoftLimit(tc.hard, tc.high)
			if got != tc.want || follows != tc.follows {
				t.Errorf("memorySoftLimit(%d, %d) = %d %q, want %d %q", tc.hard, tc.high, got, follows, tc.want, tc.follows)
			}
		})
	}
	// The shipped unit leaves the runtime about 230 MiB: below MemoryHigh,
	// above what the daemon keeps live under its byte budgets.
	if s, _ := memorySoftLimit(512*mib, 256*mib); s < 225*mib || s > 235*mib {
		t.Errorf("soft limit for the shipped unit = %d MiB", s/mib)
	}
}

// The real control group of the test process parses without error.
func TestCgroupMemoryHighHere(t *testing.T) {
	if v := cgroupMemoryHigh(); v < 0 {
		t.Errorf("cgroupMemoryHigh = %d", v)
	}
}
