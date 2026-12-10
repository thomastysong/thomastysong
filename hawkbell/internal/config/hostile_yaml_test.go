package config

import (
	"strings"
	"testing"
	"time"
)

// A configuration file is input like any other: whatever it holds, Load
// returns an error or a configuration and never panics. The YAML decoder
// turns its own failures into errors but lets a runtime panic through, and
// a merge key ("<<") next to a mapping or sequence used as a key makes it
// hash that value.
func TestLoadNeverPanicsOnMergeKeys(t *testing.T) {
	for _, tc := range []struct {
		name, body string
	}{
		{"merge key, mapping as key, no value", "<<:\n{}:"},
		{"merge key, mapping as key", "<<:\n{}: 1"},
		{"merge value, sequence as key beside it", "<<: {heartbeat: 90s}\n[a]: 1\n"},
		{"mapping as key inside the merged mapping", "tags: []\n<<: {? {a: b} : c}\n"},
		{"merge into a map-typed setting", "labels:\n  <<: {a: b}\n  {}: x\n"},
		{"merge through an alias", "labels: &l {? [x] : y}\ntags: []\n<<: *l\n"},
		{"merge value is a scalar", "<<: 1\nheartbeat: 90s\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("Load panicked: %v", r)
				}
			}()
			c, err := Load(write(t, tc.body), "/d")
			if err == nil {
				t.Fatalf("no error; loaded %+v", c)
			}
			if c != nil {
				t.Errorf("a configuration was returned with the error %v", err)
			}
			if !strings.Contains(err.Error(), "config ") {
				t.Errorf("the error does not name the file: %v", err)
			}
		})
	}
}

// The neighbours that must keep loading: merge keys with ordinary content
// are YAML an operator may write.
func TestLoadAcceptsOrdinaryMergeKeys(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		check      func(c *Config) bool
	}{
		{"top-level merge", "<<: {heartbeat: 90s}\nprivacy:\n  profile: standard\n",
			func(c *Config) bool { return c.Heartbeat.D() == 90*time.Second && c.Privacy.Profile == "standard" }},
		{"anchor and alias merge", "privacy: &p\n  profile: standard\nguard:\n  mode: advisory\ntags: [a]\nlimits:\n  <<: {activity_burst: 7}\n",
			func(c *Config) bool { return c.Privacy.Profile == "standard" && c.Limits.ActivityBurst == 7 }},
		{"explicit key wins over the merged one", "<<: {heartbeat: 90s}\nheartbeat: 2m\n",
			func(c *Config) bool { return c.Heartbeat.D() == 2*time.Minute }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(write(t, tc.body), "/d")
			if err != nil {
				t.Fatal(err)
			}
			if !tc.check(c) {
				t.Fatalf("merge not applied: heartbeat %s, profile %s, burst %d", c.Heartbeat.D(), c.Privacy.Profile, c.Limits.ActivityBurst)
			}
		})
	}
}
