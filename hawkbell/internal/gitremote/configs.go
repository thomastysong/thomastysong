package gitremote

import (
	"sync"
	"time"
)

// configs is what a Cache keeps between lookups about config files: the
// remotes of each file it parsed, by the identity of the file, and how much
// each account had read.
//
// A lookup costs a walk of a few names and, for a config file, a parse of
// up to 512 KiB. The daemon looks up every directory a record names, for
// every account, on the goroutine of the collector that read the record.
// Keyed by directory alone, an account whose session log names a new
// directory on every line would have root read and parse the same large
// config again for every line while the records of every other account
// wait. Keyed by file, the parse is done once per change of the file.
// Changing the file on purpose (even touching it changes its identity) is
// what remains, so the bytes of config one account has read are counted as
// well: past readBurst, at readRate a second, a config that has to be read
// is not, the record is not excluded and the lookup is counted with the
// unanswered ones (Cache.Refused). Only that account's records are
// affected, and its config is its own to change.
type configs struct {
	now func() time.Time

	mu     sync.Mutex
	byID   map[configID]parsedConfig
	budget map[string]*allowance // by Options.Owner

	parses, throttled, remote uint64
}

type configID struct {
	file         string // device and inode; on Windows volume and file index
	size         int64
	mtime, ctime int64
}

type parsedConfig struct {
	remotes []string
	cut     bool
}

type allowance struct {
	left float64   // bytes that may still be read
	at   time.Time // when left was last topped up
}

const (
	maxConfigs = 512     // parsed config files kept
	maxBudgets = 1024    // accounts whose reads are counted
	readBurst  = 8 << 20 // config bytes an account may read at once
	readRate   = 1 << 20 // and per second after that
)

func newConfigs(now func() time.Time) *configs {
	return &configs{now: now, byID: map[configID]parsedConfig{}, budget: map[string]*allowance{}}
}

func (c *configs) get(id configID) (parsedConfig, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg, ok := c.byID[id]
	return cfg, ok
}

func (c *configs) put(id configID, cfg parsedConfig) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.byID) >= maxConfigs {
		dropOne(c.byID)
	}
	c.byID[id] = cfg
}

// spend takes n bytes from owner's allowance, or reports that it has not
// got them.
func (c *configs) spend(owner string, n int64) bool {
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.budget[owner]
	switch {
	case a == nil:
		if len(c.budget) >= maxBudgets {
			dropOne(c.budget)
		}
		a = &allowance{left: readBurst, at: now}
		c.budget[owner] = a
	case now.After(a.at):
		a.left = min(readBurst, a.left+now.Sub(a.at).Seconds()*readRate)
		a.at = now
	case now.Before(a.at):
		a.at = now // a clock that went back tops nothing up
	}
	if a.left < float64(n) {
		c.throttled++
		return false
	}
	a.left -= float64(n)
	return true
}

func (c *configs) parsed() {
	c.mu.Lock()
	c.parses++
	c.mu.Unlock()
}

func (c *configs) otherHost() {
	c.mu.Lock()
	c.remote++
	c.mu.Unlock()
}

func (c *configs) counts() (parses, throttled, remote uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.parses, c.throttled, c.remote
}

// dropOne removes one entry of a full map, whichever the iteration starts
// with, so that one caller filling it does not empty it for the others.
func dropOne[K comparable, V any](m map[K]V) {
	for k := range m {
		delete(m, k)
		return
	}
}
