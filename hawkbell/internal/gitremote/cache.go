package gitremote

import (
	"sync"
	"time"
)

// Cache answers repeated lookups of the same directory from memory and
// bounds how long a caller waits for the file system. It is for a
// long-running process that asks once per record (the daemon): a directory
// is read again only after ttl, and a lookup that does not return within
// wait (a network or user-space file system that stopped answering) is
// reported as "no repository" while it finishes, or hangs, on its own
// goroutine. At most maxBusy lookups per account are in flight (and
// maxBusyAll in all); beyond that the answer is "no repository" at once, so
// a stuck file system costs a few goroutines, never the caller, and one
// account's stuck file system does not keep the lookups of the others from
// running. Parsed config files are kept by file (see configs), so many
// directories of one repository cost one parse.
type Cache struct {
	ttl, wait time.Duration
	now       func() time.Time
	lookup    func(string, Options) (Repo, bool)
	configs   *configs

	mu       sync.Mutex
	m        map[cacheKey]cacheEntry
	busy     map[string]int // lookups in flight, by Options.Owner
	busyAll  int
	timeouts uint64
	refused  uint64
}

type cacheKey struct {
	dir, owner string
	follow     bool
}

type cacheEntry struct {
	repo Repo
	ok   bool
	at   time.Time
}

const (
	maxEntries = 2048
	maxBusy    = 4  // lookups in flight for one account
	maxBusyAll = 64 // lookups in flight in all
)

// NewCache returns a cache that keeps an answer for ttl and waits at most
// wait for a new one.
func NewCache(ttl, wait time.Duration) *Cache {
	c := &Cache{ttl: ttl, wait: wait, now: time.Now, lookup: Lookup, m: map[cacheKey]cacheEntry{}, busy: map[string]int{}}
	c.configs = newConfigs(func() time.Time { return c.now() })
	return c
}

// Lookup is the package's Lookup through the cache.
func (c *Cache) Lookup(dir string, o Options) (Repo, bool) {
	key := cacheKey{dir, o.Owner, o.Follow}
	now := c.now()
	c.mu.Lock()
	if e, ok := c.m[key]; ok && now.Sub(e.at) < c.ttl && !now.Before(e.at) {
		c.mu.Unlock()
		return e.repo, e.ok
	}
	if c.busy[o.Owner] >= maxBusy || c.busyAll >= maxBusyAll {
		c.refused++
		c.mu.Unlock()
		return Repo{}, false
	}
	c.busy[o.Owner]++
	c.busyAll++
	c.mu.Unlock()
	o.configs = c.configs

	done := make(chan cacheEntry, 1)
	go func() {
		e := cacheEntry{}
		defer func() {
			// Lookup recovers on its own; this is for a replaced lookup.
			_ = recover()
			e.at = c.now()
			c.mu.Lock()
			if c.busy[o.Owner]--; c.busy[o.Owner] <= 0 {
				delete(c.busy, o.Owner)
			}
			c.busyAll--
			if !e.repo.unanswered {
				// A config left unread for the budget is read again
				// when asked again.
				c.store(key, e)
			}
			c.mu.Unlock()
			done <- e
		}()
		e.repo, e.ok = c.lookup(dir, o)
	}()
	t := time.NewTimer(c.wait)
	defer t.Stop()
	select {
	case e := <-done:
		return e.repo, e.ok
	case <-t.C:
		c.mu.Lock()
		c.timeouts++
		// Not asked again until ttl has passed, unless the lookup comes
		// back and stores its answer first.
		if e, ok := c.m[key]; !ok || e.at.Before(now) {
			c.store(key, cacheEntry{at: now})
		}
		c.mu.Unlock()
		return Repo{}, false
	}
}

// store keeps an entry; c.mu is held. A full cache loses one entry, not
// all: directories named by one account must not cost every other its
// answers.
func (c *Cache) store(key cacheKey, e cacheEntry) {
	if _, ok := c.m[key]; !ok && len(c.m) >= maxEntries {
		dropOne(c.m)
	}
	c.m[key] = e
}

// Timeouts counts the lookups that did not return in time.
func (c *Cache) Timeouts() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.timeouts
}

// Refused counts the lookups that were not started because too many were
// in flight, and those that left a config unread because the account had
// read its share (see configs).
func (c *Cache) Refused() uint64 {
	_, throttled, _ := c.configs.counts()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refused + throttled
}

// OtherHost counts the lookups refused because a directory, or a ".git" or
// "commondir" file, named a path on another host (see LocalPath).
func (c *Cache) OtherHost() uint64 {
	_, _, remote := c.configs.counts()
	return remote
}
