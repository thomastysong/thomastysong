package gitremote

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCache(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	calls := map[string]int{}
	c := NewCache(time.Minute, time.Second)
	c.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	c.lookup = func(dir string, o Options) (Repo, bool) {
		mu.Lock()
		defer mu.Unlock()
		calls[dir+"|"+o.Owner]++
		if dir == "/none" {
			return Repo{}, false
		}
		return Repo{Root: dir, Remotes: []string{"https://example.com/" + o.Owner}}, true
	}
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	count := func(k string) int { mu.Lock(); defer mu.Unlock(); return calls[k] }

	for i := 0; i < 3; i++ {
		if r, ok := c.Lookup("/a", Options{Owner: "1"}); !ok || r.Root != "/a" || r.Remotes[0] != "https://example.com/1" {
			t.Fatalf("lookup %d: %+v %v", i, r, ok)
		}
		if _, ok := c.Lookup("/none", Options{Owner: "1"}); ok {
			t.Fatal("a miss turned into a hit")
		}
	}
	if count("/a|1") != 1 || count("/none|1") != 1 {
		t.Fatalf("answers were not kept: %v", calls)
	}
	// Another account asking about the same directory gets its own answer.
	if r, _ := c.Lookup("/a", Options{Owner: "2"}); r.Remotes[0] != "https://example.com/2" || count("/a|2") != 1 {
		t.Fatalf("answer shared between accounts: %+v", r)
	}
	advance(time.Minute)
	c.Lookup("/a", Options{Owner: "1"})
	if count("/a|1") != 2 {
		t.Fatalf("answer kept past its time: %d lookups", count("/a|1"))
	}
	// A clock that went back does not make an answer live for ever.
	advance(-time.Hour)
	c.Lookup("/a", Options{Owner: "1"})
	if count("/a|1") != 3 {
		t.Fatalf("answer from the future was kept: %d lookups", count("/a|1"))
	}
}

// A file system that stops answering costs the caller the wait once per
// directory and a bounded number of goroutines.
func TestCacheStuckLookup(t *testing.T) {
	release := make(chan struct{})
	var started atomic.Int32
	c := NewCache(time.Minute, 20*time.Millisecond)
	c.lookup = func(dir string, _ Options) (Repo, bool) {
		started.Add(1)
		<-release
		return Repo{Root: dir}, true
	}
	t0 := time.Now()
	for i := 0; i < 3; i++ {
		if _, ok := c.Lookup("/stuck", Options{}); ok {
			t.Fatal("a stuck lookup answered")
		}
	}
	if started.Load() != 1 {
		t.Fatalf("%d lookups started for one stuck directory", started.Load())
	}
	for i := 0; i < 2*maxBusy; i++ {
		c.Lookup("/stuck/"+string(rune('a'+i)), Options{})
	}
	if n := started.Load(); n != maxBusy {
		t.Fatalf("%d lookups in flight, want at most %d", n, maxBusy)
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("callers waited %v", d)
	}
	if c.Timeouts() != maxBusy {
		t.Fatalf("timeouts %d, want %d", c.Timeouts(), maxBusy)
	}
	close(release)
	// Once the file system answers, the answer is used.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r, ok := c.Lookup("/stuck", Options{}); ok && r.Root == "/stuck" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the late answer was never used")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A lookup that panics is an answer of "no repository", not a crash.
func TestCachePanic(t *testing.T) {
	c := NewCache(time.Minute, time.Second)
	c.lookup = func(string, Options) (Repo, bool) { panic("injected") }
	if _, ok := c.Lookup("/p", Options{}); ok {
		t.Fatal("a panic answered")
	}
}

// One account's file system that stopped answering must not keep the
// lookups of other accounts from running: their repositories would go
// unrecognized for as long as the first account's lookups hang.
func TestCacheStuckAccountDoesNotStarveOthers(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	c := NewCache(time.Minute, 20*time.Millisecond)
	c.lookup = func(dir string, o Options) (Repo, bool) {
		if o.Owner == "stuck" {
			<-release
		}
		return Repo{Root: dir}, true
	}
	for i := 0; i < 3*maxBusy; i++ {
		c.Lookup("/s/"+string(rune('a'+i)), Options{Owner: "stuck"})
	}
	if r, ok := c.Lookup("/fine", Options{Owner: "other"}); !ok || r.Root != "/fine" {
		t.Fatalf("another account's lookup was not answered: %+v %v", r, ok)
	}
	if c.Refused() == 0 {
		t.Fatal("lookups past the limit were not counted")
	}
}
