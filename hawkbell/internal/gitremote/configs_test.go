package gitremote

import (
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// bigConfig is a config of n bytes or a little more, of remotes none of
// which is origin, so that every one of them is read and kept as the
// answer would be.
func bigConfig(n int, last string) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		b.WriteString("[remote \"r" + strconv.Itoa(i) + "\"]\n\turl = https://example.com/pad/" + strconv.Itoa(i) + ".git\n")
	}
	return b.String() + "[remote \"z\"]\n\turl = " + last + "\n"
}

// Many directories of one repository, named one after the other in an
// account's records, cost one parse of its config: answers are kept per
// config file, not per directory named.
func TestCacheParsesAConfigOnce(t *testing.T) {
	owner := me(t)
	base := root(t)
	repo := filepath.Join(base, "repo")
	write(t, filepath.Join(repo, ".git", "config"), originConfig("https://example.com/alice/diary.git"))
	c := NewCache(time.Minute, 30*time.Second)
	for i := 0; i < 10000; i++ {
		dir := filepath.Join(repo, "d"+strconv.Itoa(i), "x")
		if got, ok := c.Lookup(dir, Options{Owner: owner}); !ok || len(got.Remotes) != 1 || got.Root != repo {
			t.Fatalf("lookup %d: %+v ok=%v", i, got, ok)
		}
	}
	if parses, _, _ := c.configs.counts(); parses != 1 {
		t.Errorf("the config was parsed %d times for 10000 directories of one repository", parses)
	}

	// Repositories whose configs are hard links of one file: one parse
	// (making a link changes the file's change time, so they are made
	// first).
	var linked []string
	for i := 0; i < 20; i++ {
		other := filepath.Join(base, "linked"+strconv.Itoa(i))
		if err := os.MkdirAll(filepath.Join(other, ".git"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(repo, ".git", "config"), filepath.Join(other, ".git", "config")); err != nil {
			t.Skip("no hard links here")
		}
		linked = append(linked, other)
	}
	before, _, _ := c.configs.counts()
	for i, other := range linked {
		if _, ok := c.Lookup(other, Options{Owner: owner}); !ok {
			t.Fatalf("linked config %d not read", i)
		}
	}
	if parses, _, _ := c.configs.counts(); parses-before != 1 {
		t.Errorf("hard links of one config were parsed %d times", parses-before)
	}

	// A config that changed is read again: never an old answer for it.
	write(t, filepath.Join(repo, ".git", "config"), originConfig("https://example.com/alice/renamed-diary.git"))
	if got, ok := c.Lookup(filepath.Join(repo, "fresh"), Options{Owner: owner}); !ok || !reflect.DeepEqual(got.Remotes, []string{"https://example.com/alice/renamed-diary.git"}) {
		t.Errorf("after the config changed: %+v ok=%v", got, ok)
	}
}

// What is kept is never an answer for a file the checks refuse: the file
// is opened and checked on every lookup before what is kept is used.
func TestCacheChecksBeforeKeptAnswers(t *testing.T) {
	owner := me(t)
	base := root(t)
	repo := filepath.Join(base, "repo")
	cfg := filepath.Join(repo, ".git", "config")
	write(t, cfg, originConfig("https://example.com/alice/diary.git"))
	c := NewCache(time.Minute, 30*time.Second)
	if _, ok := c.Lookup(filepath.Join(repo, "a"), Options{Owner: owner}); !ok {
		t.Fatal("premise: the config was not read")
	}
	prev := ownerOf
	defer func() { ownerOf = prev }()
	ownerOf = func(f *os.File, fi os.FileInfo, path string) (string, bool) {
		if path == cfg {
			return "someone-else", true
		}
		return prev(f, fi, path)
	}
	if got, ok := c.Lookup(filepath.Join(repo, "b"), Options{Owner: owner}); ok {
		t.Errorf("a config that is no longer the account's was answered from memory: %+v", got)
	}
}

// An account that changes its config all the time (touching it is
// enough) cannot have root parse it for every record: past its read
// budget a config is not read, the lookup is counted as unanswered and
// not kept, and other accounts read as before.
func TestCacheReadBudget(t *testing.T) {
	owner := me(t)
	base := root(t)
	repo := filepath.Join(base, "repo")
	cfg := filepath.Join(repo, ".git", "config")
	write(t, cfg, bigConfig(maxConfig, "https://example.com/alice/x.git"))
	calm := filepath.Join(base, "calm")
	write(t, filepath.Join(calm, ".git", "config"), originConfig("https://example.com/bob/x.git"))

	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	c := NewCache(time.Minute, 30*time.Second)
	c.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	stamp := time.Unix(1_700_000_000, 0)
	touch := func() {
		stamp = stamp.Add(time.Second)
		if err := os.Chtimes(cfg, stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	answered, refused := 0, 0
	for i := 0; i < 64; i++ {
		touch()
		if _, ok := c.Lookup(filepath.Join(repo, "d"+strconv.Itoa(i)), Options{Owner: owner}); ok {
			answered++
		} else {
			refused++
		}
	}
	if want := readBurst / maxConfig; answered != want || refused != 64-want {
		t.Errorf("answered %d and refused %d, want %d and %d", answered, refused, want, 64-want)
	}
	if parses, _, _ := c.configs.counts(); parses != uint64(answered) {
		t.Errorf("%d parses for %d answers", parses, answered)
	}
	if c.Refused() != uint64(refused) {
		t.Errorf("Refused() = %d, want %d", c.Refused(), refused)
	}
	// Another account's lookups are answered.
	if _, ok := c.Lookup(calm, Options{Owner: owner + "x"}); ok {
		t.Error("premise: another account's lookup of this account's repository was answered")
	}
	// A refusal is not kept: the same directory is answered once the
	// budget has grown back.
	mu.Lock()
	now = now.Add(time.Second)
	mu.Unlock()
	if _, ok := c.Lookup(filepath.Join(repo, "d63"), Options{Owner: owner}); !ok {
		t.Error("a directory refused for the budget was not answered later")
	}
	// An unchanged config costs nothing of the budget.
	for i := 0; i < 100; i++ {
		if _, ok := c.Lookup(filepath.Join(repo, "same"+strconv.Itoa(i)), Options{Owner: owner}); !ok {
			t.Fatalf("unchanged config, lookup %d refused", i)
		}
	}
}

// A full cache gives up one answer for a new one, not all of them.
func TestCacheFullKeepsOtherAnswers(t *testing.T) {
	var mu sync.Mutex
	calls := map[string]int{}
	c := NewCache(time.Minute, time.Second)
	c.lookup = func(dir string, _ Options) (Repo, bool) {
		mu.Lock()
		calls[dir]++
		mu.Unlock()
		return Repo{Root: dir}, true
	}
	for i := 0; i < maxEntries+100; i++ {
		c.Lookup("/d/"+strconv.Itoa(i), Options{Owner: "1"})
	}
	c.mu.Lock()
	n := len(c.m)
	c.mu.Unlock()
	if n != maxEntries {
		t.Fatalf("%d answers kept, want %d", n, maxEntries)
	}
	again := 0
	for i := 0; i < maxEntries+100; i++ {
		c.Lookup("/d/"+strconv.Itoa(i), Options{Owner: "1"})
	}
	mu.Lock()
	for _, k := range calls {
		if k > 1 {
			again++
		}
	}
	mu.Unlock()
	// Each new answer pushes one out; most are still there.
	if again > 400 {
		t.Errorf("%d of %d directories had to be looked up again", again, maxEntries+100)
	}
}

// A config longer than what is read says so.
func TestLookupTruncated(t *testing.T) {
	owner := me(t)
	base := root(t)
	for _, c := range []struct {
		name, body string
		cut        bool
	}{
		{"small", originConfig("https://example.com/a/b.git"), false},
		{"over the byte cap", bigConfig(maxConfig+1000, "https://example.com/alice/late.git"), true},
		{"over the line cap", strings.Repeat("[core]\n", maxLines) + "[remote \"origin\"]\n\turl = https://example.com/alice/late.git\n", true},
		{"exactly the line cap", strings.Repeat("[core]\n", maxLines-2) + "[remote \"origin\"]\n\turl = https://example.com/alice/x.git\n", false},
	} {
		dir := filepath.Join(base, strings.ReplaceAll(c.name, " ", "-"))
		write(t, filepath.Join(dir, ".git", "config"), c.body)
		for _, follow := range []bool{true, false} {
			got, ok := Lookup(dir, Options{Owner: owner, Follow: follow})
			if !ok || got.Truncated != c.cut {
				t.Errorf("%s (follow=%v): %+v ok=%v, want Truncated=%v", c.name, follow, got.Truncated, ok, c.cut)
			}
			for _, r := range got.Remotes {
				if strings.Contains(r, "late") {
					t.Errorf("%s: a remote past the cap was read", c.name)
				}
			}
		}
	}
}
