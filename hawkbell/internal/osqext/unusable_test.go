package osqext

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// captureLog collects what the extension logs for the length of a test.
func captureLog(t *testing.T) func() []string {
	t.Helper()
	var mu sync.Mutex
	var lines []string
	prev := Logf
	Logf = func(f string, a ...any) { mu.Lock(); lines = append(lines, fmt.Sprintf(f, a...)); mu.Unlock() }
	t.Cleanup(func() { Logf = prev })
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), lines...)
	}
}

// allEmpty queries every table once and fails unless each answers with no
// rows and no error.
func allEmpty(t *testing.T, src *source, what string) {
	t.Helper()
	for _, def := range state.Tables {
		rows, err := generator(src, def)(t.Context(), table.QueryContext{})
		if err != nil {
			t.Errorf("%s: %s returned an error (Fleet shows no response, the host is in no problem label): %v", what, def.OsqueryName(), err)
			continue
		}
		if rows == nil || len(rows) != 0 {
			t.Errorf("%s: %s returned %d rows (nil=%v), want an empty table", what, def.OsqueryName(), len(rows), rows == nil)
		}
	}
}

// A state database that exists but cannot be used must read like a missing
// one: empty tables, so that the heartbeat guard fails every policy and
// puts the host in "sensor unhealthy". A query error would leave Fleet with
// no response and the host outside every problem label.
func TestUnusableDatabaseReadsAsEmpty(t *testing.T) {
	real := func(t *testing.T) []byte {
		t.Helper()
		p := filepath.Join(t.TempDir(), "state.db")
		s := writeState(t, p)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for _, tc := range []struct {
		name  string
		plant func(t *testing.T, path string)
	}{
		{"not a database", func(t *testing.T, path string) {
			os.WriteFile(path, []byte(strings.Repeat("this is not sqlite ", 400)), 0o600)
		}},
		{"an empty file's worth of zero bytes", func(t *testing.T, path string) {
			os.WriteFile(path, make([]byte, 8192), 0o600)
		}},
		{"a database cut off after its first page", func(t *testing.T, path string) {
			os.WriteFile(path, real(t)[:4096], 0o600)
		}},
		{"a database with its pages overwritten", func(t *testing.T, path string) {
			b := real(t)
			for i := 4096; i < len(b); i++ {
				b[i] = 0xA5
			}
			os.WriteFile(path, b, 0o600)
		}},
		{"a directory at the path", func(t *testing.T, path string) { os.Mkdir(path, 0o700) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := captureLog(t)
			path := filepath.Join(t.TempDir(), "state.db")
			tc.plant(t, path)
			src := newSource(path)
			defer src.close()
			allEmpty(t, src, tc.name)
			allEmpty(t, src, tc.name+" (asked again)")
			lines := logged()
			if len(lines) == 0 {
				t.Fatal("nothing was logged: an operator could not tell a damaged database from a missing one")
			}
			if len(lines) > 2 {
				t.Errorf("%d log lines for %d queries; one per cause is enough:\n%s", len(lines), 2*len(state.Tables), strings.Join(lines, "\n"))
			}
			if !strings.Contains(lines[0], path) {
				t.Errorf("log line does not name the file: %s", lines[0])
			}

			// Repaired without restarting osquery: rows are served again.
			os.RemoveAll(path)
			writeState(t, path)
			health, _ := state.Table("health")
			rows, err := generator(src, health)(t.Context(), table.QueryContext{})
			if err != nil || len(rows) != 1 {
				t.Fatalf("after the database was replaced by a good one: rows=%v err=%v", rows, err)
			}
		})
	}
}

// The neighbours that must keep their meaning: a healthy database is
// served, and a caller that gave up gets an error, not an empty table that
// would read as "sensor absent".
func TestUsableDatabaseAndCancelledQueryAreNotEmpty(t *testing.T) {
	logged := captureLog(t)
	path := filepath.Join(t.TempDir(), "state.db")
	writeState(t, path)
	src := newSource(path)
	defer src.close()
	for _, def := range state.Tables {
		rows, err := generator(src, def)(t.Context(), table.QueryContext{})
		if err != nil || len(rows) == 0 {
			t.Errorf("%s on a healthy database: %d rows, err %v", def.OsqueryName(), len(rows), err)
		}
	}
	if l := logged(); len(l) != 0 {
		t.Errorf("a healthy database was logged about: %v", l)
	}
}
