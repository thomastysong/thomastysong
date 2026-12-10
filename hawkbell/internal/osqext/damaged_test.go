package osqext

import (
	"bytes"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// overwriteTable fills the b-tree root pages of one table and its indexes
// with 0xff, as a disk fault leaves them: the schema and every other table
// of the file still read.
func overwriteTable(t *testing.T, path, name string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	var size int64
	if err := db.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query("SELECT rootpage FROM sqlite_master WHERE tbl_name = ? AND rootpage > 1", name)
	if err != nil {
		t.Fatal(err)
	}
	var roots []int64
	for rows.Next() {
		var r int64
		if err := rows.Scan(&r); err != nil {
			t.Fatal(err)
		}
		roots = append(roots, r)
	}
	rows.Close()
	db.Close()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, r := range roots {
		if _, err := f.WriteAt(bytes.Repeat([]byte{0xff}, int(size)), (r-1)*size); err != nil {
			t.Fatal(err)
		}
	}
}

func query(t *testing.T, src *source, name string) ([]map[string]string, error) {
	t.Helper()
	def, ok := state.Table(name)
	if !ok {
		t.Fatalf("no table %s", name)
	}
	return generator(src, def)(t.Context(), table.QueryContext{})
}

// A file in which one table is damaged while the health table still
// answers: a policy reads a fresh heartbeat there, so an empty answer for
// the damaged table would pass "no violation" on a host that may hold one.
// The damaged table must never answer empty rows while health answers;
// once the damage is seen, every table, health included, reads empty, so
// every policy fails and the host joins "sensor unhealthy".
func TestDamagedTableNeverReadsEmptyWhileHealthAnswers(t *testing.T) {
	for _, damaged := range []string{"detections", "agents", "sessions"} {
		t.Run(damaged, func(t *testing.T) {
			logged := captureLog(t)
			path := filepath.Join(t.TempDir(), "state.db")
			if err := writeState(t, path).Close(); err != nil {
				t.Fatal(err)
			}
			good, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			overwriteTable(t, path, damaged)
			src := newSource(path)
			defer src.close()

			// Before anything read the damaged table, health answers.
			if rows, err := query(t, src, "health"); err != nil || len(rows) != 1 {
				t.Fatalf("health before the damage was seen: rows=%d err=%v", len(rows), err)
			}
			rows, err := query(t, src, damaged)
			if err == nil {
				t.Fatalf("damaged table %s answered %d rows and no error: a policy over it passes on a fresh heartbeat", damaged, len(rows))
			}
			allEmpty(t, src, "after the damage was seen")
			allEmpty(t, src, "after the damage was seen (asked again)")
			lines := logged()
			if len(lines) == 0 || !strings.Contains(lines[0], path) || !strings.Contains(lines[0], "damaged") {
				t.Fatalf("the damage was not logged with the file name: %q", lines)
			}

			// Checked again while unchanged: still damaged, still refused.
			prev := damagedRecheckEvery
			damagedRecheckEvery = 0
			defer func() { damagedRecheckEvery = prev }()
			allEmpty(t, src, "checked again, still damaged")
			damagedRecheckEvery = prev

			// Repaired in place (same file, new content): the change is
			// checked at once and the file is served again.
			if err := os.WriteFile(path, good, 0o600); err != nil {
				t.Fatal(err)
			}
			if rows, err := query(t, src, damaged); err != nil || len(rows) == 0 {
				t.Fatalf("%s after the file was repaired in place: rows=%d err=%v", damaged, len(rows), err)
			}
		})
	}
}

// Damage the health table itself can no longer vouch for reads as empty
// at once, like a file that is not a database; a replaced file is served.
func TestDamagedHealthTableReadsEmpty(t *testing.T) {
	captureLog(t)
	path := filepath.Join(t.TempDir(), "state.db")
	if err := writeState(t, path).Close(); err != nil {
		t.Fatal(err)
	}
	overwriteTable(t, path, "health")
	src := newSource(path)
	defer src.close()
	if rows, err := query(t, src, "health"); err != nil || rows == nil || len(rows) != 0 {
		t.Fatalf("overwritten health table: rows=%v err=%v, want an empty table", rows, err)
	}
	allEmpty(t, src, "health table overwritten")
	os.Remove(path)
	writeState(t, path)
	if rows, err := query(t, src, "health"); err != nil || len(rows) != 1 {
		t.Fatalf("after the file was replaced: rows=%d err=%v", len(rows), err)
	}
}
