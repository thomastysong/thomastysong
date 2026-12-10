package state

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// overwritePages fills the b-tree root pages of table (and of its indexes)
// with 0xff, the way a disk fault leaves a page: the rest of the file,
// the schema and the other tables stay readable.
func overwritePages(t *testing.T, path, table string) {
	t.Helper()
	db := rawDB(t, path)
	var size int64
	if err := db.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Query("SELECT rootpage FROM sqlite_master WHERE tbl_name = ? AND rootpage > 1", table)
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
	if len(roots) == 0 {
		t.Fatalf("no pages for table %s", table)
	}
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

func closedCopy(t *testing.T) string {
	t.Helper()
	s, c := newStore(t)
	populate(t, s, c)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	return s.Path()
}

func TestDamagedTellsDamageFromContention(t *testing.T) {
	queryErr := func(t *testing.T, path, table string) error {
		t.Helper()
		ro, err := OpenReadOnly(path)
		if err != nil {
			return err
		}
		defer ro.Close()
		_, err = ro.Query(table, nil)
		return err
	}

	t.Run("malformed page", func(t *testing.T) {
		path := closedCopy(t)
		overwritePages(t, path, "detections")
		err := queryErr(t, path, "detections")
		if err == nil || !Damaged(err) {
			t.Fatalf("query on an overwritten table: err %v, Damaged %v", err, Damaged(err))
		}
		// The other tables still read.
		if err := queryErr(t, path, "health"); err != nil {
			t.Fatalf("health on the same file: %v", err)
		}
	})
	t.Run("not a database", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "state.db")
		os.WriteFile(path, bytes.Repeat([]byte("this is not sqlite "), 400), 0o600)
		err := queryErr(t, path, "health")
		if err == nil || !Damaged(err) {
			t.Fatalf("query on a file that is not a database: err %v, Damaged %v", err, Damaged(err))
		}
	})
	t.Run("locked by a writer", func(t *testing.T) {
		path := closedCopy(t)
		w, err := sql.Open("sqlite", "file:"+path+"?_pragma=locking_mode(EXCLUSIVE)")
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()
		w.SetMaxOpenConns(1)
		if _, err := w.Exec("BEGIN EXCLUSIVE; DELETE FROM sessions WHERE 0;"); err != nil {
			t.Fatal(err)
		}
		defer w.Exec("COMMIT")
		r, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_busy_timeout=0")
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		var n int
		err = r.QueryRow("SELECT count(*) FROM detections").Scan(&n)
		if err == nil {
			t.Skip("this SQLite build let a reader past an exclusive writer")
		}
		if Damaged(err) {
			t.Errorf("a locked database counts as damaged: %v", err)
		}
	})
	t.Run("errors that are not SQLite's", func(t *testing.T) {
		for _, err := range []error{nil, context.Canceled, context.DeadlineExceeded, ErrClosed, errors.New("database disk image is malformed")} {
			if Damaged(err) {
				t.Errorf("Damaged(%v) = true", err)
			}
		}
	})
}

func TestQuickCheck(t *testing.T) {
	path := closedCopy(t)
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := ro.QuickCheck(t.Context()); err != nil {
		t.Fatalf("healthy file: %v", err)
	}
	ro.Close()
	overwritePages(t, path, "detections")
	ro, err = OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := ro.QuickCheck(t.Context()); err == nil {
		t.Fatal("quick_check passed a file with an overwritten table")
	}
}
