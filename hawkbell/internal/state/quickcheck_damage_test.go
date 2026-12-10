package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"
)

// A quick_check that ran and did not answer ok is told by Damaged, never
// by the error's text: a caller that wraps the error, or a reworded
// message, keeps it damage. A check that could not run (cancelled, timed
// out, locked out, closed store) is not damage, so a healthy file is never
// moved aside for it.
func TestQuickCheckDamageIsRecognisedWithoutItsText(t *testing.T) {
	pages := closedCopy(t)
	overwritePages(t, pages, "detections")

	check := func(t *testing.T, path string, ctx context.Context) error {
		t.Helper()
		ro, err := OpenReadOnly(path)
		if err != nil {
			t.Fatal(err)
		}
		defer ro.Close()
		return ro.QuickCheck(ctx)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()

	for _, c := range []struct {
		name    string
		path    string
		ctx     context.Context
		err     bool
		damaged bool
	}{
		{"healthy", closedCopy(t), context.Background(), false, false},
		{"damaged pages", pages, context.Background(), true, true},
		{"cancelled before it ran, healthy file", closedCopy(t), cancelled, true, false},
		{"cancelled before it ran, damaged file", pages, cancelled, true, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := check(t, c.path, c.ctx)
			if (err != nil) != c.err {
				t.Fatalf("QuickCheck = %v, want error %v", err, c.err)
			}
			if Damaged(err) != c.damaged {
				t.Errorf("Damaged(%v) = %v, want %v", err, Damaged(err), c.damaged)
			}
			wrapped := fmt.Errorf("checking %s: %w", c.path, err)
			if err != nil && Damaged(wrapped) != c.damaged {
				t.Errorf("Damaged(%v) = %v once wrapped, want %v", wrapped, Damaged(wrapped), c.damaged)
			}
		})
	}

	t.Run("closed store", func(t *testing.T) {
		ro, err := OpenReadOnly(pages)
		if err != nil {
			t.Fatal(err)
		}
		ro.Close()
		err = ro.QuickCheck(context.Background())
		if !errors.Is(err, ErrClosed) || Damaged(err) {
			t.Errorf("QuickCheck on a closed store = %v, Damaged %v", err, Damaged(err))
		}
	})

	t.Run("text alone is not damage", func(t *testing.T) {
		for _, err := range []error{
			errors.New("state: quick_check: *** in database main *** Page 5: btreeInitPage() returns error code 11"),
			fmt.Errorf("state: quick_check: %w", context.DeadlineExceeded),
		} {
			if Damaged(err) {
				t.Errorf("Damaged(%v) = true", err)
			}
		}
	})
}

// A deadline that runs out while quick_check walks the file interrupts it.
// What comes back must read as "could not check", whenever it lands.
func TestQuickCheckInterruptedIsNotDamage(t *testing.T) {
	path := closedCopy(t)
	db := rawDB(t, path)
	// Enough pages that walking them takes a while.
	if _, err := db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 150000)
		INSERT INTO detections (event_id, ts, rule_id, title) SELECT printf('x%08d', i), printf('%020d', i), 'R', hex(randomblob(40)) FROM n`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := ro.QuickCheck(context.Background()); err != nil {
		t.Fatalf("setup: the filled file fails quick_check: %v", err)
	}
	interrupted := 0
	for _, d := range []time.Duration{50 * time.Microsecond, 200 * time.Microsecond, time.Millisecond, 3 * time.Millisecond, 10 * time.Millisecond, 30 * time.Millisecond} {
		ctx, cancel := context.WithTimeout(context.Background(), d)
		err := ro.QuickCheck(ctx)
		cancel()
		if err == nil {
			continue
		}
		interrupted++
		if Damaged(err) {
			t.Errorf("deadline %v: an interrupted check reads as damage: %v", d, err)
		}
	}
	t.Logf("%d of 6 checks were cut short", interrupted)
}

// A file another process holds an exclusive lock on cannot be opened or
// checked (after the busy time-out): that is "could not check", not damage.
func TestQuickCheckLockedOutIsNotDamage(t *testing.T) {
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
	ro, err := OpenReadOnly(path)
	if err == nil {
		err = ro.QuickCheck(context.Background())
		ro.Close()
	}
	if err == nil {
		t.Skip("this SQLite build let a reader past an exclusive writer")
	}
	if Damaged(err) {
		t.Errorf("a locked file reads as damaged: %v", err)
	}
}
