package state

import (
	"context"
	"errors"
	"fmt"
	"strings"

	sqlite "modernc.org/sqlite"
)

// SQLite primary result codes that say the file itself is damaged.
const (
	sqliteCorrupt = 11 // SQLITE_CORRUPT: a malformed page
	sqliteNotADB  = 26 // SQLITE_NOTADB: not a database file at all
)

// Damaged reports whether err says the database file is damaged: SQLite
// found a malformed page or a file that is not a database, or QuickCheck
// ran and SQLite did not answer ok. Lock contention, time-outs, cancelled
// queries, a check that could not run and every other failure say nothing
// about the file and report false.
func Damaged(err error) bool {
	var found *damageFound
	if errors.As(err, &found) {
		return true
	}
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code() & 0xff {
	case sqliteCorrupt, sqliteNotADB:
		return true
	}
	return false
}

// damageFound is the error of a quick_check that ran and did not answer
// ok. Damaged knows it by its type, so callers never read its text.
type damageFound struct{ answer string }

func (e *damageFound) Error() string { return "state: quick_check: " + e.answer }

// QuickCheck runs SQLite's quick_check over the whole file: nil when it
// reports ok, an error with the first problem otherwise. Damaged is true
// for that error when SQLite found the file damaged, whether quick_check
// answered with the problem or failed on it, and false when the check
// could not run (closed store, time-out, lock). It reads every page, so
// callers run it rarely.
func (s *Store) QuickCheck(ctx context.Context) (err error) {
	defer guard(&err)
	if s == nil || s.closed.Load() {
		return ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 6*BusyTimeout)
	defer cancel()
	var res string
	if err := s.db.QueryRowContext(ctx, "PRAGMA quick_check(1)").Scan(&res); err != nil {
		return fmt.Errorf("state: quick_check: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(res), "ok") {
		return &damageFound{answer: clip(res, 200)}
	}
	return nil
}
