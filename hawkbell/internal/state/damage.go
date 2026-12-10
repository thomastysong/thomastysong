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
// found a malformed page or a file that is not a database. Lock contention,
// time-outs, cancelled queries and every other failure say nothing about
// the file and report false.
func Damaged(err error) bool {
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

// QuickCheck runs SQLite's quick_check over the whole file: nil when it
// reports ok, an error with the first problem otherwise. It reads every
// page, so callers run it rarely.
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
		return fmt.Errorf("state: quick_check: %s", clip(res, 200))
	}
	return nil
}
