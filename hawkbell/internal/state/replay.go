package state

import (
	"database/sql"
	"errors"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// metaPurges counts the PurgeUser calls made on a database. The outbox is
// append-only and keeps a purged account's lines until retention removes
// them (they were shipped already), so a copy of it applied again must not
// bring back what a purge removed: the daemon notes this count when it
// marks how far the outbox is known to be in the database, and applies
// nothing again when it has changed since.
const metaPurges = "purges"

// Purges returns how many times PurgeUser has run on the database.
func (s *Store) Purges() (n int64, err error) {
	defer guard(&err)
	if s.closed.Load() {
		return 0, ErrClosed
	}
	ctx, cancel := opContext()
	defer cancel()
	return metaInt(ctx, s.db, metaPurges)
}

// Replay writes the detections among events that the database does not
// hold yet, by event id, and leaves every other row as it is. It is for
// records read back from the outbox after a crash: a detection that is
// stored already may have been folded or counted since, and the outbox copy
// lacks the deduplication key the pipeline stores, so it must not
// overwrite the row. Other kinds are skipped. n is the number of rows
// written.
func (s *Store) Replay(events []*event.Event) (n int, err error) {
	defer guard(&err)
	if len(events) == 0 {
		return 0, nil
	}
	ctx, cancel := opContext()
	defer cancel()
	now := s.now()
	err = s.write(ctx, func(tx *sql.Tx) error {
		b := newBatch(ctx, tx, s)
		defer b.close()
		n = 0
		have, err := b.stmt(`SELECT 1 FROM detections WHERE event_id = ?`)
		if err != nil {
			return err
		}
		for _, e := range events {
			if e == nil || e.Kind != event.KindDetection || e.Detection == nil {
				continue
			}
			id := clip(e.ID, maxID)
			if id == "" {
				continue
			}
			var one int
			switch err := have.QueryRowContext(ctx, id).Scan(&one); {
			case err == nil:
				continue
			case !errors.Is(err, sql.ErrNoRows):
				return err
			}
			ok, err := b.applyDetection(e, now)
			if err != nil {
				return err
			}
			if ok {
				n++
			}
		}
		if n > 0 {
			return b.enforceCap(mustTable("detections"))
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}
