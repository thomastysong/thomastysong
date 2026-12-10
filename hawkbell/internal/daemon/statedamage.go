package daemon

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// Noticing a damaged state database.
//
// osquery reads the state database with its own SQLite. The extension
// refuses a file it finds damaged (internal/osqext), but auto table
// construction reads a damaged table the way SQLite does, partly or as no
// rows, so a "no X" policy can pass on a host whose row for X sits on a
// damaged page while the health row still holds a fresh heartbeat. Only the
// daemon can make that tier fail closed. It runs SQLite's quick_check over
// the file at start, every stateCheckEvery, and on the next maintenance
// pass after one of its own writes or the pipeline's failed (no more often
// than stateRecheckMin). The run-time check uses a read-only handle of its
// own, so that it sees what another process reads and not the pages its
// writer has cached.
//
// A damaged file is moved aside, with its -wal and -shm, to
// state.db.damaged (an earlier such copy is replaced), and a new database is
// made; until it holds a heartbeat every hawkbell policy fails closed. The
// pipeline keeps the store it was built with, so damage found while running
// restarts the daemon in place (run): collectors, pipeline and sinks stop
// in order and start again on the new file. The findings the outbox still
// holds are written into the new file at that start (replay.go). Each
// damaged file counts once in state.damaged, kept across such a restart,
// and is reported as a health.error record (state.damaged).
//
// When the file cannot be moved (on Windows a file another process holds
// open cannot be renamed), the daemon runs without it and tries again on
// every maintenance pass; the stale heartbeat then fails "sensor is
// reporting".

const (
	// stateCheckEvery is how often the file is checked while nothing
	// failed. quick_check reads every page; the database is bounded by its
	// row caps to a few MB.
	stateCheckEvery = 15 * time.Minute
	// stateRecheckMin spaces the checks a failed write asks for.
	stateRecheckMin = time.Minute
	// stateCheckTime bounds one check.
	stateCheckTime = 30 * time.Second
	// damagedSuffix names the copy of a damaged file kept for a look.
	damagedSuffix = ".damaged"
)

// stateCarry is what one run of the daemon hands to the next when it
// restarts on a new state database.
type stateCarry struct {
	damaged uint64 // state.damaged so far
	// recreated: the database was found damaged and made anew, so the
	// next start may fill it from the outbox. oldPurges is the purge
	// count of the damaged file (-1 when it could not be read).
	recreated bool
	oldPurges int64
}

// StateFileDamaged runs SQLite's quick_check over the state database at
// path on a read-only handle of its own. damaged is true only when SQLite
// found the file damaged; a check that could not run (missing file, a lock
// held too long, a time-out) returns its error with damaged false.
func StateFileDamaged(ctx context.Context, path string) (damaged bool, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, stateCheckTime)
	defer cancel()
	ro, err := state.OpenReadOnly(path)
	if err != nil {
		return damagedErr(err), err
	}
	defer ro.Close()
	err = ro.QuickCheck(ctx)
	return damagedErr(err), err
}

// damagedErr reports whether err, from opening, reading or checking the
// state database, says the file is damaged.
func damagedErr(err error) bool {
	if err == nil {
		return false
	}
	if state.Damaged(err) {
		return true
	}
	// QuickCheck reports a check that ran and did not answer "ok" with an
	// error of its own that wraps nothing; one that could not run wraps
	// its cause, and a closed store or a recovered panic has another text.
	return errors.Unwrap(err) == nil && strings.HasPrefix(err.Error(), "state: quick_check: ")
}

// moveAside renames the database file and its -wal and -shm files to
// path+damagedSuffix, replacing an earlier copy, so that the next Open makes
// a new database. A -wal left in place would be read into the new file, so
// when it can be neither moved nor removed the call fails, and the caller
// must not open path.
func moveAside(path string) (string, error) {
	dst := path + damagedSuffix
	for _, suf := range []string{"", "-wal", "-shm"} {
		if err := os.Remove(dst + suf); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("remove the earlier copy: %w", err)
		}
	}
	if err := os.Rename(path, dst); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	for _, suf := range []string{"-wal", "-shm"} {
		err := os.Rename(path+suf, dst+suf)
		if err == nil || errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if rerr := os.Remove(path + suf); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			return dst, fmt.Errorf("%s%s stays: %w", path, suf, err)
		}
	}
	return dst, nil
}

// openState opens the state database at start. A file SQLite finds damaged,
// when opening it or in a quick_check over every page, is moved aside and
// a new one made.
func (d *daemon) openState(path string) (*state.Store, error) {
	st, err := state.Open(path)
	purges := int64(-1)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), stateCheckTime)
		cerr := st.QuickCheck(ctx)
		cancel()
		if !damagedErr(cerr) {
			if cerr != nil {
				d.board.add("state.check_errors", 1)
				d.log.Warn("state database not checked", "path", path, "error", cerr)
			}
			return st, nil
		}
		if n, perr := st.Purges(); perr == nil {
			purges = n
		}
		st.Close()
		err = cerr
	} else if !damagedErr(err) {
		return nil, err
	}
	if !d.stateDamaged(path, err, purges) {
		return nil, fmt.Errorf("damaged, and it could not be moved aside: %w", err)
	}
	return state.Open(path)
}

// stateDamaged counts and reports a damaged database file and moves it
// aside. It returns false when the file stays in place; the maintenance
// loop then tries again.
func (d *daemon) stateDamaged(path string, cause error, purges int64) bool {
	d.board.add("state.damaged", 1)
	d.carry.recreated, d.carry.oldPurges = false, purges
	dst, err := moveAside(path)
	if err != nil {
		d.stateAside = path
		d.log.Error("the state database is damaged and could not be moved aside; Fleet tables are not updated until it is",
			"path", path, "damage", cause, "error", err)
		d.emit(stateDamagedEvent(d.env.now(), "the state database failed SQLite's integrity check and could not be moved aside; Fleet tables are not updated until it is"))
		return false
	}
	d.stateAside = ""
	d.carry.recreated = true
	d.log.Error("the state database was damaged: moved aside and made anew", "path", path, "moved_to", dst, "damage", cause)
	d.emit(stateDamagedEvent(d.env.now(), "the state database failed SQLite's integrity check; it was moved aside to "+dst+" and a new one was made"))
	return true
}

// watchState is the maintenance loop's part: it checks the file when due
// and, when it is damaged, stops writing to it, moves it aside and asks
// for a restart on a new one. It returns true once a restart was asked.
func (d *daemon) watchState(ctx context.Context, now time.Time) bool {
	path := d.cfg.StateDB()
	if d.stateAside != "" {
		// Damaged earlier and still in place: try again.
		dst, err := moveAside(d.stateAside)
		if err != nil {
			return false
		}
		d.stateAside = ""
		d.carry.recreated = true
		d.log.Warn("the damaged state database was moved aside; restarting on a new one", "moved_to", dst)
		d.requestRestart()
		return true
	}
	if d.store == nil {
		return false
	}
	if n := d.pipe.Stats()["state.errors"]; n > d.stateErrs {
		d.stateErrs = n
		d.stateSuspect.Store(true)
	}
	every := d.env.stateCheck
	if every <= 0 {
		every = stateCheckEvery
	}
	due := now.Sub(d.stateChecked) >= every ||
		(d.stateSuspect.Load() && now.Sub(d.stateChecked) >= min(stateRecheckMin, every))
	if !due {
		return false
	}
	d.stateChecked = now
	d.stateSuspect.Store(false)
	damaged, err := StateFileDamaged(ctx, path)
	if !damaged {
		if err != nil && ctx.Err() == nil {
			d.board.add("state.check_errors", 1)
			d.log.Warn("state database not checked", "path", path, "error", err)
		}
		return false
	}
	purges := int64(-1)
	if n, perr := d.store.Purges(); perr == nil {
		purges = n
	}
	// Nothing more lands in the damaged file: the pipeline's writes fail
	// from here on (state.errors) until the restart.
	d.store.Close()
	if !d.stateDamaged(path, err, purges) {
		return false
	}
	d.requestRestart()
	return true
}

// noteStateErr marks the database as suspect when one of the daemon's own
// writes failed because the file is damaged.
func (d *daemon) noteStateErr(err error) {
	if damagedErr(err) {
		d.stateSuspect.Store(true)
	}
}

// requestRestart asks serve to stop and run to start the daemon again.
func (d *daemon) requestRestart() {
	if d.restart == nil {
		return
	}
	d.restartOnce.Do(func() { close(d.restart) })
}

// restarting reports whether a restart was asked.
func (d *daemon) restarting() bool {
	if d.restart == nil {
		return false
	}
	select {
	case <-d.restart:
		return true
	default:
		return false
	}
}

// stateDamagedEvent is the health.error record of a damaged state database.
func stateDamagedEvent(now time.Time, detail string) *event.Event {
	return &event.Event{
		V:         event.SchemaVersion,
		TS:        event.At(now),
		Kind:      event.KindHealth,
		Type:      event.TypeHealthError,
		Source:    event.SourceSensor,
		Fidelity:  event.FidelityObserved,
		Integrity: "",
		Health: &event.Health{
			SensorVersion: Version,
			Mode:          "daemon",
			Reason:        "state.damaged",
			Detail:        detail,
		},
	}
}
