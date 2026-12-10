package osqext

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	osquery "github.com/osquery/osquery-go"
	"github.com/osquery/osquery-go/plugin/table"

	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// plugins builds one table plugin per state table.
func plugins(src *source) []osquery.OsqueryPlugin {
	out := make([]osquery.OsqueryPlugin, 0, len(state.Tables))
	for _, def := range state.Tables {
		out = append(out, table.NewPlugin(def.OsqueryName(), columns(def), generator(src, def),
			table.WithDescription(def.Description)))
	}
	return out
}

// columns maps the shared definition to osquery column types. Key columns
// are declared indexed: osquery then prices a query that constrains them
// lower, which makes joins look rows up by key instead of re-reading the
// table for every outer row.
func columns(def state.TableDef) []table.ColumnDefinition {
	out := make([]table.ColumnDefinition, 0, len(def.Columns))
	for _, c := range def.Columns {
		opts := []table.ColumnOpt{table.ColumnDescription(c.Description)}
		if c.Key {
			opts = append(opts, table.IndexColumn())
		}
		typ := table.ColumnTypeText
		switch c.Type {
		case state.TypeInteger:
			typ = table.ColumnTypeInteger
		case state.TypeBigInt:
			typ = table.ColumnTypeBigInt
		}
		out = append(out, table.NewColumn(c.Name, typ, opts...))
	}
	return out
}

// generator returns the function osquery calls for each query on a table.
func generator(src *source, def state.TableDef) table.GenerateFunc {
	return func(ctx context.Context, qc table.QueryContext) (rows []map[string]string, err error) {
		defer func() {
			// osquery-go does not recover: a panic here would kill the
			// extension and take every other table with it.
			if r := recover(); r != nil {
				rows, err = nil, fmt.Errorf("%s: internal error: %v", def.OsqueryName(), r)
			}
		}()
		f := filters(def, qc)
		// One retry on a fresh handle: the cached one may have been closed
		// by a concurrent reopen, or belong to a file that was replaced
		// between the identity check and the query.
		for attempt := 0; ; attempt++ {
			h, err := src.acquire()
			if err != nil {
				// The file is there but is damaged, or is somewhere another
				// account could have written it. Zero rows, as for no
				// database: the heartbeat guard then fails every policy and
				// the host joins "sensor unhealthy". A query error would
				// leave Fleet with no answer at all, and a host with no
				// answer is in no problem label.
				return src.unusable(err), nil
			}
			if h == nil {
				// No database: the sensor is not installed or has not
				// started. Zero rows, as ATC would give; policies carry the
				// heartbeat guard for exactly this case.
				return []map[string]string{}, nil
			}
			rows, err = h.st.QueryWhere(ctx, def.Name, nil, f)
			src.release(h)
			if err == nil {
				return rows, nil
			}
			src.drop(h)
			if ctx.Err() != nil {
				// The caller gave up. That says nothing about the database,
				// so it must not read as an absent sensor.
				return nil, fmt.Errorf("%s: %w", def.OsqueryName(), err)
			}
			if attempt > 0 {
				// Opened, but could not be read on two handles in a row.
				return src.failed(ctx, def, h, err)
			}
		}
	}
}

// filters turns the constraints osquery passes into store filters.
//
// osquery filters the returned rows again itself, so what matters is never
// returning fewer rows than it would keep. Only two shapes are pushed, both
// of which SQLite evaluates here exactly as osquery does afterwards:
//
//   - equality (and IN lists) on any column; for numeric columns only when
//     the value is a plain integer, so no type coercion rule can differ;
//   - <, <=, >, >= on text columns, which is how the fixed-width timestamps
//     are range-queried.
//
// Constraints passed in one call are a conjunction, so they are ANDed.
// Everything else (LIKE, GLOB, numeric ranges) is left to osquery. As with
// every osquery table that uses constraints, equality is byte-exact:
// a COLLATE NOCASE comparison must be written with LIKE or lower().
func filters(def state.TableDef, qc table.QueryContext) []state.Filter {
	var out []state.Filter
	for _, col := range def.Columns { // definition order keeps the SQL stable
		list, ok := qc.Constraints[col.Name]
		if !ok {
			continue
		}
		var equals []string
		pushEquals := true
		for _, c := range list.Constraints {
			switch c.Operator {
			case table.OperatorEquals:
				if col.Numeric() && !plainInteger(c.Expression) {
					pushEquals = false
				}
				equals = append(equals, c.Expression)
			case table.OperatorGreaterThan, table.OperatorGreaterThanOrEquals,
				table.OperatorLessThan, table.OperatorLessThanOrEquals:
				if col.Numeric() {
					continue
				}
				out = append(out, state.Filter{Column: col.Name, Op: rangeOp(c.Operator), Values: []string{c.Expression}})
			}
		}
		if len(equals) > 0 && pushEquals && len(equals) <= state.MaxFilterValues {
			out = append(out, state.Filter{Column: col.Name, Op: state.OpEq, Values: equals})
		}
	}
	return out
}

func rangeOp(op table.Operator) string {
	switch op {
	case table.OperatorGreaterThan:
		return state.OpGt
	case table.OperatorGreaterThanOrEquals:
		return state.OpGe
	case table.OperatorLessThan:
		return state.OpLt
	default:
		return state.OpLe
	}
}

// plainInteger accepts only what every SQLite build reads as the same
// integer: optional minus, 1 to 18 digits, no spaces, signs or exponents.
func plainInteger(s string) bool {
	if len(s) > 0 && s[0] == '-' {
		s = s[1:]
	}
	if len(s) == 0 || len(s) > 18 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// source hands out a read-only handle on the state database and replaces it
// when the file at the path is no longer the file that was opened (sensor
// reinstalled, database deleted and recreated).
//
// Handles are reference-counted: osquery calls generators concurrently, and
// closing a handle while another query still runs on it would fail that
// query. A replaced handle is retired and closed only when its last query
// releases it.
type source struct {
	path string

	mu  sync.Mutex
	cur *handle
	fi  os.FileInfo

	// What was last logged about an unusable database, and when.
	logged   string
	loggedAt time.Time

	// damaged is the file a table could not be read from because it is
	// damaged, and why; checkedAt is when that was last confirmed.
	damaged    os.FileInfo
	damagedErr error
	checkedAt  time.Time
}

type handle struct {
	st      *state.Store
	fi      os.FileInfo
	refs    int
	retired bool
}

// damagedRecheckEvery is how often a file remembered as damaged is checked
// again (SQLite's quick_check reads every page), in case it was repaired
// in place.
var damagedRecheckEvery = 10 * time.Minute

func newSource(path string) *source { return &source{path: path} }

// acquire returns the current handle with a reference held, or nil with no
// error when there is no database file. Callers must release it.
func (s *source) acquire() (*handle, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fi, err := os.Lstat(s.path)
	if err != nil {
		s.retireLocked()
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if s.damaged != nil {
		if !os.SameFile(s.damaged, fi) {
			s.damaged, s.damagedErr = nil, nil // replaced: judged afresh
		} else if err := s.recheckLocked(fi); err != nil {
			return nil, err
		}
	}
	// Same file, same mode: a file made writable for others after it was
	// opened goes through the open checks again and is refused there.
	if s.cur != nil && os.SameFile(s.fi, fi) && s.fi.Mode() == fi.Mode() {
		s.cur.refs++
		return s.cur, nil
	}
	s.retireLocked()
	st, err := state.OpenReadOnly(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil // removed between the stat and the open
		}
		return nil, err
	}
	s.cur, s.fi = &handle{st: st, fi: fi, refs: 1}, fi
	return s.cur, nil
}

// recheckLocked keeps refusing a file remembered as damaged (fi is the
// same file now). When the file has changed since, or every
// damagedRecheckEvery when it has not, it runs quick_check over it on a
// fresh handle: once that passes, the file is served again.
func (s *source) recheckLocked(fi os.FileInfo) error {
	s.retireLocked()
	same := fi.Size() == s.damaged.Size() && fi.ModTime().Equal(s.damaged.ModTime())
	if same && time.Since(s.checkedAt) < damagedRecheckEvery {
		return s.damagedErr
	}
	s.damaged, s.checkedAt = fi, time.Now()
	st, err := state.OpenReadOnly(s.path)
	if err == nil {
		err = st.QuickCheck(context.Background())
		st.Close()
	}
	if err != nil {
		return s.damagedErr
	}
	s.damaged, s.damagedErr = nil, nil
	return nil
}

// failed answers a query whose table could not be read on two handles in
// a row (h is the second).
//
// Only a damaged file is ever answered with empty rows, and only when its
// health table cannot vouch for it: while health still answers, a policy
// may read a fresh heartbeat there in the same statement, and an empty
// table here would pass it on a host that may hold the very row it looks
// for. Such a query gets an error instead (Fleet shows no response, never
// a pass), and the file is remembered as damaged, so that every later
// query, health included, reads it as unusable: empty tables, every policy
// fails and the host joins "sensor unhealthy". Anything else (a lock held
// too long, a time-out) says nothing about the file: an error, never empty
// rows, and nothing is remembered.
func (s *source) failed(ctx context.Context, def state.TableDef, h *handle, err error) ([]map[string]string, error) {
	if !state.Damaged(err) {
		return nil, fmt.Errorf("%s: %w", def.OsqueryName(), err)
	}
	vouched := def.Name != "health" && s.healthAnswers(ctx)
	why := fmt.Errorf("damaged: %w", cause(err))
	s.mu.Lock()
	if h.fi != nil {
		s.damaged, s.damagedErr, s.checkedAt = h.fi, why, time.Now()
	}
	s.mu.Unlock()
	rows := s.unusable(why)
	if vouched {
		return nil, fmt.Errorf("%s: %w", def.OsqueryName(), err)
	}
	return rows, nil
}

// healthAnswers reports whether the health table of the current file can
// be read.
func (s *source) healthAnswers(ctx context.Context) bool {
	h, err := s.acquire()
	if err != nil || h == nil {
		return false
	}
	defer s.release(h)
	_, err = h.st.QueryWhere(ctx, "health", nil, nil)
	return err == nil
}

// unusableLogEvery is how often one reason for an unusable database is
// logged again. osquery asks every table on every policy and label run, so
// a line per query would bury the log.
const unusableLogEvery = 10 * time.Minute

// unusable is the answer for a database that exists but cannot be opened,
// trusted or read: the reason goes to the log, where an operator can tell
// this state from a missing database, and the table is empty.
func (s *source) unusable(err error) []map[string]string {
	reason := err.Error()
	if len(reason) > 300 {
		reason = reason[:300]
	}
	s.mu.Lock()
	say := reason != s.logged || time.Since(s.loggedAt) >= unusableLogEvery
	if say {
		s.logged, s.loggedAt = reason, time.Now()
	}
	s.mu.Unlock()
	if say {
		Logf("state database %s cannot be used; serving empty tables until it can: %s", s.path, reason)
	}
	return []map[string]string{}
}

// cause returns the innermost error of a failed query. The store wraps it
// with the table name, which would make one damaged file look like a
// different reason per table.
func cause(err error) error {
	for i := 0; i < 8; i++ {
		inner := errors.Unwrap(err)
		if inner == nil {
			break
		}
		err = inner
	}
	return err
}

// release drops a reference taken by acquire.
func (s *source) release(h *handle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	h.refs--
	if h.retired && h.refs <= 0 {
		_ = h.st.Close()
	}
}

// drop retires h if it is still the current handle (a query on it failed).
func (s *source) drop(h *handle) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == h {
		s.retireLocked()
	}
}

// close retires the current handle; it is closed once no query uses it.
func (s *source) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retireLocked()
}

func (s *source) retireLocked() {
	if s.cur == nil {
		return
	}
	s.cur.retired = true
	if s.cur.refs <= 0 {
		_ = s.cur.st.Close()
	}
	s.cur, s.fi = nil, nil
}
