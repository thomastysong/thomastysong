package daemon

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
	"github.com/thomastysong/thomastysong/hawkbell/internal/sink"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// Writing the outbox's findings to the state database again after a kill.
//
// A worker round writes its records to the outbox and then, in the same
// round, to the state database (engine). A kill between the two leaves a
// finding shipped that the table Fleet reads never got, and nothing reads
// it again: the collectors' checkpoints moved once the round was over. The
// daemon therefore keeps a mark in its checkpoints: the end of the
// detection stream at a moment when everything written before it was in
// the state database too (written at a clean stop, and on maintenance
// passes once the pipeline has caught up). At start, the findings the
// outbox holds after the mark are written to the state database where it
// lacks them (state.Store.Replay, by event id), bounded in bytes and in
// time. Without a mark (first start of this version, or a mark that cannot
// be read) nothing is replayed.
//
// The outbox is append-only and keeps lines of an account that `hawkbell
// privacy purge` removed from the state database; replaying them would
// bring them back. The mark notes the database's purge count, and nothing
// is replayed when it changed since. With the kill switch on, the state
// database is left alone, as the pipeline does.
//
// A database made anew because the old one was damaged (statedamage.go)
// gets every finding the stream still holds, within the same bounds, not
// only those after the mark, so that a finding of the last day still fails
// Fleet's detections policy. That needs certainty that no purge removed
// any of them: the damaged file's own purge count read as zero, and the
// mark says no database before it was ever purged (Purged stays set once a
// mark saw a purge). When the damaged file counted more purges than the
// mark (a purge after the last mark), nothing is written. Otherwise only
// what follows the mark is written, as after a kill.

// outboxMark is where the detection stream stood when the state database
// was known to hold all of it.
type outboxMark struct {
	Segment string `json:"segment"`
	Offset  int64  `json:"offset"`
	Purges  int64  `json:"purges"`
	// Purged: a database this outbox fed was purged at some point, so the
	// stream may hold lines of an account that was removed.
	Purged bool `json:"purged,omitempty"`
}

const (
	outboxMarkFile = "outbox-state.json"
	// replayBytes bounds what one start reads back: the newest part of
	// the detection stream after the mark. A mark is at most one
	// maintenance pass old unless the pipeline was behind for long.
	replayBytes = 16 << 20
	// replayTime bounds the time the replay holds up the start.
	replayTime = 5 * time.Second
	// replayBatch is the records written per transaction.
	replayBatch = 256
	// markWait bounds how long a maintenance pass waits for the pipeline
	// to catch up before it moves the mark.
	markWait = 5 * time.Second
)

// replayable reports whether this daemon's outbox can be read back into
// the state database: native records, a files outbox and a store.
func (d *daemon) replayable() bool {
	f := d.cfg.Output.Format
	return d.store != nil && d.files != nil && (f == "" || f == "native")
}

func (d *daemon) outboxMarkPath() string { return filepath.Join(d.layout.check, outboxMarkFile) }

// detectionEnd is the end of the detection stream: its newest segment and
// that segment's size. An empty stream has no segment.
func detectionEnd(dir string) (seg string, size int64, err error) {
	names, err := sink.StreamSegments(dir, event.KindDetection.Stream())
	if len(names) == 0 {
		return "", 0, err
	}
	seg = names[len(names)-1]
	fi, err := os.Lstat(filepath.Join(dir, seg))
	if err != nil {
		return "", 0, err
	}
	return seg, fi.Size(), nil
}

// markOutbox moves the mark to the present end of the detection stream.
// With wait it first waits for the pipeline to write everything handed to
// it before the end was taken; without, the caller knows it has (the
// pipeline is closed).
func (d *daemon) markOutbox(ctx context.Context, wait bool) {
	if !d.replayable() {
		return
	}
	// The purge count first: a purge that comes later than this read makes
	// the next start replay nothing, never too much.
	purges, err := d.store.Purges()
	if err != nil {
		d.board.add("state.replay_mark_errors", 1)
		return
	}
	seg, off, err := detectionEnd(d.layout.outbox)
	if err != nil {
		d.board.add("state.replay_mark_errors", 1)
		return
	}
	if wait {
		wctx, cancel := context.WithTimeout(ctx, markWait)
		ok := d.pipe.Processed(wctx)
		cancel()
		if !ok {
			return // behind: the old mark stays, the next pass tries again
		}
	}
	d.markMu.Lock()
	defer d.markMu.Unlock()
	d.markPurged = d.markPurged || purges > 0
	m := outboxMark{Segment: seg, Offset: off, Purges: purges, Purged: d.markPurged}
	if d.lastMark != nil && *d.lastMark == m {
		return // nothing new: no write every maintenance pass of an idle host
	}
	b, _ := json.Marshal(m)
	if err := writeFileAtomic(d.outboxMarkPath(), b, 0o600); err != nil {
		d.board.add("state.replay_mark_errors", 1)
		return
	}
	d.lastMark = &m
}

// readOutboxMark reads the mark; ok is false when there is none that can
// be used.
func readOutboxMark(path string) (m outboxMark, ok bool) {
	f, err := platform.OpenNoFollow(path)
	if err != nil {
		return m, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4<<10))
	if err != nil || json.Unmarshal(b, &m) != nil || m.Offset < 0 {
		return outboxMark{}, false
	}
	if _, isSeg := sink.ParseSegmentName(m.Segment); m.Segment != "" && !isSeg {
		return outboxMark{}, false
	}
	return m, true
}

// replayPiece is part of one segment to read back.
type replayPiece struct {
	name     string
	from, to int64
	// midLine: from is not known to be at the start of a line (the byte
	// bound cut into the segment), so the first partial line is skipped.
	midLine bool
}

// replayPlan lists what the outbox holds after the mark, newest bytes
// kept when there is more than max.
func replayPlan(dir string, m outboxMark, max int64) ([]replayPiece, error) {
	names, err := sink.StreamSegments(dir, event.KindDetection.Stream())
	if err != nil {
		return nil, err
	}
	var plan []replayPiece
	for _, name := range names {
		from := int64(0)
		switch {
		case m.Segment == "":
			// The stream was empty at the mark: everything is after it.
		case name == m.Segment:
			from = m.Offset
		case !sink.SegmentBefore(m.Segment, name):
			continue // before the mark
		}
		fi, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if from >= fi.Size() {
			continue
		}
		plan = append(plan, replayPiece{name: name, from: from, to: fi.Size()})
	}
	// Keep the newest max bytes.
	var total int64
	for i := len(plan) - 1; i >= 0; i-- {
		n := plan[i].to - plan[i].from
		if total+n > max {
			plan[i].from = plan[i].to - (max - total)
			plan[i].midLine = true
			return plan[i:], nil
		}
		total += n
	}
	return plan, nil
}

// replayStats is what a replay did.
type replayStats struct {
	read, written int
	cut           bool // the time bound ran out
}

// replayOutbox writes the findings the outbox holds after the mark that
// the state database lacks. It runs at start, before the collectors.
func (d *daemon) replayOutbox(ctx context.Context) {
	if !d.replayable() {
		return
	}
	m, ok := readOutboxMark(d.outboxMarkPath())
	if ok && (m.Purged || m.Purges > 0) {
		d.markMu.Lock()
		d.markPurged = true
		d.markMu.Unlock()
	}
	if !ok || d.env.disabled() {
		return
	}
	if d.carry.recreated && d.carry.oldPurges == 0 && !m.Purged && m.Purges == 0 {
		// A new database after damage: everything the detection stream
		// still holds (the newest replayBytes), not only what follows
		// the mark.
		m = outboxMark{}
		d.log.Info("writing the findings the outbox holds into the new state database")
	}
	if d.carry.recreated && d.carry.oldPurges > m.Purges {
		// The damaged file counted a purge the mark had not seen yet (one
		// run in the last maintenance pass before the damage was found):
		// the lines after the mark may hold the purged account's.
		d.board.add("state.replay_skipped_purge", 1)
		d.log.Info("outbox not replayed into the new state database: an account was purged after the last mark")
		return
	}
	purges, err := d.store.Purges()
	if err != nil {
		d.board.add("state.replay_errors", 1)
		return
	}
	if purges != m.Purges {
		d.board.add("state.replay_skipped_purge", 1)
		d.log.Info("outbox not replayed into the state database: accounts were purged since it was marked")
		return
	}
	st, err := replayFrom(ctx, d.layout.outbox, m, d.store, time.Now().Add(replayTime), replayBytes)
	if err != nil {
		d.board.add("state.replay_errors", 1)
	}
	if st.written > 0 || st.cut {
		d.board.add("state.replayed", uint64(st.written))
		d.log.Info("findings written to the state database again from the outbox",
			"read", st.read, "written", st.written, "cut_short", st.cut)
	}
	if st.cut {
		d.board.add("state.replay_cut", 1)
	}
}

// replayFrom reads the detection records after m and hands the findings to
// store.Replay in batches, until deadline. The outbox is root's own file;
// a line that is not a whole record (a torn tail) is skipped.
func replayFrom(ctx context.Context, dir string, m outboxMark, store *state.Store, deadline time.Time, max int64) (st replayStats, err error) {
	plan, err := replayPlan(dir, m, max)
	if err != nil {
		return st, err
	}
	var batch []*event.Event
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		n, err := store.Replay(batch)
		st.written += n
		batch = batch[:0]
		return err
	}
	for _, p := range plan {
		if err := replaySegment(filepath.Join(dir, p.name), p, func(ev *event.Event) error {
			if ctx.Err() != nil || time.Now().After(deadline) {
				st.cut = true
				return errReplayCut
			}
			st.read++
			batch = append(batch, ev)
			if len(batch) < replayBatch {
				return nil
			}
			return flush()
		}); err != nil {
			if errors.Is(err, errReplayCut) {
				break
			}
			return st, err
		}
	}
	// What was read before a bound ran out is still written, unless the
	// time is up: the start must not wait longer.
	if ctx.Err() != nil || time.Now().After(deadline) {
		st.cut = st.cut || len(batch) > 0
		return st, nil
	}
	return st, flush()
}

var errReplayCut = errors.New("replay cut short")

// maxReplayLine bounds one outbox line read back; the outbox writes none
// longer than output.max_line_bytes.
const maxReplayLine = 1 << 20

func replaySegment(path string, p replayPiece, each func(*event.Event) error) error {
	f, err := platform.OpenNoFollow(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Seek(p.from, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(io.LimitReader(f, p.to-p.from), 64<<10)
	skip := p.midLine
	for {
		line, err := r.ReadSlice('\n')
		long := errors.Is(err, bufio.ErrBufferFull)
		for long {
			// A line longer than the buffer: drop it whole.
			_, err = r.ReadSlice('\n')
			long = errors.Is(err, bufio.ErrBufferFull)
			line = nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		complete := len(line) > 0 && line[len(line)-1] == '\n'
		if skip {
			skip = false
		} else if complete && len(line) <= maxReplayLine {
			if ev := decodeFinding(bytes.TrimSpace(line)); ev != nil {
				if err := each(ev); err != nil {
					return err
				}
			}
		}
		if err != nil {
			return nil // end of what was there at the start; a torn tail is not a record
		}
	}
}

// decodeFinding decodes one outbox line when it is a finding.
func decodeFinding(line []byte) *event.Event {
	if len(line) == 0 || line[0] != '{' {
		return nil
	}
	var ev event.Event
	if json.Unmarshal(line, &ev) != nil {
		return nil
	}
	if ev.Kind != event.KindDetection || ev.Detection == nil || ev.Type == privacy.TypeContext {
		return nil
	}
	return &ev
}
