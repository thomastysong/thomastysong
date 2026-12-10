package transcript

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// maxArchiveRestarts bounds how often an archive that changes while it is
// being read is read again from its start. An archive is written once, after
// its session went idle; one that keeps changing under the reader is not a
// session being archived, and every new start spends a poll's budget again.
const maxArchiveRestarts = 4

func modeOf(parser Parser, path string) fileMode {
	if m, ok := parser.(moder); ok {
		return m.mode(path)
	}
	return modeTail
}

func (t *Tailer) changed(tr *tracked, m fileMeta, now time.Time) bool {
	switch {
	case tr.more:
		return true
	case m.size != tr.cp.Size || m.mtime != tr.cp.MTime:
		return true
	case m.id != "" && tr.cp.FileID != "" && m.id != tr.cp.FileID:
		return true
	case statLazy && now.Unix()-tr.lastRead < int64(lazyWindow/time.Second):
		return true
	}
	return false
}

func (t *Tailer) process(p *pass, w *work) {
	tr := t.files[w.path]
	mode := modeOf(w.parser, w.path)
	nowUnix := p.now.Unix()
	if tr != nil {
		tr.lastSeen = nowUnix
		tr.acct = acctOf(w.user)
		if tr.st != nil {
			u := w.user
			tr.st.user = &u
			tr.st.key = t.key
		}
		if !t.changed(tr, w.meta, p.now) {
			return
		}
	} else {
		stale := p.now.Sub(time.Unix(0, w.meta.mtime)) > t.o.MaxBackfill
		if stale {
			// Not modified within the backfill window: remember where it
			// ends without opening it, so a later resume is read from
			// there. Opening and priming is deferred until it changes.
			u := w.user
			t.files[w.path] = &tracked{
				path: w.path, format: formatOf(w.parser), lazy: true, lastSeen: nowUnix,
				cp: Checkpoint{Offset: w.meta.size, Size: w.meta.size, FileID: w.meta.id, MTime: w.meta.mtime},
				st: t.newState(w.path, &u),
			}
			t.dirty = true
			return
		}
	}

	f, meta, err := openBeneath(w.base, w.rel)
	if err != nil {
		t.openProblem(p, w.path, tr, err)
		return
	}
	// An archive read over several polls keeps its file open (archive).
	kept := false
	defer func() {
		if !kept {
			f.Close()
		}
	}()
	if !ownerOK(meta, w.user.ID) {
		t.standing(p, ProblemOwnerMismatch, w.path, sessionOf(tr), fmt.Sprintf("file owner %q is not the root's user %q", meta.owner, w.user.ID))
		return
	}
	if t.o.AllowUID != nil && !t.o.AllowUID(w.path) {
		t.standing(p, ProblemOwnerMismatch, w.path, sessionOf(tr), "ownership check refused the file")
		return
	}
	delete(t.reported, w.path)
	if t.arch != nil && t.arch.path == w.path {
		// Still there and still ours to read; see Poll.
		p.archSeen = true
	}

	if tr == nil {
		u := w.user
		tr = &tracked{
			path: w.path, format: formatOf(w.parser), lastSeen: nowUnix, acct: acctOf(w.user),
			cp: Checkpoint{FileID: meta.id},
			st: t.newState(w.path, &u),
		}
		if mode == modeZstd {
			// What it looks like now: its first run may start at once
			// (archive starts a run only on a file that held still since
			// it was last looked at).
			tr.cp.Size, tr.cp.MTime = meta.size, meta.mtime
		}
		t.files[w.path] = tr
		t.dirty = true
		if !t.o.FromStart || t.archiveOfKnown(w.path, mode) {
			t.startAtEnd(tr, w.parser, f, meta, mode)
			return
		}
	} else if mode == modeTail {
		t.verify(p, tr, f, meta)
		if tr.lazy {
			t.activate(tr, w.parser, f, meta)
		}
	}

	if mode == modeZstd {
		kept = t.archive(p, tr, w.parser, f, meta)
		return
	}
	if mode != modeTail && p.budget <= 0 {
		// A whole document cannot be read halfway; when this poll's byte
		// budget is spent it waits for the next poll. It does not make
		// that poll come at once (More).
		tr.more = true
		t.dirty = true
		return
	}
	switch mode {
	case modeTail:
		t.tail(p, tr, w.parser, f, meta)
	case modeDocument:
		t.document(p, tr, w.parser, f, meta)
	}
}

// acctOf names the account a root belongs to, for the archives' turns.
func acctOf(u event.User) string {
	if u.ID != "" {
		return u.ID
	}
	return u.Name
}

// archives processes the compressed archives of a poll. Only one archive is
// read at a time, so that only one file and one decoder are held open
// between polls. The run in progress goes on first; the slot it leaves, or
// found free, goes to the others in the order of archiveTurns, so that one
// account's archives, many or changing, do not keep another account's
// waiting for more than one archive's run.
func (t *Tailer) archives(p *pass, todo []work, idx []int) {
	held := ""
	if t.arch != nil {
		held = t.arch.path
		for _, i := range idx {
			if todo[i].path == held {
				t.process(p, &todo[i])
				break
			}
		}
	}
	for _, i := range t.archiveTurns(todo, idx) {
		if p.ctx.Err() != nil {
			return
		}
		if todo[i].path != held {
			t.process(p, &todo[i])
		}
	}
}

// archiveTurns orders archives for the slot: first the accounts after the
// one whose archive began the last run, then those before it, each in path
// order, and that account's own archives last, starting after the one it
// last read.
func (t *Tailer) archiveTurns(todo []work, idx []int) []int {
	out := append([]int(nil), idx...)
	rank := func(i int) int {
		switch a := acctOf(todo[i].user); {
		case a > t.turnAcct:
			return 0
		case a < t.turnAcct:
			return 1
		case todo[i].path > t.turnPath:
			return 2
		}
		return 3
	}
	sort.SliceStable(out, func(x, y int) bool {
		wx, wy := &todo[out[x]], &todo[out[y]]
		if rx, ry := rank(out[x]), rank(out[y]); rx != ry {
			return rx < ry
		}
		if ax, ay := acctOf(wx.user), acctOf(wy.user); ax != ay {
			return ax < ay
		}
		return wx.path < wy.path
	})
	return out
}

func sessionOf(tr *tracked) string {
	if tr == nil || tr.st == nil {
		return ""
	}
	return tr.st.SessionID
}

func (t *Tailer) openProblem(p *pass, path string, tr *tracked, err error) {
	switch {
	case errors.Is(err, os.ErrNotExist):
		// Gone between listing and open; the next pass sorts it out.
	case errors.Is(err, errSymlink):
		t.standing(p, ProblemSymlinkRefused, path, sessionOf(tr), "a symbolic link is in the session log path")
	case errors.Is(err, errNotRegular):
		t.standing(p, ProblemUnreadable, path, sessionOf(tr), "not a regular file")
	default:
		t.standing(p, ProblemUnreadable, path, sessionOf(tr), errText(err))
	}
}

// errText renders an OS error without repeating the path, which the Problem
// already carries.
func errText(err error) string {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Op + ": " + pe.Err.Error()
	}
	return err.Error()
}

// archiveOfKnown reports whether path is the compressed archive of a log
// that is already being followed; its content was read from the original.
func (t *Tailer) archiveOfKnown(path string, mode fileMode) bool {
	if mode != modeZstd {
		return false
	}
	return t.files[strings.TrimSuffix(path, ".zst")] != nil
}

// startAtEnd adopts a file without emitting its existing content.
func (t *Tailer) startAtEnd(tr *tracked, parser Parser, f *os.File, meta fileMeta, mode fileMode) {
	tr.cp = Checkpoint{Offset: meta.size, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
	switch mode {
	case modeTail:
		if b, ok := lastByte(f, meta.size); ok && b != '\n' {
			// The writer is mid-line; the rest of that line is not a
			// record and must be discarded when it arrives.
			tr.skipping = true
		}
		t.prime(tr, parser, f, meta.size)
		tr.tail = tailPrint(f, meta.size)
	case modeDocument:
		// Learn which messages already exist so a later rewrite only
		// yields the new ones.
		if b, err := readDocument(f, meta.size); err == nil {
			_, _ = parser.ParseLine(b, tr.st)
			quiesce(tr.st)
		}
	}
}

// activate finishes the adoption of a file that was remembered from its
// metadata alone and has now changed.
func (t *Tailer) activate(tr *tracked, parser Parser, f *os.File, meta fileMeta) {
	tr.lazy = false
	if tr.cp.FileID == "" {
		tr.cp.FileID = meta.id
	}
	if tr.cp.Offset > meta.size {
		return // verify() has already reset it
	}
	if b, ok := lastByte(f, tr.cp.Offset); ok && b != '\n' {
		tr.skipping = true
	}
	t.prime(tr, parser, f, tr.cp.Offset)
}

// prime parses the head of a file with events discarded, so that reading
// which starts mid-file still knows the session id, cwd and model that only
// the first records carry.
func (t *Tailer) prime(tr *tracked, parser Parser, f *os.File, upTo int64) {
	if upTo <= 0 {
		return
	}
	if upTo > primeBytes {
		upTo = primeBytes
	}
	budget := int64(primeBytes)
	_, _ = readLines(f, 0, upTo, t.o.MaxLine, false, &budget, func() bool { return false }, func(line []byte) {
		_, _ = parser.ParseLine(line, tr.st)
	})
	quiesce(tr.st)
}

// quiesce clears what priming must not leave behind: counters of lines that
// were not really consumed, calls that will never be paired, and a "latest
// timestamp" that belongs to old records.
func quiesce(st *FileState) {
	st.Lines, st.Unknown, st.Malformed, st.Oversize = 0, 0, 0, 0
	st.Pending, st.pendOrder, st.hints, st.unknownKinds, st.typed = nil, nil, nil, nil, nil
	st.lastTS = time.Time{}
}

// verify detects a log that is no longer the one the checkpoint describes
// and, unless the content up to the checkpoint is intact, starts over.
func (t *Tailer) verify(p *pass, tr *tracked, f *os.File, meta fileMeta) {
	restart := func(kind, detail string) {
		p.problem(kind, tr.path, sessionOf(tr), detail)
		old := tr.st
		tr.st = t.newState(tr.path, nil)
		if old != nil {
			// Ids already turned into events stay known, so a format
			// that rewrites its file (Gemini CLI) does not replay them.
			tr.st.user, tr.st.seen, tr.st.seenRing = old.user, old.seen, old.seenRing
		}
		tr.cp.Offset, tr.skipping, tr.tail, tr.drift, tr.lazy = 0, false, "", false, false
		t.dirty = true
	}
	intact := func() bool {
		return meta.size >= tr.cp.Offset && tr.tail != "" && tailPrint(f, tr.cp.Offset) == tr.tail
	}
	switch {
	case meta.id != "" && tr.cp.FileID != "" && meta.id != tr.cp.FileID:
		if intact() {
			p.problem(ProblemReplaced, tr.path, sessionOf(tr), "file was replaced; content up to the checkpoint is unchanged, continuing")
			t.dirty = true
		} else {
			restart(ProblemReplaced, "file was replaced by a different one; reading it from the start")
		}
	case meta.size < tr.cp.Offset:
		restart(ProblemTruncated, fmt.Sprintf("size %d is below the checkpoint %d; reading from the start", meta.size, tr.cp.Offset))
	case tr.cp.Offset > 0 && tr.tail != "" && !intact():
		restart(ProblemTruncated, "content before the checkpoint changed (rewritten in place); reading from the start")
	case meta.size < tr.cp.Size:
		// Shorter than when last seen, yet everything already read is
		// intact: bytes that were written and not yet consumed (at most an
		// unterminated line) were taken back. Nothing to re-read, but an
		// append-only log does not shrink on its own.
		p.problem(ProblemTruncated, tr.path, sessionOf(tr),
			fmt.Sprintf("file shrank from %d to %d bytes; unread bytes after the checkpoint were removed", tr.cp.Size, meta.size))
		t.dirty = true
	}
}

func (t *Tailer) tail(p *pass, tr *tracked, parser Parser, f *os.File, meta fileMeta) {
	before := statsOf(tr.st)
	defer func() { t.account(p, tr, before) }()
	stop := func() bool { return p.ctx.Err() != nil }
	res, err := readLines(f, tr.cp.Offset, meta.size, t.o.MaxLine, tr.skipping, &p.budget, stop, func(line []byte) {
		evs, _ := parser.ParseLine(line, tr.st)
		p.evs = append(p.evs, evs...)
	})
	if res.more {
		p.left = true
	}
	if res.offset != tr.cp.Offset || res.oversize > 0 {
		tr.lastRead = p.now.Unix()
	}
	tr.st.Oversize += res.oversize
	tr.cp = Checkpoint{Offset: res.offset, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
	tr.skipping, tr.more = res.skipping, res.more
	tr.tail = tailPrint(f, res.offset)
	t.dirty = true
	if err != nil {
		t.standing(p, ProblemUnreadable, tr.path, sessionOf(tr), "read: "+errText(err))
	}
	t.checkDrift(p, tr)
}

// archiveRun is an archive that is being read: the open file, its decoder
// and how far the lines have been handed on. An archive that expands to more
// than a poll's byte budget is read over several polls, so the run outlives
// the poll. A Tailer has at most one.
type archiveRun struct {
	path        string
	f           *os.File
	dec         *zstd.Decoder
	sc          *lineScanner
	id          string
	size, mtime int64
}

// closeArchive ends the run in progress, if any. Its archive is read again
// from its checkpoint when it next comes up.
func (t *Tailer) closeArchive() {
	if t.arch == nil {
		return
	}
	t.arch.dec.Close()
	t.arch.f.Close()
	t.arch = nil
}

// What note finds of an archive that is not being read.
const (
	archiveDone    = iota // read to its end, or given up, and nothing new since
	archiveChanged        // changed since it was last looked at
	archiveReady          // unread content, and unchanged since it was last looked at
)

// note compares an archive that is not being read with the checkpoint of
// what was last seen of it. One that changed is noted and read again from
// its start, but only once it has held still for a poll: a file that
// changes before every poll is never expanded. Another file in its place
// starts its count of restarts afresh; one given up after too many
// restarts stays given up while it is the same file. An archive that is
// ready is marked as having content to read.
func (t *Tailer) note(tr *tracked, meta fileMeta) int {
	if tr.cp.FileID != meta.id {
		tr.restarts = 0
	}
	same := tr.cp.FileID == meta.id && tr.cp.Size == meta.size && tr.cp.MTime == meta.mtime
	switch {
	case tr.restarts >= maxArchiveRestarts:
		if !same || tr.more || tr.cp.Offset != meta.size {
			tr.cp = Checkpoint{Offset: meta.size, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
			tr.more, tr.lazy = false, false
			t.dirty = true
		}
		return archiveDone
	case !same:
		tr.cp = Checkpoint{FileID: meta.id, Size: meta.size, MTime: meta.mtime}
		tr.more, tr.lazy = true, false
		t.dirty = true
		return archiveChanged
	case !tr.more && tr.cp.Offset == meta.size:
		// This very file has been read to its end. It is looked at again
		// only where metadata lags (statLazy), and there is nothing to do.
		return archiveDone
	}
	if !tr.more {
		tr.more = true
		t.dirty = true
	}
	return archiveReady
}

// archive reads a compressed rollout. There is nothing to tail: the archive
// is written once, after the session went idle. It is read as a stream and
// charged to the poll's byte budget by what it expands to, so a small file
// that decompresses to gigabytes costs a poll no more than a plain log of
// that size would. When the budget runs out the run stays open and the next
// poll continues it; the checkpoint meanwhile counts decompressed bytes up
// to the last complete line, which is where a restarted Tailer resumes. It
// reports whether it kept f.
func (t *Tailer) archive(p *pass, tr *tracked, parser Parser, f *os.File, meta fileMeta) (kept bool) {
	run := t.arch
	if run != nil && run.path != tr.path {
		// Another archive holds the slot; this one waits its turn
		// (archives).
		t.note(tr, meta)
		return false
	}
	if run != nil && (run.id != meta.id || run.size != meta.size || run.mtime != meta.mtime) {
		// Rewritten or replaced while it was being read: what follows in
		// the old file no longer exists. The run ends and the slot goes
		// to the next archive in turn; this one is read again from its
		// start once it has held still for a poll (note), so an archive
		// that keeps changing neither keeps the others waiting nor makes
		// every poll expand it again.
		t.closeArchive()
		if run.id != meta.id {
			tr.restarts = 0 // another file in its place
		}
		tr.restarts++
		tr.more, tr.lazy = true, false
		t.dirty = true
		if tr.restarts >= maxArchiveRestarts {
			// Not read again while it is this file: what was read
			// stands, and that is said once.
			tr.cp = Checkpoint{Offset: meta.size, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
			tr.more, tr.lastRead = false, p.now.Unix()
			p.problem(ProblemArchiveAbandoned, tr.path, sessionOf(tr),
				fmt.Sprintf("archive changed %d times while it was being read; what was read stands, the rest is not read until another file takes its place", tr.restarts))
			return false
		}
		tr.cp = Checkpoint{FileID: meta.id, Size: meta.size, MTime: meta.mtime}
		return false
	}
	if run == nil && t.note(tr, meta) != archiveReady {
		return false
	}
	if p.budget <= 0 {
		// An archive whose turn it is, or the run in progress, waits
		// for the next poll's budget, and that poll may come at once.
		tr.more = true
		t.dirty = true
		p.left = true
		return false
	}
	if run == nil {
		dec, err := newZstdReader(f)
		if err != nil {
			tr.cp = Checkpoint{Offset: meta.size, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
			tr.more, tr.lazy, tr.lastRead = false, false, p.now.Unix()
			t.dirty = true
			t.standing(p, ProblemUnreadable, tr.path, sessionOf(tr), "decompress: "+errText(err))
			return false
		}
		run = &archiveRun{path: tr.path, f: f, dec: dec, sc: newLineScanner(dec, t.o.MaxLine), id: meta.id, size: meta.size, mtime: meta.mtime}
		if tr.more && tr.cp.Offset > 0 {
			// A run of this same file was cut short (restart, or its
			// file was out of reach for a poll): the parser state is the
			// one of the checkpoint, and the lines before it are skipped.
			// (note has reset the checkpoint of a file that changed.)
			run.sc.skip = tr.cp.Offset
		} else {
			tr.st = t.newState(tr.path, tr.st.user)
		}
		t.arch, kept = run, true
		t.turnAcct, t.turnPath = tr.acct, tr.path
		p.archSeen = true
	}

	before := statsOf(tr.st)
	defer func() { t.account(p, tr, before) }()
	stop := func() bool { return p.ctx.Err() != nil }
	oversize, done := run.sc.oversize, run.sc.done
	err := run.sc.scan(&p.budget, t.o.maxArchive, stop, func(line []byte) {
		evs, _ := parser.ParseLine(line, tr.st)
		p.evs = append(p.evs, evs...)
	})
	tr.st.Oversize += run.sc.oversize - oversize
	t.dirty = true
	if run.sc.done != done {
		tr.lastRead = p.now.Unix()
	}
	if errors.Is(err, errStopped) || errors.Is(err, errPaused) {
		if errors.Is(err, errPaused) {
			p.left = true
		}
		// More to read: the next poll goes on from here. Should the run be
		// lost first, the records after the checkpoint are read again;
		// they have no log ids (Codex), so the repeated events carry the
		// same ids as long as the line key is the same: in this process
		// always, after a restart when the key is kept (IdentityKey or
		// the key file; keyfile.go).
		tr.cp = Checkpoint{Offset: run.sc.done, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
		tr.more, tr.lazy = true, false
		return kept
	}
	read := run.sc.read
	t.closeArchive()
	tr.cp = Checkpoint{Offset: meta.size, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
	tr.more, tr.lazy, tr.lastRead = false, false, p.now.Unix()
	tr.restarts = 0
	switch {
	case errors.Is(err, errTooLarge):
		// Not read again until it changes: what was read stands, the
		// rest is given up, and that is said once.
		p.problem(ProblemArchiveAbandoned, tr.path, sessionOf(tr),
			fmt.Sprintf("archive expands to more than %d bytes; the first %d were read, the rest is not", t.o.maxArchive, read))
	case err != nil:
		t.standing(p, ProblemUnreadable, tr.path, sessionOf(tr), "decompress: "+errText(err))
	}
	t.checkDrift(p, tr)
	return kept
}

// document reads a file that is one JSON document rewritten on every
// change. The parser's own id bookkeeping keeps already-seen messages from
// repeating, so truncation and replacement are normal here, not problems.
func (t *Tailer) document(p *pass, tr *tracked, parser Parser, f *os.File, meta fileMeta) {
	tr.cp = Checkpoint{Offset: meta.size, Size: meta.size, FileID: meta.id, MTime: meta.mtime}
	tr.lazy, tr.more = false, false
	t.dirty = true
	b, err := readDocument(f, meta.size)
	if err != nil {
		t.standing(p, ProblemUnreadable, tr.path, sessionOf(tr), errText(err))
		return
	}
	p.budget -= int64(len(b))
	before := statsOf(tr.st)
	evs, _ := parser.ParseLine(b, tr.st)
	p.evs = append(p.evs, evs...)
	tr.lastRead = p.now.Unix()
	t.account(p, tr, before)
}

func statsOf(st *FileState) FormatStats {
	return FormatStats{Lines: st.Lines, Unknown: st.Unknown, Malformed: st.Malformed, Oversize: st.Oversize}
}

// account adds what a file's parser state gained since before to the
// counts of its format, and reports each unknown record type the first
// time this tailer meets it in that format.
func (t *Tailer) account(p *pass, tr *tracked, before FormatStats) {
	st := tr.st
	now := statsOf(st)
	d := FormatStats{
		Lines: gain(now.Lines, before.Lines), Unknown: gain(now.Unknown, before.Unknown),
		Malformed: gain(now.Malformed, before.Malformed), Oversize: gain(now.Oversize, before.Oversize),
	}
	if d != (FormatStats{}) {
		if t.stats == nil {
			t.stats = map[string]FormatStats{}
		}
		s := t.stats[tr.format]
		s.Lines, s.Unknown, s.Malformed, s.Oversize = s.Lines+d.Lines, s.Unknown+d.Unknown, s.Malformed+d.Malformed, s.Oversize+d.Oversize
		t.stats[tr.format] = s
	}
	kinds := st.unknownKinds
	st.unknownKinds = nil
	for _, kind := range kinds {
		key := tr.format + "\x00" + kind
		if _, seen := t.unknownSeen[key]; seen || len(t.unknownSeen) >= maxUnknownNotes {
			continue
		}
		if t.unknownSeen == nil {
			t.unknownSeen = map[string]struct{}{}
		}
		t.unknownSeen[key] = struct{}{}
		p.problem(ProblemUnknownRecord, tr.path, st.SessionID,
			fmt.Sprintf("record type %q is not known to the %s parser; such records are counted, not read", kind, tr.format))
	}
}

func gain(now, before uint64) uint64 {
	if now < before {
		return 0
	}
	return now - before
}

func (t *Tailer) checkDrift(p *pass, tr *tracked) {
	st := tr.st
	if tr.drift || st.Lines < driftMinLines || (st.Unknown+st.Malformed)*2 <= st.Lines {
		return
	}
	tr.drift = true
	p.problem(ProblemSchemaDrift, tr.path, st.SessionID,
		fmt.Sprintf("unknown=%d malformed=%d lines=%d: most records are not understood by the %s parser", st.Unknown, st.Malformed, st.Lines, tr.format))
}

// reap handles followed files that the listing no longer contains.
func (t *Tailer) reap(p *pass, found map[string]bool) {
	for path, tr := range t.files {
		if found[path] {
			continue
		}
		_, err := lstatMeta(path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			delete(t.files, path)
			delete(t.reported, path)
			t.dirty = true
			if _, zerr := lstatMeta(path + ".zst"); zerr == nil {
				continue // compressed in place, not removed
			}
			// Old logs age out by retention and are not news. A log
			// that was active inside the backfill window is.
			idle := p.now.Sub(time.Unix(0, tr.cp.MTime))
			if last := time.Unix(tr.lastRead, 0); tr.lastRead > 0 && p.now.Sub(last) < idle {
				idle = p.now.Sub(last)
			}
			if idle <= t.o.MaxBackfill {
				p.problem(ProblemDeleted, path, sessionOf(tr),
					fmt.Sprintf("session log removed %s after its last activity", idle.Round(time.Second)))
			}
		case err != nil:
			t.standing(p, ProblemUnreadable, path, sessionOf(tr), errText(err))
		default:
			// Still on disk but outside every root (root list changed,
			// or its directory cannot be listed right now).
			if p.now.Unix()-tr.lastSeen > int64(orphanGrace/time.Second) {
				delete(t.files, path)
				delete(t.reported, path)
				t.dirty = true
			}
		}
	}
}
