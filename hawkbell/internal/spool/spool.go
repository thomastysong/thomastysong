// Package spool is the hand-off between the hook entrypoint and the daemon.
//
// A hook process runs as the monitored user, once per agent event, and must
// finish in milliseconds. It appends one record per event to a per-user
// spool directory and exits. The root daemon polls those directories,
// re-derives identity from the file owner and re-runs detection itself.
//
// The spool is user-writable by construction, so the reader treats every
// line as a claim, never as evidence (red-team findings: redteam/evasion.md
// E1, redteam/platform-parity.md PP-4, redteam/privacy-sensor-security.md F4):
//
//   - only activity records are accepted; a line claiming to be a
//     detection, health, inventory or posture record is counted and dropped,
//     so a user cannot bury or forge findings;
//   - one health line has a meaning: the hook supervisor's own failure
//     report (health.error, mode "hook", a reason code), its only way to say
//     that a worker crashed or timed out. It is not accepted as a record
//     either. Only its reason code is passed on, for the daemon to count
//     (hook_errors.<reason>, a fixed set of names). The user who owns the
//     spool can write such lines by hand, so those counters can be raised
//     by that user, up to the per-uid rate; they are a hint, never evidence;
//   - user, host, integrity and writer are overwritten from the file owner
//     and the local host; a user cannot attribute activity to someone else;
//   - the source is always hook: only the hook writes into a spool, so a
//     line that states another source (a session log, telemetry, the
//     process monitor) is read as a hook record and counted as
//     forged_source, and cannot pass for a second surface of a session;
//   - files are opened without following symlinks, non-blocking, and checked
//     on the open descriptor to be regular files owned by the expected uid,
//     so a planted link or FIFO can neither exfiltrate a root-only file nor
//     stall the reader;
//   - a per-uid token bucket bounds what one user can push per poll, and
//     ReaderOptions.MaxPollBytes what one poll reads (the daemon sets 8 MiB);
//     a poll stopped by either leaves the rest behind its checkpoint.
//
// Each line is one write(2) on a file opened with O_APPEND, made under an
// exclusive lock that also guards the per-stream sequence counter, so
// concurrent hook processes never interleave and sequence numbers are
// gapless in file order. The one exception is AppendBy, which the hook
// uses for every record it writes (the worker for the call's records, the
// supervisor for its health records): when another process holds the lock
// past its time, the line goes, unnumbered, into a file of its own
// (<stream>-unlocked-<YYYYMMDD>.ndjson). The reader reads those files like
// the others and merges their lines with the rest of a poll by time, so a
// line is not delivered after records written later only because it went
// to the other file; a poll that stops early still reads them up to the
// newest record it read.
//
// Retention: the daemon's reader deletes a fully read record file from a
// system spool once its last write is older than retention.spool. The hook
// prunes the rest itself (MaybePrune, prune.go), by the same setting: the
// session state in a system spool (also when $HAWKBELL_SPOOL names one),
// and record files, session state and temporary files in the fallback
// spool in a home directory and in any other $HAWKBELL_SPOOL directory,
// where no daemon deletes. It does so only when a hook runs (Location.Prune
// lists the directories).
package spool

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// EnvSpool overrides the spool directory (containers, CI, tests).
const EnvSpool = "HAWKBELL_SPOOL"

// Limits.
const (
	// MinFree is the free space below which Append refuses to write: a hook
	// must never be the thing that fills a developer's disk.
	MinFree = 64 << 20
	// MaxRecord caps one spool line. Content fields are cut first.
	MaxRecord = 1 << 20
	// MaxState caps one guard-mode session state file.
	MaxState = 64 << 10
	// RecordVersion is the spool line format version.
	RecordVersion = 1
)

// Errors.
var (
	ErrNoSpace = errors.New("spool: less than 64 MiB free; record dropped")
	ErrUnsafe  = errors.New("spool: directory is not private to the caller")
)

// record is one spool line. The event is the normalized record; content is
// the local-only material detection needs, which the event's own JSON never
// carries.
type record struct {
	V       int           `json:"v"`
	Event   *event.Event  `json:"event"`
	Content *contentLines `json:"content,omitempty"`
}

type contentLines struct {
	PromptText  string         `json:"prompt_text,omitempty"`
	ToolInput   map[string]any `json:"tool_input,omitempty"`
	ToolOutput  string         `json:"tool_output,omitempty"`
	FileContent string         `json:"file_content,omitempty"`
}

// Dir is Locate's directory: where a hook process running as uid may
// append.
func Dir(dataDir, uid, home string) (string, error) {
	l, err := Locate(dataDir, uid, home)
	return l.Dir, err
}

// Writer appends records for one user.
type Writer struct {
	dir string
	uid string
	now func() time.Time
}

// OpenWriter prepares dir for appending. The directory must already be
// private to the caller (see Dir).
func OpenWriter(dir string) (*Writer, error) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("spool: %s is not a directory", dir)
	}
	return &Writer{dir: dir, uid: currentUID(), now: time.Now}, nil
}

// WriterID is the Event.Writer value hook records carry.
func (w *Writer) WriterID() string { return "hook-" + w.uid }

// Append writes e (and its local content) as one line of the stream's file.
// It stamps Writer and Seq.
func (w *Writer) Append(e *event.Event) error {
	if e == nil {
		return nil
	}
	if free, ok := freeBytes(w.dir); ok && free < MinFree {
		return ErrNoSpace
	}
	unlock, err := lockDir(w.dir)
	if err != nil {
		return err
	}
	defer unlock()
	return w.write(e, true)
}

// unlockedInfix names the file AppendBy writes to without the spool's
// lock: <stream>-unlocked-<YYYYMMDD>.ndjson.
const unlockedInfix = "-unlocked-"

// AppendBy is Append for a caller that must be done by until: it waits for
// the spool's lock until then at the latest (a time already past means one
// try), because any process of the user can hold that lock for as long as
// it likes. When the lock cannot be had by then, e is written without it,
// in one write(2) with O_APPEND, to a file of its own,
// <stream>-unlocked-<YYYYMMDD>.ndjson, and without a sequence number
// (Seq 0): the counter needs the lock, and a line in a file of its own can
// never interleave with or be numbered among the lines written under it.
// The hook worker uses it for the call's records and the supervisor for
// its health records: both must be written before a fixed time (the worker
// is killed shortly after its answer, and a health record is the only
// count of a call whose records were lost), so neither may wait on a lock
// that another process can hold for ever.
func (w *Writer) AppendBy(e *event.Event, until time.Time) error {
	if e == nil {
		return nil
	}
	if free, ok := freeBytes(w.dir); ok && free < MinFree {
		return ErrNoSpace
	}
	unlock, locked := lockDirWait(w.dir, time.Until(until))
	if locked {
		defer unlock()
	}
	return w.write(e, locked)
}

// write appends e as one line. locked: the caller holds the spool's lock,
// so the line is numbered and goes to the stream's file; otherwise it goes,
// unnumbered, to the stream's unlocked file.
func (w *Writer) write(e *event.Event, locked bool) error {
	stream := e.Kind.Stream()
	rec := record{V: RecordVersion, Event: e}
	if c := e.Content; c != nil {
		rec.Content = &contentLines{PromptText: c.PromptText, ToolInput: c.ToolInput, ToolOutput: c.ToolOutput, FileContent: c.FileContent}
	}
	day := w.now().UTC().Format("20060102")
	name := filepath.Join(w.dir, stream+"-"+day+".ndjson")
	if locked {
		seq, err := w.nextSeq(stream)
		if err != nil {
			return err
		}
		e.Seq = seq
	} else {
		e.Seq = 0
		name = filepath.Join(w.dir, stream+unlockedInfix+day+".ndjson")
	}
	e.Writer = w.WriterID()
	line, err := encodeCapped(&rec)
	if err != nil {
		return err
	}
	f, err := openAppend(name)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// encodeCapped marshals rec, cutting content until the line fits MaxRecord.
func encodeCapped(rec *record) ([]byte, error) {
	b, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if len(b) < MaxRecord {
		return append(b, '\n'), nil
	}
	c := rec.Content
	steps := []func(){
		func() { c.ToolOutput = headTail(c.ToolOutput, 32<<10) },
		func() { c.FileContent = headTail(c.FileContent, 64<<10) },
		func() { c.PromptText = headTail(c.PromptText, 32<<10) },
		func() { c.ToolInput = map[string]any{"_truncated": true} },
		func() { rec.Content = nil },
	}
	for _, step := range steps {
		if c == nil {
			break
		}
		step()
		rec.Event.Truncated = appendUniq(rec.Event.Truncated, "content")
		if b, err = json.Marshal(rec); err != nil {
			return nil, err
		}
		if len(b) < MaxRecord {
			return append(b, '\n'), nil
		}
	}
	if len(b) >= MaxRecord {
		return nil, fmt.Errorf("spool: record of %d bytes exceeds %d even without content", len(b), MaxRecord)
	}
	return append(b, '\n'), nil
}

func headTail(s string, n int) string {
	if len(s) <= 2*n {
		return s
	}
	return s[:n] + "\n…[cut]…\n" + s[len(s)-n:]
}

func appendUniq(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// nextSeq increments the stream's counter. Called with the directory lock
// held, so the counter and the line it numbers are written in one critical
// section.
func (w *Writer) nextSeq(stream string) (uint64, error) {
	p := filepath.Join(w.dir, ".seq-"+stream)
	var n uint64
	if f, err := platform.OpenNoFollow(p); err == nil {
		b, _ := io.ReadAll(io.LimitReader(f, 32))
		f.Close()
		n, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	n++
	if err := writeFileAtomic(p, []byte(strconv.FormatUint(n, 10)), 0o600); err != nil {
		return 0, err
	}
	return n, nil
}

// stateName is the file a session's guard state lives in. Session ids come
// from hook stdin and are attacker-controlled, so they are hashed, never
// used as a path component.
func stateName(agentID, sessionID string) string {
	sum := sha256.Sum256([]byte(agentID + "\x00" + sessionID))
	return hex.EncodeToString(sum[:])[:32] + ".json"
}

// LoadState returns the guard-mode state saved for a session.
func (w *Writer) LoadState(agentID, sessionID string) ([]byte, bool) {
	p := filepath.Join(w.dir, "state", stateName(agentID, sessionID))
	f, err := platform.OpenNoFollow(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxState+1))
	if err != nil || len(b) > MaxState {
		return nil, false
	}
	return b, true
}

// stateLockWait bounds how long SaveState waits for the spool's lock.
// SaveState runs before the hook's reply, and any process of the user can
// hold the lock, so it never waits longer: it then saves without the lock.
// Tests change it.
var stateLockWait = 100 * time.Millisecond

// StateLockName is the file in state/ that the hook holds from loading a
// session's state to saving it. A MaybePrune scan leaves the state files
// alone while another process holds it, which is what lets SaveStateHeld
// do without the spool's lock.
const StateLockName = ".hook-state.lock"

// SaveState stores the guard-mode state for a session.
//
// The file is replaced under the spool's lock, the lock a MaybePrune scan
// holds from the Lstat that finds a state file expired to its Remove, so a
// scan cannot delete a state file that was replaced in between. The wait
// for the lock is bounded by stateLockWait; when it runs out (another
// process held the lock that long) the file is replaced without it, and a
// scan running at that moment can still delete it.
func (w *Writer) SaveState(agentID, sessionID string, b []byte) error {
	return w.saveState(agentID, sessionID, b, true)
}

// SaveStateHeld is SaveState for a caller that holds state/StateLockName.
// A scan does not touch state files while that lock is held, so the save
// does not wait for the spool's lock: hooks that append while others save
// state would otherwise stretch how long the state lock is held, and a
// hook that needs it after its answer has only a short time to get it.
func (w *Writer) SaveStateHeld(agentID, sessionID string, b []byte) error {
	return w.saveState(agentID, sessionID, b, false)
}

func (w *Writer) saveState(agentID, sessionID string, b []byte, spoolLock bool) error {
	if len(b) > MaxState {
		return fmt.Errorf("spool: state of %d bytes exceeds %d", len(b), MaxState)
	}
	d := filepath.Join(w.dir, "state")
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	if spoolLock {
		if unlock, ok := lockDirWait(w.dir, stateLockWait); ok {
			defer unlock()
		}
	}
	return writeFileAtomic(filepath.Join(d, stateName(agentID, sessionID)), b, 0o600)
}

// lockDirWait takes dir's lock (lockDir), polling tryLockDir until wait
// runs out: ok is false when another process held it all that time.
func lockDirWait(dir string, wait time.Duration) (unlock func(), ok bool) {
	end := time.Now().Add(wait)
	for {
		if unlock, ok := tryLockDir(dir); ok {
			return unlock, true
		}
		if !time.Now().Before(end) {
			return nil, false
		}
		time.Sleep(time.Millisecond)
	}
}

// writeFileAtomic writes via a temporary file and rename, refusing to
// replace anything that is not a regular file.
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("spool: %s is not a regular file", path)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	_ = os.Chmod(name, mode)
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
