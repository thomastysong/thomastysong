package spool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// Root is one user's spool directory as the daemon sees it.
type Root struct {
	Dir  string
	UID  string // expected owner of every file in Dir
	User event.User
}

// ReaderOptions configures the daemon-side reader.
type ReaderOptions struct {
	Roots           func() []Root
	Checkpoint      string        // JSON checkpoint file, written atomically
	MaxLine         int           // default MaxRecord
	PerUIDPerSecond int           // default 200 records per uid per second
	Retain          time.Duration // fully read files older than this are deleted (default 72h)
	Now             func() time.Time
	// DeferCommit makes Poll leave the checkpoint file untouched until
	// Commit is called. Call Commit once the returned records have been
	// processed and what they produced written: a process killed in
	// between then reads them again at its next start instead of losing
	// them.
	DeferCommit bool
	// MaxPollBytes bounds what one Poll reads, in line bytes (0: no
	// bound). The caller holds a Poll's records until it has handed them
	// on; without the bound that is up to PerUIDPerSecond lines of MaxLine
	// bytes for every root. Once the lines read reach it, the rest stays
	// behind the checkpoint for the next Poll (Problem byte_limited), as
	// lines past the per-uid rate do; the line that reaches it is still
	// returned. The next Poll starts with the root after the one it
	// stopped in, so a root with a large backlog cannot keep the others
	// waiting.
	MaxPollBytes int64
}

// Problem is something the reader refused or noticed.
type Problem struct {
	Kind   string // forged_kind | forged_source | hook_error | owner_mismatch | symlink_refused | not_regular | oversize_line | rate_limited | byte_limited | malformed | truncated
	Path   string
	Detail string
}

// Reader ingests spool directories with at-least-once semantics: offsets
// advance only past lines that were returned.
type Reader struct {
	o       ReaderOptions
	mu      sync.Mutex
	ck      map[string]ckpt // key: path
	buckets map[string]*bucket
	loaded  bool
	saved   []byte // what the checkpoint file holds (DeferCommit)
	next    string // Dir of the root the next Poll starts with (MaxPollBytes)
}

type ckpt struct {
	FileID string `json:"file_id"`
	Offset int64  `json:"offset"`
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewReader returns a Reader.
func NewReader(o ReaderOptions) *Reader {
	if o.MaxLine <= 0 {
		o.MaxLine = MaxRecord
	}
	if o.PerUIDPerSecond <= 0 {
		o.PerUIDPerSecond = 200
	}
	if o.Retain <= 0 {
		o.Retain = DefaultRetention
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Reader{o: o, ck: map[string]ckpt{}, buckets: map[string]*bucket{}}
}

// Poll reads the complete new lines of every root, within the per-uid rate
// and MaxPollBytes.
func (r *Reader) Poll(ctx context.Context) ([]*event.Event, []Problem, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.loaded {
		r.load()
		r.loaded = true
	}
	var out []*event.Event
	var probs []Problem
	if r.o.Roots == nil {
		return nil, nil, nil
	}
	seen := map[string]bool{}
	listed := map[string]bool{}
	roots := r.o.Roots()
	start := 0
	for i, root := range roots {
		if root.Dir == r.next {
			start = i
			break
		}
	}
	r.next = ""
	var left *int64
	if r.o.MaxPollBytes > 0 {
		n := r.o.MaxPollBytes
		left = &n
	}
	for k := range roots {
		if ctx.Err() != nil {
			break
		}
		root := roots[(start+k)%len(roots)]
		evs, ps := r.pollRoot(root, seen, listed, left)
		out = append(out, evs...)
		probs = append(probs, ps...)
		if left != nil && *left <= 0 {
			probs = append(probs, Problem{Kind: "byte_limited", Path: root.Dir, Detail: "per-poll byte limit reached; backlog left for the next poll"})
			r.next = roots[(start+k+1)%len(roots)].Dir
			break
		}
	}
	// Forget checkpoints of files that are gone: missing from their
	// directory's listing, or in a directory that is no longer a root. A
	// root this poll did not list (it stopped first, or the directory
	// could not be read) keeps its checkpoints, or its files would be read
	// again from their first line.
	current := map[string]bool{}
	for _, root := range roots {
		current[filepath.Clean(root.Dir)] = true
	}
	for p := range r.ck {
		if dir := filepath.Dir(p); !seen[p] && (listed[dir] || !current[dir]) {
			delete(r.ck, p)
		}
	}
	if r.o.DeferCommit {
		return out, probs, nil
	}
	return out, probs, r.save()
}

// Commit writes the checkpoint file: every line Poll returned so far
// counts as read. It is only needed with DeferCommit, and writes nothing
// when the checkpoints have not moved since the last write.
func (r *Reader) Commit() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.loaded || r.o.Checkpoint == "" {
		return nil
	}
	b, err := json.Marshal(r.ck)
	if err != nil {
		return err
	}
	if r.saved != nil && bytes.Equal(b, r.saved) {
		return nil
	}
	if err := r.write(b); err != nil {
		return err
	}
	r.saved = b
	return nil
}

// pollRoot reads one root's new lines, file by file in name order. Lines
// written without the spool's lock (Writer.AppendBy) are in files of their
// own, read after the stream's other files; they are merged back by record
// time, so a call recorded that way is not handed to the rules after the
// calls that followed it in the same poll. left is what the poll may still
// read, in line bytes (nil: no bound).
//
// When the rate or the byte bound stops the other files first, the
// unlocked lines up to the newest record read from them are still read,
// and the rest of each unlocked file waits with the rest of the others, so
// a poll that stops early hands over no record before an earlier one that
// was written without the lock. Those lines may take the rate and the
// bound below zero by one poll's worth at most; what the rate overdraws is
// taken from the next polls.
func (r *Reader) pollRoot(root Root, seen, listed map[string]bool, left *int64) ([]*event.Event, []Problem) {
	var out, unlocked []*event.Event
	var probs []Problem
	ents, err := os.ReadDir(root.Dir)
	if err != nil {
		return nil, nil
	}
	listed[filepath.Clean(root.Dir)] = true
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	// Every file listed is still there, read in this poll or not.
	var others, unl []string
	for _, de := range ents {
		name := de.Name()
		if !strings.HasSuffix(name, ".ndjson") || strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(root.Dir, name)
		seen[path] = true
		if de.Type()&os.ModeSymlink != 0 {
			probs = append(probs, Problem{Kind: "symlink_refused", Path: path})
			continue
		}
		if strings.Contains(name, unlockedInfix) {
			unl = append(unl, path)
		} else {
			others = append(others, path)
		}
	}
	b := r.bucket(root.UID)
	lim := readLimit{bytes: left}
	// read reads the files in order until the limits are spent, and
	// reports whether they were.
	read := func(paths []string, into *[]*event.Event) bool {
		for _, path := range paths {
			evs, ps, done := r.readFile(path, root, b, lim)
			*into = append(*into, evs...)
			probs = append(probs, ps...)
			if done {
				r.maybeRetire(path)
			}
			if r.spent(b, lim) {
				return true
			}
		}
		return false
	}
	stopped := read(others, &out)
	if stopped {
		lim.overdraw = true
		for _, e := range out {
			if e.TS.After(lim.until) {
				lim.until = e.TS.Time
			}
		}
		if len(out) == 0 {
			// Nothing read to merge with: the unlocked lines wait too.
			unl = nil
		}
	}
	if !read(unl, &unlocked) && !stopped {
		return mergeByTime(out, unlocked), probs
	}
	if b.tokens < 1 {
		probs = append(probs, Problem{Kind: "rate_limited", Path: root.Dir, Detail: "per-uid limit reached; backlog left for the next poll"})
	}
	return mergeByTime(out, unlocked), probs
}

// readLimit is what readFile may read beyond the per-uid rate.
type readLimit struct {
	bytes *int64 // line bytes the poll may still read (nil: no bound)
	// overdraw: reading the unlocked lines up to until, after the rate
	// or the byte bound stopped the root's other files. The first record
	// later than until is left, with the lines after it, and the rate and
	// the bytes may go one poll's worth below zero.
	overdraw bool
	until    time.Time
}

// spent reports whether the limits allow no further line.
func (r *Reader) spent(b *bucket, l readLimit) bool {
	tokens, bytes := 1.0, int64(1)
	if l.overdraw {
		tokens -= float64(r.o.PerUIDPerSecond)
		bytes -= r.o.MaxPollBytes
	}
	return b.tokens < tokens || l.bytes != nil && *l.bytes < bytes
}

// mergeByTime merges b into a by record time, keeping the order within
// each (a stable merge: on equal times a's line comes first).
func mergeByTime(a, b []*event.Event) []*event.Event {
	if len(b) == 0 {
		return a
	}
	if len(a) == 0 {
		return b
	}
	out := make([]*event.Event, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if b[j].TS.Before(a[i].TS.Time) {
			out = append(out, b[j])
			j++
		} else {
			out = append(out, a[i])
			i++
		}
	}
	out = append(out, a[i:]...)
	return append(out, b[j:]...)
}

// readFile reads new complete lines, within the per-uid rate and lim.
// done reports that the file was read to its end.
func (r *Reader) readFile(path string, root Root, b *bucket, lim readLimit) ([]*event.Event, []Problem, bool) {
	f, err := platform.OpenNoFollow(path)
	if err != nil {
		switch {
		case errors.Is(err, platform.ErrSymlink):
			return nil, []Problem{{Kind: "symlink_refused", Path: path}}, false
		case errors.Is(err, platform.ErrNotRegular):
			return nil, []Problem{{Kind: "not_regular", Path: path}}, false
		}
		return nil, nil, false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, false
	}
	if owner, ok := platform.OwnerUID(fi); ok && root.UID != "" && owner != root.UID {
		return nil, []Problem{{Kind: "owner_mismatch", Path: path, Detail: "owner " + owner + ", expected " + root.UID}}, false
	}
	id := platform.FileID(fi, "")
	c := r.ck[path]
	var probs []Problem
	if c.FileID != "" && id != "" && c.FileID != id {
		c = ckpt{} // replaced: a new file at the same name
	}
	if fi.Size() < c.Offset {
		probs = append(probs, Problem{Kind: "truncated", Path: path})
		c.Offset = 0
	}
	c.FileID = id
	if fi.Size() == c.Offset {
		r.ck[path] = c
		return nil, probs, true
	}
	if _, err := f.Seek(c.Offset, io.SeekStart); err != nil {
		return nil, probs, false
	}
	// Read in bounded chunks; never past the last LF.
	var out []*event.Event
	buf := make([]byte, 0, 64<<10)
	chunk := make([]byte, 64<<10)
	off := c.Offset
	skipping := false
	for {
		n, rerr := f.Read(chunk)
		buf = append(buf, chunk[:n]...)
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				break
			}
			line := buf[:i]
			consumed := int64(i + 1)
			if skipping {
				skipping = false
			} else if len(line) > r.o.MaxLine {
				probs = append(probs, Problem{Kind: "oversize_line", Path: path})
			} else if len(line) > 0 {
				if r.spent(b, lim) {
					// Leave the rest for the next poll.
					c.Offset = off
					r.ck[path] = c
					return out, probs, false
				}
				ev, p := decode(line, root, path)
				if lim.overdraw && ev != nil && ev.TS.After(lim.until) {
					// Later than what the poll hands over from the other
					// files: it waits for them.
					c.Offset = off
					r.ck[path] = c
					return out, probs, false
				}
				b.tokens--
				if lim.bytes != nil {
					*lim.bytes -= int64(len(line))
				}
				if p != nil {
					probs = append(probs, *p)
				}
				if ev != nil {
					out = append(out, ev)
				}
			}
			off += consumed
			buf = buf[i+1:]
		}
		if len(buf) > r.o.MaxLine {
			// A line still without LF that is already too long: drop what we
			// have and skip to its end.
			probs = append(probs, Problem{Kind: "oversize_line", Path: path})
			off += int64(len(buf))
			buf = buf[:0]
			skipping = true
		}
		if rerr != nil || n == 0 {
			break
		}
	}
	c.Offset = off
	r.ck[path] = c
	return out, probs, off >= fi.Size()
}

// decode turns one line into an activity event with identity taken from
// the file, or a Problem; or both, for a line read with a claim overruled.
func decode(line []byte, root Root, path string) (*event.Event, *Problem) {
	var rec record
	if err := json.Unmarshal(line, &rec); err != nil || rec.Event == nil {
		return nil, &Problem{Kind: "malformed", Path: path}
	}
	e := rec.Event
	if reason, ok := hookErrorReason(e); ok {
		// The hook supervisor's own failure reports (worker crash, timeout,
		// bad reply). They are claims like everything else in a user spool,
		// so they never become health records: only the reason code is
		// passed on, for the daemon to count.
		return nil, &Problem{Kind: "hook_error", Path: path, Detail: reason}
	}
	if e.Kind != event.KindActivity {
		return nil, &Problem{Kind: "forged_kind", Path: path, Detail: "kind " + clipStr(string(e.Kind), 32) + " is not accepted from a user spool"}
	}
	u := root.User
	e.User = &u
	e.Host = nil
	e.Integrity = event.IntegrityUser
	e.Writer = "hook-" + root.UID
	e.Detection, e.Health, e.Asset, e.Check, e.Summary = nil, nil, nil, nil, nil
	// Only the hook writes into a user spool, so a line is a hook record
	// whatever source it states: a stated session-log or telemetry source
	// would make it wait for a hook twin and count as a second surface of
	// the session, and a process source would claim what root observed.
	// The line is read as a hook record and the claim counted.
	var prob *Problem
	if e.Source != "" && e.Source != event.SourceHook {
		prob = &Problem{Kind: "forged_source", Path: path, Detail: "source " + clipStr(string(e.Source), 32) + " is not accepted from a user spool; read as hook"}
	}
	e.Source = event.SourceHook
	if c := rec.Content; c != nil {
		e.Content = &event.Content{PromptText: c.PromptText, ToolInput: c.ToolInput, ToolOutput: c.ToolOutput, FileContent: c.FileContent}
	}
	return e, prob
}

// hookErrorReason recognises a hook supervisor health.error record and
// returns its reason code: "hook_" followed by 1 to 40 lower-case letters
// or underscores (internal/hookcmd's Reason* constants). Anything else is
// not a hook error.
func hookErrorReason(e *event.Event) (string, bool) {
	if e.Kind != event.KindHealth || e.Type != event.TypeHealthError || e.Health == nil || e.Health.Mode != "hook" {
		return "", false
	}
	r := e.Health.Reason
	if !strings.HasPrefix(r, "hook_") || len(r) > 45 || len(r) == 5 {
		return "", false
	}
	for i := 5; i < len(r); i++ {
		if c := r[i]; !(c >= 'a' && c <= 'z' || c == '_') {
			return "", false
		}
	}
	return r, true
}

func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// bucket returns the token bucket for uid, refilled for elapsed time.
func (r *Reader) bucket(uid string) *bucket {
	now := r.o.Now()
	b := r.buckets[uid]
	rate := float64(r.o.PerUIDPerSecond)
	if b == nil {
		b = &bucket{tokens: rate, last: now}
		r.buckets[uid] = b
		return b
	}
	el := now.Sub(b.last).Seconds()
	if el > 0 {
		b.tokens += el * rate
		if b.tokens > rate {
			b.tokens = rate
		}
		b.last = now
	}
	return b
}

// maybeRetire deletes a fully read file once it is older than Retain. Only a
// regular file is removed; Remove on a name never follows a symlink.
func (r *Reader) maybeRetire(path string) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	if r.o.Now().Sub(fi.ModTime()) < r.o.Retain {
		return
	}
	if os.Remove(path) == nil {
		delete(r.ck, path)
	}
}

func (r *Reader) load() {
	if r.o.Checkpoint == "" {
		return
	}
	f, err := platform.OpenNoFollow(r.o.Checkpoint)
	if err != nil {
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 16<<20))
	if err != nil {
		return
	}
	var m map[string]ckpt
	if json.Unmarshal(b, &m) == nil && m != nil {
		r.ck = m
	}
}

func (r *Reader) save() error {
	if r.o.Checkpoint == "" {
		return nil
	}
	b, err := json.Marshal(r.ck)
	if err != nil {
		return err
	}
	return r.write(b)
}

func (r *Reader) write(b []byte) error {
	if err := os.MkdirAll(filepath.Dir(r.o.Checkpoint), 0o700); err != nil {
		return err
	}
	return writeFileAtomic(r.o.Checkpoint, b, 0o600)
}
