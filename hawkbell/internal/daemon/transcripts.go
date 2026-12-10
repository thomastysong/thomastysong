package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/transcript"
)

// transcriptRunner follows agents' session logs.
//
// Start at end of file (design/BUILD-C.md, Addendum): files that already
// exist when hawkbell first looks at a root are not read back.
// transcript.Tailer applies TailerOptions.FromStart to every file it has
// not seen before, so one tailer cannot both skip what existed and read new
// sessions from their first line. The runner therefore primes: when roots
// are new (first start on this data directory, a new account, a
// configuration home the process monitor just reported), a tailer with
// FromStart false makes one pass over those new roots only, which records
// the current end of every file in them; its checkpoints are committed and
// the steady tailer (FromStart true) then loads them, so every file created
// afterwards, in any root, is read from its first line. Priming only the
// new roots matters: a session file created in an admitted root since the
// steady tailer's last poll did not exist when its root was first seen and
// must not be started at its end because some other root appeared. The
// steady tailer follows admitted roots only, so a root whose priming failed
// is never read from the start.
//
// The admitted roots are kept in the checkpoint directory with the time
// each was last listed, and a root that is not listed is remembered for
// admittedGrace before it is forgotten (and primed again if it comes
// back). A configuration home is listed only once the process monitor has
// reported an agent using it, which after a restart can take a while; it
// must not be primed again then, or the sessions written there while the
// daemon was down would be skipped.
//
// sources.transcripts.backfill > 0 turns priming off: files modified within
// that window are read from the start on first sight.
type transcriptRunner struct {
	d         *daemon
	stateFile string
	rootsFile string
	backfill  time.Duration

	mu       sync.Mutex // guards t and roots (commit from the shutdown path)
	t        *transcript.Tailer
	roots    []transcript.Root // what the steady tailer follows
	admitted map[string]int64  // root glob -> last listed (Unix seconds)
	savedAt  int64             // when the roots file was last written
	loaded   bool
	off      bool // the kill switch was on at the last look
	// announced holds the unknown record types already reported. A tailer
	// reports each once, but the runner replaces its tailer when it primes,
	// and the new one would report them all again.
	announced map[string]struct{}
	// owed: the steady tailer's position is past lines whose records the
	// pipeline has not taken (set while a hand-off is under way, and for
	// good when shutdown cut one short). Its checkpoints are then not
	// written: the next start reads those lines again rather than skip them.
	owed bool
	// more: the last poll stopped for want of budget short of lines that
	// could be read now; the next one follows at once instead of a poll
	// interval later. A document or archive that changed under the reader
	// does not count: it is read again at the poll interval.
	more bool
}

const (
	// admittedGrace is how long an admitted root outlives its last listing:
	// the transcript tailer keeps a checkpoint as long after its root
	// disappears (orphanGrace), so the two expire together.
	admittedGrace = 7 * 24 * time.Hour
	// admittedRefresh bounds how stale the persisted listing times get.
	admittedRefresh = time.Hour
	// maxUnknownAnnounced bounds the record types the runner remembers
	// having announced; their names come from the session logs.
	maxUnknownAnnounced = 256
)

// transcriptPollBytes bounds what one poll reads. The tailer's own default
// (64 MiB) is several hundred MB of records in memory at once after a long
// downtime, far more than the pipeline's queue holds; a poll that stops
// for want of this budget short of lines it could read is followed by the
// next one at once. A variable for tests.
var transcriptPollBytes int64 = 4 << 20

func newTranscriptRunner(d *daemon) *transcriptRunner {
	return &transcriptRunner{
		d:         d,
		stateFile: filepath.Join(d.layout.check, "transcripts.json"),
		rootsFile: filepath.Join(d.layout.check, "transcript-roots.json"),
		backfill:  d.cfg.Sources.Transcripts.Backfill.D(),
		admitted:  map[string]int64{},
	}
}

func (r *transcriptRunner) run(ctx context.Context) error {
	d := r.d
	if !config.On(d.cfg.Sources.Transcripts.Enabled, true) {
		d.board.surface(event.SurfaceStatus{Name: "transcripts", Status: "disabled", Reason: "config"})
		<-ctx.Done()
		return nil
	}
	if d.cfg.HostRoot != "" {
		d.board.surface(event.SurfaceStatus{Name: "transcripts", Status: "disabled", Reason: "host_root"})
		<-ctx.Done()
		return nil
	}
	poll := d.cfg.Sources.Transcripts.Poll.D()
	if poll <= 0 {
		poll = 2 * time.Second
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		r.step(ctx)
		if r.more && ctx.Err() == nil {
			// Catching up: the files hold more than one poll's budget.
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// step is one poll: kill switch, root changes (priming), then reading.
func (r *transcriptRunner) step(ctx context.Context) {
	d := r.d
	r.more = false
	off, settling := d.gate.state()
	if off {
		r.off = true
		d.board.update("transcripts", func(s *event.SurfaceStatus) { s.Status, s.Reason = "disabled", "kill_switch" })
		return
	}
	if !r.loaded {
		r.loadAdmitted()
		r.loaded = true
	}
	if r.off {
		// Nothing written while the sensor was switched off is collected
		// afterwards: forget the checkpoints and prime at once, so every
		// file starts where it stands at the release (a priming pass with
		// no checkpoints hands nothing over).
		r.off = false
		r.reset()
		r.prime(ctx, d.transcriptRoots())
	}
	if settling {
		return
	}
	roots := d.transcriptRoots()
	var fresh []transcript.Root
	for _, rt := range roots {
		if _, ok := r.admitted[rt.Glob]; !ok {
			fresh = append(fresh, rt)
		}
	}
	if len(fresh) > 0 {
		if r.backfill > 0 {
			r.admit(fresh)
		} else {
			r.prime(ctx, fresh)
		}
	}
	r.touch(roots)
	steady := roots[:0:0]
	for _, rt := range roots {
		if _, ok := r.admitted[rt.Glob]; ok {
			steady = append(steady, rt)
		}
	}
	r.mu.Lock()
	r.roots = steady
	if r.t == nil {
		r.t = r.newTailer(true, r.currentRoots)
	}
	tl := r.t
	r.owed = true
	r.mu.Unlock()
	evs, probs, err := tl.Poll(ctx)
	handed := r.handle(ctx, evs, probs, err)
	r.account(tl)
	if !handed {
		// Shutdown cut the hand-off short: the checkpoints stay where
		// they were, and the next start reads this poll's lines again.
		return
	}
	r.more = tl.More()
	// The checkpoints move past these lines only once what their records
	// produced has been written (outbox, state database): written sooner,
	// a kill in between loses the lines for good.
	processed := d.pipe.Processed(ctx)
	r.mu.Lock()
	r.owed = false
	r.mu.Unlock()
	if !processed {
		// Shutdown: the pipeline processes its queue when it closes, and
		// commit writes these checkpoints after that.
		return
	}
	if err := tl.Commit(); err != nil {
		d.board.add("transcript.checkpoint_errors", 1)
	}
}

// handOver gives the pipeline what a poll returned, waiting for room in its
// queue instead of letting the overflow be dropped, and reports whether the
// pipeline took all of it. Only shutdown cuts a hand-off short; what is
// left then goes in if the queue has the room for it at once (the pipeline
// processes its queue when it closes), and otherwise the caller must not
// write the checkpoints of this poll.
func (r *transcriptRunner) handOver(ctx context.Context, evs []*event.Event) bool {
	if len(evs) == 0 {
		return true
	}
	n := r.d.ingestWait(ctx, evs...)
	if n < len(evs) {
		n += r.d.pipe.IngestNow(evs[n:]...)
	}
	return n == len(evs)
}

// account moves what a tailer read since it was last asked onto the
// heartbeat, per log format: lines, and of those the records of a type the
// parser does not know, the lines that are not JSON and the oversize lines
// that were skipped. A new release of an agent that changes its log shows
// here first, as unknown records of that format next to its line count.
func (r *transcriptRunner) account(tl *transcript.Tailer) {
	for format, st := range tl.TakeStats() {
		if _, ok := transcript.ForFormat(format); !ok {
			format = "other" // the name comes from the checkpoint store
		}
		for name, n := range map[string]uint64{
			"lines": st.Lines, "unknown_records": st.Unknown, "malformed_records": st.Malformed, "oversize_lines": st.Oversize,
		} {
			if n > 0 {
				r.d.board.add("transcript."+name+"."+format, n)
			}
		}
	}
}

func (r *transcriptRunner) newTailer(fromStart bool, roots func() []transcript.Root) *transcript.Tailer {
	o := transcript.TailerOptions{
		Roots:        roots,
		StateFile:    r.stateFile,
		FromStart:    fromStart,
		DeferCommit:  true,
		MaxPollBytes: transcriptPollBytes,
	}
	if r.backfill > 0 {
		o.MaxBackfill = r.backfill
	}
	return transcript.NewTailer(o)
}

// currentRoots is the steady tailer's Roots: the admitted roots.
func (r *transcriptRunner) currentRoots() []transcript.Root {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]transcript.Root(nil), r.roots...)
}

// prime records the end of every file not yet known in the given new roots
// (see the type comment) and admits them.
func (r *transcriptRunner) prime(ctx context.Context, fresh []transcript.Root) {
	r.mu.Lock()
	if r.t != nil {
		// The priming tailer loads the checkpoint store: everything the
		// steady tailer knows must be in it, and the steady tailer is
		// reloaded from it afterwards.
		if err := r.t.Commit(); err != nil {
			r.d.board.add("transcript.checkpoint_errors", 1)
		}
		r.t.Close()
		r.t = nil
	}
	r.mu.Unlock()
	only := append([]transcript.Root(nil), fresh...)
	p := r.newTailer(false, func() []transcript.Root { return only })
	defer p.Close()
	evs, probs, err := p.Poll(ctx)
	handed := r.handle(ctx, evs, probs, err)
	r.account(p)
	if !handed || !r.d.pipe.Processed(ctx) {
		// Shutdown: prime again at the next start (see step).
		return
	}
	if err := p.Commit(); err != nil {
		r.d.board.add("transcript.checkpoint_errors", 1)
		return // admit again next time rather than read the files from the start
	}
	r.admit(fresh)
	r.d.board.add("transcript.primes", 1)
	if r.d.env.onTranscriptPrimed != nil {
		r.d.env.onTranscriptPrimed()
	}
}

// admit records roots as seen and saves the list.
func (r *transcriptRunner) admit(roots []transcript.Root) {
	now := r.d.env.now().Unix()
	for _, rt := range roots {
		r.admitted[rt.Glob] = now
	}
	r.saveAdmitted(now)
}

// touch notes that the listed roots are still there and forgets admitted
// roots that have not been listed for admittedGrace, so a home that comes
// back after that is primed again.
func (r *transcriptRunner) touch(listed []transcript.Root) {
	now := r.d.env.now().Unix()
	for _, rt := range listed {
		if _, ok := r.admitted[rt.Glob]; ok {
			r.admitted[rt.Glob] = now
		}
	}
	changed := false
	for g, last := range r.admitted {
		if now-last > int64(admittedGrace/time.Second) {
			delete(r.admitted, g)
			changed = true
		}
	}
	if changed || now-r.savedAt >= int64(admittedRefresh/time.Second) {
		r.saveAdmitted(now)
	}
}

// reset drops every checkpoint so that the next step primes all roots.
func (r *transcriptRunner) reset() {
	r.mu.Lock()
	if r.t != nil {
		r.t.Close()
	}
	r.t = nil
	r.mu.Unlock()
	if err := os.Remove(r.stateFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		r.d.board.add("transcript.checkpoint_errors", 1)
	}
	r.admitted = map[string]int64{}
	_ = os.Remove(r.rootsFile)
}

// handle hands what a poll returned to the pipeline (handOver) and accounts
// for its problems. It reports whether the pipeline took every record.
func (r *transcriptRunner) handle(ctx context.Context, evs []*event.Event, probs []transcript.Problem, err error) bool {
	d := r.d
	handed := r.handOver(ctx, evs)
	drift := false
	errs := uint64(0)
	for _, p := range probs {
		switch p.Kind {
		case transcript.ProblemUnknownRecord:
			// A note, not an error of the collector: a record of a type
			// the parser does not know was read and counted (account).
			// The surface says the log's shape has changed; the type is
			// counted and named in the log once, here, because the
			// heartbeat has no room for names taken from session logs.
			drift = true
			if r.announce(p.Detail) {
				d.board.add("transcript.unknown_record", 1)
				d.log.Warn("session log record of a type its parser does not know", "detail", p.Detail, "path", p.Path)
			}
			continue
		case transcript.ProblemArchiveAbandoned:
			d.board.add("transcript."+p.Kind, 1)
			d.log.Warn("compressed session log not read to its end", "detail", p.Detail, "path", p.Path)
		case transcript.ProblemTruncated, transcript.ProblemReplaced, transcript.ProblemDeleted,
			transcript.ProblemUnreadable, transcript.ProblemSchemaDrift,
			transcript.ProblemSymlinkRefused, transcript.ProblemOwnerMismatch:
			d.board.add("transcript."+p.Kind, 1)
		default:
			d.board.add("transcript.other", 1)
		}
		errs++
		if p.Kind == transcript.ProblemSchemaDrift {
			drift = true
		}
	}
	failed := err != nil && !errors.Is(err, context.Canceled)
	if failed {
		d.board.add("transcript.errors", 1)
	}
	d.board.update("transcripts", func(s *event.SurfaceStatus) {
		s.Status, s.Reason = "ok", ""
		s.Errors += errs
		if drift {
			s.SchemaDrift = true
		}
		if failed {
			s.Status, s.Reason = "degraded", "checkpoint"
		}
	})
	return handed
}

// announce reports whether an unknown record type, identified by the note
// the tailer wrote about it, is reported for the first time. Past the bound
// nothing more is announced; the per-format counts keep growing.
func (r *transcriptRunner) announce(detail string) bool {
	if _, ok := r.announced[detail]; ok || len(r.announced) >= maxUnknownAnnounced {
		return false
	}
	if r.announced == nil {
		r.announced = map[string]struct{}{}
	}
	r.announced[detail] = struct{}{}
	return true
}

// commit writes the checkpoints at shutdown, after the pipeline has
// processed everything, and lets go of an archive the tailer was reading.
// Checkpoints past lines the pipeline never took are not written (owed).
func (r *transcriptRunner) commit() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.t != nil {
		if !r.owed {
			_ = r.t.Commit()
		}
		r.t.Close()
	}
}

// admittedFile is the roots file. Version 1 listed globs only; version 2
// adds when each was last listed.
type admittedFile struct {
	V     int              `json:"v"`
	Globs []string         `json:"globs,omitempty"`
	Roots map[string]int64 `json:"roots,omitempty"`
}

// maxAdmitted bounds the roots file (accounts x agents x configuration homes).
const maxAdmitted = 1 << 14

// loadAdmitted reads the roots primed by an earlier run. The checkpoint
// store itself may not exist (no session file had been seen yet); the roots
// file alone says the roots were looked at. Deleting the store but not the
// roots file makes the next run read files modified in the last 24 h from
// their start: that is the explicit backfill.
func (r *transcriptRunner) loadAdmitted() {
	b, err := readSmallFile(r.rootsFile, 4<<20)
	if err != nil {
		return
	}
	var f admittedFile
	if json.Unmarshal(b, &f) != nil {
		return
	}
	now := r.d.env.now().Unix()
	switch f.V {
	case 1:
		for _, g := range f.Globs {
			if len(r.admitted) < maxAdmitted {
				r.admitted[g] = now
			}
		}
	case 2:
		for g, last := range f.Roots {
			if len(r.admitted) < maxAdmitted {
				r.admitted[g] = min(last, now)
			}
		}
	}
	r.savedAt = now
}

func (r *transcriptRunner) saveAdmitted(now int64) {
	f := admittedFile{V: 2, Roots: r.admitted}
	b, err := json.Marshal(f)
	if err != nil {
		return
	}
	if err := writeFileAtomic(r.rootsFile, b, 0o600); err != nil {
		r.d.board.add("transcript.checkpoint_errors", 1)
		return
	}
	r.savedAt = now
}

// transcriptRoots lists the session-log roots of every account: the default
// locations under the home, and configuration homes the process monitor saw
// in that account's agents' environments. sources.transcripts.agents limits
// the agents.
func (d *daemon) transcriptRoots() []transcript.Root {
	want := map[string]bool{}
	for _, a := range d.cfg.Sources.Transcripts.Agents {
		want[a] = true
	}
	var roots []transcript.Root
	seen := map[string]bool{}
	add := func(list []transcript.Root) {
		for _, rt := range list {
			if rt.Parser != nil && len(want) > 0 && !want[rt.Parser.AgentID()] {
				continue
			}
			if seen[rt.Glob] {
				continue
			}
			seen[rt.Glob] = true
			roots = append(roots, rt)
		}
	}
	users := d.users.all()
	byUID := map[string]event.User{}
	for _, u := range users {
		eu := event.User{Name: u.Name, ID: u.UID}
		if _, ok := byUID[u.UID]; !ok {
			byUID[u.UID] = eu
		}
		add(transcript.HomeRoots(u.Home, eu))
	}
	homes := d.procs.configHomes()
	uids := make([]string, 0, len(homes))
	for uid := range homes {
		uids = append(uids, uid)
	}
	sort.Strings(uids)
	for _, uid := range uids {
		eu, ok := byUID[uid]
		if !ok {
			continue
		}
		agents := homes[uid]
		names := make([]string, 0, len(agents))
		for a := range agents {
			names = append(names, a)
		}
		sort.Strings(names)
		for _, agent := range names {
			for _, dir := range agents[agent] {
				if agent == "gemini-cli" {
					// GEMINI_CLI_HOME names the parent of .gemini.
					dir = filepath.Join(dir, ".gemini")
				}
				add(transcript.ConfigRoots(agent, dir, eu))
			}
		}
	}
	return roots
}
