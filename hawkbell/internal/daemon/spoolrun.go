package daemon

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// spoolRunner ingests what hooks append to the spools.
//
// Two readers: the system spools (<data>/spool/<uid>/, where the reader
// deletes fully read files after retention.spool) and the users' own
// fallback spools under their homes, which hooks use when the system one is
// unreachable. The second reader never deletes anything: the daemon does
// not write into home directories (systemd ProtectHome=read-only). The
// hook prunes the fallback spool itself, and the session state in the
// system spools, by the same retention.spool counted from each file's last
// write (spool.MaybePrune).
type spoolRunner struct {
	d        *daemon
	sys, usr *spool.Reader
	standing map[string]time.Time // kind+path -> when last counted

	// The readers' checkpoints are written only once the pipeline has
	// processed the lines and written what they produced (pollOnce), so a
	// kill in between makes the next start read them again. owed is set
	// while lines are being handed over, and for good when shutdown cut a
	// hand-off short: the checkpoints are then not written again.
	mu   sync.Mutex
	owed bool
}

// standingEvery is how often a problem that persists on the same file
// (a planted link, a file owned by someone else) is counted again.
const standingEvery = time.Hour

// spoolPollBytes bounds what one poll of a reader takes, in line bytes. A
// poll's records stay in memory until the pipeline has taken them all, and
// the pipeline takes records that can wait only while what it holds of
// them is under its own budget (16 MiB); without this bound a poll held up
// to 200 lines of up to 1 MiB for every account. The rest of a backlog
// waits in the spool for the next poll (spool.byte_limited).
const spoolPollBytes = 8 << 20

func newSpoolRunner(d *daemon) *spoolRunner {
	r := &spoolRunner{d: d, standing: map[string]time.Time{}}
	r.sys = spool.NewReader(spool.ReaderOptions{
		Roots:        r.systemRoots,
		Checkpoint:   filepath.Join(d.layout.check, "spool.json"),
		Retain:       d.cfg.Retention.Spool.D(),
		Now:          d.env.now,
		DeferCommit:  true,
		MaxPollBytes: spoolPollBytes,
	})
	r.usr = spool.NewReader(spool.ReaderOptions{
		Roots:      r.userRoots,
		Checkpoint: filepath.Join(d.layout.check, "spool-user.json"),
		// Effectively never: see the type comment.
		Retain:       100 * 365 * 24 * time.Hour,
		Now:          d.env.now,
		DeferCommit:  true,
		MaxPollBytes: spoolPollBytes,
	})
	return r
}

func (r *spoolRunner) systemRoots() []spool.Root {
	var out []spool.Root
	seen := map[string]bool{}
	for _, u := range r.d.users.all() {
		dir, ok := r.d.layout.spoolDirFor(u.UID)
		if !ok || seen[dir] {
			continue
		}
		seen[dir] = true
		out = append(out, spool.Root{Dir: dir, UID: u.UID, User: event.User{Name: u.Name, ID: u.UID}})
	}
	return out
}

func (r *spoolRunner) userRoots() []spool.Root {
	var out []spool.Root
	seen := map[string]bool{}
	for _, u := range r.d.users.all() {
		if u.UID == "" {
			continue
		}
		dir := platform.UserDirs(u.Home).Spool
		if dir == "" || seen[dir] {
			continue
		}
		fi, err := os.Lstat(dir)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		seen[dir] = true
		out = append(out, spool.Root{Dir: dir, UID: u.UID, User: event.User{Name: u.Name, ID: u.UID}})
	}
	return out
}

func (r *spoolRunner) run(ctx context.Context) error {
	d := r.d
	if !config.On(d.cfg.Sources.Hooks.Enabled, true) {
		d.board.surface(event.SurfaceStatus{Name: "hooks", Status: "disabled", Reason: "config"})
		<-ctx.Done()
		return nil
	}
	if d.cfg.HostRoot != "" {
		d.board.surface(event.SurfaceStatus{Name: "hooks", Status: "disabled", Reason: "host_root"})
		<-ctx.Done()
		return nil
	}
	poll := d.cfg.Sources.Hooks.Poll.D()
	if poll <= 0 {
		poll = 100 * time.Millisecond
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for {
		if off, settling := d.gate.state(); off {
			d.board.update("hooks", func(s *event.SurfaceStatus) { s.Status, s.Reason = "disabled", "kill_switch" })
		} else if !settling {
			r.pollOnce(ctx)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// finalPoll bounds the read at shutdown.
const finalPoll = 2 * time.Second

// final reads, once and within finalPoll, what hooks appended since the
// last poll (up to one poll interval). It runs at shutdown after the
// collectors stopped and before the pipeline closes, so that the heartbeat
// written then counts the hook errors among them and the checkpoints
// committed after it do not leave them to be read, and counted, by the
// next start.
func (r *spoolRunner) final() {
	d := r.d
	if !config.On(d.cfg.Sources.Hooks.Enabled, true) || d.cfg.HostRoot != "" || d.gate.idle() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), finalPoll)
	defer cancel()
	r.pollOnce(ctx)
}

func (r *spoolRunner) pollOnce(ctx context.Context) {
	d := r.d
	failed := false
	var problems uint64
	r.mu.Lock()
	if r.owed {
		r.mu.Unlock()
		return
	}
	r.owed = true
	r.mu.Unlock()
	handed, any := true, false
	for _, rd := range []*spool.Reader{r.sys, r.usr} {
		evs, probs, err := rd.Poll(ctx)
		if len(evs) > 0 {
			any = true
			n := d.ingestWait(ctx, evs...)
			if n < len(evs) {
				// Shutdown: what is left goes in if the queue has the
				// room at once (the pipeline processes its queue when it
				// closes); otherwise these lines are read again at the
				// next start.
				n += d.pipe.IngestNow(evs[n:]...)
			}
			if n < len(evs) {
				handed = false
			}
		}
		problems += r.count(probs)
		if err != nil {
			failed = true
			d.board.add("spool.checkpoint_errors", 1)
		}
	}
	if !handed {
		return // stays owed
	}
	// A hook record is never held back by the pipeline: once processed,
	// what it produced is in the outbox and the state database.
	processed := !any || d.pipe.Processed(ctx)
	r.mu.Lock()
	r.owed = false
	r.mu.Unlock()
	if processed && !r.commit() {
		failed = true
	}
	d.board.update("hooks", func(s *event.SurfaceStatus) {
		s.Status, s.Reason = "ok", ""
		s.Errors += problems
		if failed {
			s.Status, s.Reason = "degraded", "checkpoint"
		}
	})
}

// commit writes both readers' checkpoints, unless lines they returned were
// never taken by the pipeline (owed). It runs after each poll whose records
// were written, and at shutdown once the pipeline has processed its queue.
func (r *spoolRunner) commit() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.owed {
		return true
	}
	ok := true
	for _, rd := range []*spool.Reader{r.sys, r.usr} {
		if err := rd.Commit(); err != nil {
			ok = false
			r.d.board.add("spool.checkpoint_errors", 1)
		}
	}
	return ok
}

// count turns reader problems into heartbeat counters and returns how many
// were counted. Hook supervisor failures (worker crash, timeout, bad
// reply) are hook_errors.<reason>; a line claiming a kind other than
// activity is spool.forged_kind, counted on its own because it is an
// attempt to inject findings, and one claiming a source other than hook
// (read as hook) is spool.forged_source.
func (r *spoolRunner) count(probs []spool.Problem) uint64 {
	now := r.d.env.now()
	var n uint64
	for _, p := range probs {
		switch p.Kind {
		case "hook_error":
			r.d.board.add("hook_errors."+hookReasonKey(p.Detail), 1)
		case "owner_mismatch", "symlink_refused", "not_regular":
			k := p.Kind + "\x00" + p.Path
			if last, ok := r.standing[k]; ok && now.Sub(last) < standingEvery {
				continue
			}
			if len(r.standing) > 4096 {
				clear(r.standing)
			}
			r.standing[k] = now
			r.d.board.add("spool."+p.Kind, 1)
		default:
			r.d.board.add("spool."+safeKind(p.Kind), 1)
		}
		n++
	}
	return n
}

// hookReasons are the reasons hookcmd reports. The reader passes on any
// code of the form hook_[a-z_]{1,40} from a spool its user can write, so a
// counter name is made only from this closed set: a user who writes a few
// hundred invented reasons must not be able to crowd the daemon's own
// counters and surfaces out of the heartbeat line.
var hookReasons = map[string]bool{
	hookcmd.ReasonWorkerStart:   true,
	hookcmd.ReasonWorkerTimeout: true,
	hookcmd.ReasonWorkerCrash:   true,
	hookcmd.ReasonBadReply:      true,
	hookcmd.ReasonSpool:         true,
	hookcmd.ReasonRender:        true,
	hookcmd.ReasonStdin:         true,
	// A hook registration whose arguments never reach hawkbell (an agent
	// release that ignores them): doctor names it with the remedy.
	hookcmd.ReasonNoArguments: true,
}

// hookReasonKey is the counter name component for a hook error reason.
func hookReasonKey(reason string) string {
	if hookReasons[reason] {
		return reason
	}
	return "other"
}

// safeKind keeps counter names inside the reader's closed vocabulary.
func safeKind(k string) string {
	switch k {
	case "forged_kind", "forged_source", "oversize_line", "rate_limited", "byte_limited", "malformed", "truncated":
		return k
	}
	return "other"
}
