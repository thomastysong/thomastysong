package hookcmd

import (
	"bytes"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// supervise is `hawkbell hook`. It does as little as possible itself: kill
// switch, config, a bounded read of stdin, then a worker process does the
// rest under a hard deadline. Every outcome other than a healthy worker
// reply is answered with the dialect's allow-shaped reply (observe mode) or
// its timeout reply (guard mode), and the exit status is always 0.
//
// An in-process recover cannot provide that: a panic in another goroutine,
// a stack overflow, concurrent map writes and a deadlock all end a Go
// program with exit status 2, which every agent reads as "block" (a
// crashing UserPromptSubmit hook in Claude Code rejects every prompt, a
// crashing Stop hook keeps the agent running, a crashing Copilot
// preToolUse hook denies every tool call). Only a separate process
// contains them.
//
// Nothing before the reply touches the spool: health records are collected
// and appended only after the reply is written, with a bounded wait,
// because the spool's lock can be held by any process of the user.
func supervise(stdin io.Reader, stdout io.Writer, o opts, env Env) int {
	start := time.Now()
	t0 := env.Now()
	cfgPath := configPath(o)
	if killSwitch(cfgPath) {
		return 0
	}
	cfg, _ := loadConfig(cfgPath) // the worker reports a bad config on its records
	m := modeOf(cfg)
	if !m.enabled {
		return 0
	}
	deadline := start.Add(hardDeadline(cfg, m))
	limit := inputCap(cfg)

	// stdin gets at most half of the budget, so a worker still has time
	// to answer when the agent is slow to close the pipe. The worker is
	// told when the wait ran out: what it got may be a prefix, and in guard
	// mode a prefix that does not parse is answered "ask", not "allow".
	in := readBounded(stdin, limit, time.Until(deadline)/2)
	s := &supervisor{o: o, env: env, cfg: cfg, m: m, t0: t0, payload: in.b}
	defer s.flush()
	if in.timedOut {
		s.note(ReasonStdin, "stdin still open after "+strconv.FormatInt(time.Since(start).Milliseconds(), 10)+"ms")
	}

	exe, err := selfExe(env)
	if err != nil {
		s.note(ReasonWorkerStart, "executable path unavailable")
		return s.fallback(stdout)
	}
	argv := workerArgs(o, cfgPath, env.PPID, t0, deadline, in)
	res := runChild(exe, argv, workerEnviron(in), in.b, MaxReply+len(replyEnd)+len(recordsEnd), deadline, postReplyWait)
	if res.startErr != nil {
		s.note(ReasonWorkerStart, "worker could not be started")
		return s.fallback(stdout)
	}
	clean := res.exited && res.code == exitOK
	framed, recorded := unrecord(res.stdout)
	out, final := unframe(framed)
	if final && !res.finalAt.IsZero() {
		// The worker has had part of the time after the reply already.
		s.until = res.finalAt.Add(postReplyWait)
	}
	if !final && m.rules() && (res.timedOut || (!clean && workerReason(res.code) == ReasonWorkerCrash)) {
		// A worker that evaluates rules appends its records after its
		// answer, so one that was killed at the deadline or died before
		// the answer has left none, and the daemon has nothing to detect
		// from: switching the guard on would hide exactly the calls that
		// are slow to judge. Once the reply is out (flush), a second
		// worker records the payload without running any rule.
		s.rerun = func(end time.Time) {
			a := append(workerArgs(o, cfgPath, env.PPID, t0, end, in), "--record-only")
			_ = runChild(exe, a, workerEnviron(in), in.b, MaxReply+len(replyEnd), end, 0)
		}
	}
	reply, ok := validReply(out, MaxReply)
	if ok && len(out) > 0 && !res.complete && !final {
		ok = false // the pipe was abandoned: what was read may be a prefix
	}
	after := ""
	if final {
		after = " after its reply"
	}
	switch {
	case res.afterReply && recorded:
		// Killed while it pruned or exited: its records and state were
		// written, so nothing was lost and nothing is counted.
	case res.afterReply:
		s.note(ReasonWorkerTimeout, "worker killed "+strconv.FormatInt(postReplyWait.Milliseconds(), 10)+"ms after its reply")
	case res.timedOut:
		s.note(ReasonWorkerTimeout, "worker killed at the "+strconv.FormatInt(deadline.Sub(start).Milliseconds(), 10)+"ms deadline"+after)
	case !ok:
		s.note(ReasonBadReply, "worker reply of "+strconv.Itoa(len(out))+" bytes is not one complete JSON object under "+strconv.Itoa(MaxReply)+" bytes ("+res.state+")")
	case !clean:
		s.note(workerReason(res.code), res.state+after)
	}
	// A framed reply is the worker's final decision, empty ("proceed")
	// included, whatever became of the worker afterwards: it answers
	// before it appends its records, so a full disk, an unsafe spool or a
	// spool lock held by another process cost the records, not the answer.
	// Without the frame, a complete reply object is still forwarded (the
	// worker writes it in one piece), but silence from a worker that did
	// not finish cleanly is not an answer.
	if !ok || (!final && len(reply) == 0 && !clean) {
		return s.fallback(stdout)
	}
	if len(reply) > 0 {
		_, _ = stdout.Write(reply)
	}
	return 0
}

// unrecord strips recordsEnd from the end of a framed worker's output when
// it follows the reply's end marker: recorded reports that the worker's
// records and session state were written. Anything else is returned
// unchanged.
func unrecord(b []byte) (out []byte, recorded bool) {
	if bytes.HasSuffix(b, []byte(replyEnd+recordsEnd)) {
		return b[:len(b)-len(recordsEnd)], true
	}
	return b, false
}

// unframe splits a framed worker reply. final reports that the output
// ends with replyEnd; anything else is returned unchanged and not final.
func unframe(b []byte) (reply []byte, final bool) {
	if bytes.HasSuffix(b, []byte(replyEnd)) {
		return b[:len(b)-len(replyEnd)], true
	}
	return b, false
}

// workerReason maps a worker exit code to a health reason.
func workerReason(code int) string {
	switch code {
	case exitSpool:
		return ReasonSpool
	case exitRender:
		return ReasonRender
	case exitWatchdog:
		return ReasonWorkerTimeout
	}
	return ReasonWorkerCrash
}

// supervisor carries what the failure path needs.
type supervisor struct {
	o       opts
	env     Env
	cfg     *config.Config
	m       mode
	t0      time.Time
	payload []byte
	notes   []healthNote
	// until is when the time after the reply runs out (postReplyWait
	// after a worker's final reply); zero until flush starts the clock.
	until time.Time
	// rerun, when set, starts a worker that only records the payload and
	// waits for it until end at the latest (see supervise).
	rerun func(end time.Time)
}

type healthNote struct{ reason, detail string }

// fallback answers for a worker that did not: nothing (proceed) in observe
// mode, and the dialect's "ask" in guard mode when the event is one the
// agent gates. On Codex and Gemini an ask is rendered as a warning and the
// action proceeds; on events an agent does not gate there is nothing to
// answer. The exit status is 0 in every case.
func (s *supervisor) fallback(stdout io.Writer) int {
	if !s.m.guard {
		return 0
	}
	defer func() { _ = recover() }()
	d := s.dialect()
	req := fallbackRequest(d, eventNameOf(s.payload, s.o.event, s.env.Getenv))
	if req == nil || !req.Blocking {
		return 0
	}
	reply, ok := render(d, req, hookio.Decision{Action: hookio.ActionAsk, Reason: "the guard check did not complete; confirm this action"})
	if !ok {
		return 0
	}
	if r, ok := validReply(reply, MaxReply); ok && len(r) > 0 {
		_, _ = stdout.Write(r)
	}
	return 0
}

// dialect resolves the dialect for the fallback reply. hookio.Detect runs
// only when --agent is missing or unknown (the installer always writes it).
func (s *supervisor) dialect() hookio.Dialect {
	if d, ok := hookio.Get(s.o.agent); ok {
		return d
	}
	env, _ := hookEnv(s.env.Getenv, s.o.event)
	if d, ok := hookio.Detect(s.payload, env); ok {
		return d
	}
	return nil
}

// healthWait bounds what the supervisor does after the reply is written:
// it is postReplyWait, the one budget a hook has once its answer is final.
// Any process of the user can hold the spool's lock, so a health append
// waits for it only until shortly before the wait is over
// (healthLockMargin, spool.Writer.AppendBy) and then writes without it.
const healthWait = postReplyWait

// healthLockMargin is how long before the end of the wait after the reply
// a health append stops waiting for the spool's lock, so that writing the
// record without the lock still fits inside the wait.
const healthLockMargin = 50 * time.Millisecond

// lateHealthWait is how long past the end of the wait (or past the moment
// the supervisor finds that time spent) it still waits for a health append
// that is writing without the lock. Only a starved machine or a file system
// that does not answer makes that write slow. The health record is the
// only count of a call whose records were lost, and a hook process that
// exits takes an unfinished append with it.
const lateHealthWait = postReplyWait

// appendHealthBy appends one health record, waiting for the spool's lock
// until the given time at the latest. Tests replace it.
var appendHealthBy = func(w *spool.Writer, e *event.Event, until time.Time) error { return w.AppendBy(e, until) }

// healthPending lets tests wait for appends the supervisor stopped waiting
// for. Production never waits on it: the process exits.
var healthPending sync.WaitGroup

// note records a health reason to append once the reply is out.
func (s *supervisor) note(reason, detail string) {
	s.notes = append(s.notes, healthNote{reason, detail})
}

// flush does what is left once the reply has been written: it appends the
// noted health.error records to the user's spool and, for a worker that
// died before it could record the call, has the call recorded (rerun).
// Both run side by side and share one wait, healthWait from now, or what
// is left of it when a worker's final reply started the clock earlier.
// The health records wait for the spool's lock until healthLockMargin
// before the wait ends and are then written without it. A worker that
// answered and was then killed before its records marker (it could not
// finish its appends in that time) has used all of it: its records are
// lost, so its health record, the only count of that, is still written,
// without waiting for the lock, and nothing else is started. One killed
// after the marker (while pruning) lost nothing and is not counted. Past the end of the wait (or the
// moment it was found spent) the supervisor waits lateHealthWait at most
// for a health record still being written. A slow or blocked spool
// therefore delays only the exit, by bounded amounts, and never what the
// agent was told.
func (s *supervisor) flush() {
	notes, rerun := s.notes, s.rerun
	s.notes, s.rerun = nil, nil
	if len(notes) == 0 && rerun == nil {
		return
	}
	end := s.until
	if end.IsZero() {
		end = time.Now().Add(healthWait)
	}
	lockBy := end.Add(-healthLockMargin)
	if now := time.Now(); !now.Before(end) {
		if len(notes) == 0 {
			return
		}
		rerun, end, lockBy = nil, now, now
	}
	stop := end
	done := make(chan struct{})
	if len(notes) == 0 {
		close(done)
	} else {
		stop = end.Add(lateHealthWait)
		healthPending.Add(1)
		go func() {
			defer healthPending.Done()
			defer close(done)
			defer func() { _ = recover() }()
			s.appendHealth(notes, lockBy)
		}()
	}
	if rerun != nil {
		func() {
			defer func() { _ = recover() }()
			rerun(end)
		}()
	}
	t := time.NewTimer(max0(time.Until(stop)))
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

// appendHealth appends the noted records, waiting for the spool's lock
// until lockBy at the latest.
func (s *supervisor) appendHealth(notes []healthNote, lockBy time.Time) {
	dir, err := spool.Dir(s.cfg.DataDir, s.env.UID, s.env.Home)
	if err != nil {
		return
	}
	w, err := spool.OpenWriter(dir)
	if err != nil {
		return
	}
	agentID := ""
	if id, ok := hookio.AgentIDFor(s.o.agent); ok {
		agentID = id
	} else if t := token(s.o.agent, 32); t != "other" {
		agentID = t
	}
	eventName := eventNameOf(s.payload, s.o.event, s.env.Getenv)
	_, markers := hookEnv(s.env.Getenv, s.o.event)
	st := newStamper(s.t0, s.env, s.env.PPID, markers, map[string]string{"hook_mode": s.m.String()})
	for _, n := range notes {
		e := healthRecord(agentID, eventName, n.reason, n.detail)
		st.stamp(e, "health:"+n.reason+":"+strconv.FormatInt(s.t0.UnixNano(), 10))
		e.Source = event.SourceSensor
		_ = appendHealthBy(w, e, lockBy)
	}
}
