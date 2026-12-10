package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"strconv"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/otelrecv"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
)

// Cross-surface correlation (design/BUILD-C.md section C2 item 3,
// design/DECISIONS.md A22).
//
// One activity record per action, and the hook is the primary surface. The
// key is the record's Dedupe, which normalize derives from (host, user,
// agent, session, tool-call id or prompt digest, type) for every surface, so
// a hook record and the transcript or OTel record of the same call share it
// and records of different accounts never do.
//
//   - hook first: processed; a later transcript or OTel record of the call
//     only adds its surface to the session.
//   - transcript or OTel tool record first: held for HoldFor. If the hook
//     record arrives in time the held one is dropped and its surface added
//     to the hook record's Sources; otherwise it is processed as the
//     activity record itself and counted as a tool call the hook did not
//     report (the input of the hook-bypass logic).
//   - a hook record that arrives after its transcript twin was released is
//     a late hook: it adds its surface and takes the call off the
//     unmatched list.
//
// Records without a natural key (no tool-call id, no prompt text) are not
// correlated, with two exceptions.
//
// OTel tool and prompt records in a session that has hook or transcript
// records: Gemini CLI's telemetry has no call id, and prompt text is
// redacted from OTel by default, so such a record can never be matched and
// would duplicate the other surface's record of the same action; it only
// corroborates.
//
// Hook tool records without a call id. Gemini CLI's hook wire has none (its
// BeforeTool and AfterTool payloads carry the tool name and input only),
// while its session log names every call, so the two records of one call
// cannot share a Dedupe. They are paired by signature instead: the record
// type, the tool name and the digest of the tool input, which both surfaces
// compute from the same decoded arguments. Per session the hook records
// that came without a call id and have no twin yet are kept as a counted
// multiset by signature (sigQueue); a transcript or OTel tool record with
// the same signature takes one of them and only corroborates. A twin that
// arrives first is held as usual and is matched when the hook record comes
// (session.sigHeld), or, once released, makes that hook record a late hook
// (session.sigLate). A multiset does not depend on the order of arrival,
// and the same call made three times pairs three times; the oldest of equal
// signatures pairs first. A record with no twin of its signature keeps the
// path above, so calls the hooks did not report still count. Which dialect
// needs this is read off the record: a hook tool record without a call id.
//
// A second hook record for a key (the same tool-call id) is a replay of the
// first only if it says the same: a spool is written at least once, and a
// hook registered twice reports one call twice. The key itself is not
// content (Codex numbers its calls), and the spool is the monitored user's
// to write, so a record that reuses the id of another call with different
// content is processed as a record of its own, under a Dedupe of its own,
// and counted (correlate.key_collisions). Only hook tool records are
// compared; what a twin from another surface says is not (see doc.go).
//
// A held record is counted on its session (heldN): a session that ends
// while some of its records are held writes its final summary once they
// have been processed, so the one final summary is complete.
//
// Corroboration on the record. When a twin from another surface collapses
// into an activity record, that surface goes into the Sources of the record
// that is written, if it has not been written yet: a held transcript or
// OTel record whose hook arrives (Sources [hook, transcript]), or a record
// still buffered in this processing round (written and corroborated within
// one batch). A record that has already been handed to its sink cannot
// change, so a twin that arrives after that is counted instead: heartbeat
// correlate.corroborated_after_write and, per session, the summary label
// corroborated_after_write, once per record however many surfaces arrive
// late (Claude Code with OTel on reports one tool call on three), so
// either is a subset of correlate.corroborated and of the label
// corroborated. In the daemon the hook record is written within
// milliseconds and the transcript tailer delivers its copy a poll later, so
// hook-first corroboration is usually the counted kind; the session
// summary's Surfaces and coverage show it as well.
// correlate.corroborated counts every activity record another surface
// confirmed, written with it or counted.

type corrAction int

const (
	corrProcess corrAction = iota
	corrHeld
	corrDuplicate
)

type corrEntry struct {
	sources []event.Source
	at      time.Time
	primary bool // a record for the key was processed
	hook    bool // a hook record for the key was seen
	held    *held
	// out is the activity record written for the key while it is still
	// buffered (until the next flushWrites): a twin that arrives meanwhile
	// is added to its Sources.
	out *event.Event
	// corroborated: another surface confirmed the action (counted once).
	corroborated bool
	// late: a surface confirmed the action after its record was written
	// (counted once, however many such surfaces come).
	late bool
	// synthetic: the entry of a session start the pipeline synthesized.
	synthetic bool
	// fp is the content fingerprint of the hook tool record seen for the
	// key (hasFP), to tell its replay from another record that reuses the
	// key.
	fp    [fpLen]byte
	hasFP bool
	// A hook prompt record (origin.go): typed, it was counted as a prompt
	// someone typed; originKnown, its session-log twin has said whose text
	// it is.
	typed, originKnown bool
}

type held struct {
	ev   *event.Event
	key  string
	skey string
	at   time.Time
	done bool
	// noBypass: an OTel record whose account was attributed through its
	// session id (attribution.go). Released unmatched, it is not a tool
	// call the hook missed, and it is processed without the account.
	noBypass bool
	// sig is the record's signature (toolSig) while it is listed in its
	// session's sigHeld.
	sig string
	// size is what the record holds (heldSize), counted in the
	// correlator's heldBytes while it waits.
	size int
}

type corrFIFO struct {
	key string
	at  time.Time
}

type correlator struct {
	entries map[string]*corrEntry
	fifo    []corrFIFO // insertion order, for expiry and the size cap
	held    []*held    // arrival order
	// heldBytes is what the waiting records hold (maxHeldBytes).
	heldBytes int
	// buffered are the entries whose out record is not flushed yet.
	buffered []*corrEntry
	// cur is the entry of the record curEv, when that entry is not filed
	// under the record's own Dedupe (a hook record paired by signature).
	cur   *corrEntry
	curEv *event.Event
	// fpBuf is scratch space of fingerprint.
	fpBuf []byte
}

func newCorrelator() *correlator {
	return &correlator{entries: map[string]*corrEntry{}}
}

// holdable records wait for their hook twin. Prompts are held too, so the
// hook stays the primary record whichever surface is faster; only tool
// calls count as unmatched when released.
//
// The start and stop of a subagent are keyed by the subagent's id and are
// not held: whichever surface reports first is the record. The session
// log's start record carries the instruction the subagent was given, which
// the hook's does not, so when it comes second its text is still evaluated
// (scanTwin).
func holdable(ev *event.Event) bool {
	switch ev.Type {
	case event.TypeToolPre, event.TypeToolPost, event.TypePromptSubmit:
		return true
	}
	return false
}

func toolRecord(ev *event.Event) bool {
	return ev.Type == event.TypeToolPre || ev.Type == event.TypeToolPost
}

func addSource(l []event.Source, s event.Source) []event.Source {
	for _, x := range l {
		if x == s {
			return l
		}
	}
	return append(l, s)
}

func (c *correlator) put(key string, e *corrEntry, now time.Time) {
	c.entries[key] = e
	c.fifo = append(c.fifo, corrFIFO{key, now})
	for n := len(c.fifo); n > 0 && len(c.entries) > maxCorrelation && len(c.fifo) > 0; n-- {
		c.evictFront()
	}
}

func (c *correlator) evictFront() {
	f := c.fifo[0]
	c.fifo = c.fifo[1:]
	e, ok := c.entries[f.key]
	if !ok || !e.at.Equal(f.at) {
		return
	}
	if e.held != nil {
		// Still waiting for its hook: keep it, and its expiry slot.
		c.fifo = append(c.fifo, f)
		return
	}
	delete(c.entries, f.key)
}

// expire forgets keys older than corrTTL. A key whose entry was refreshed
// later than its FIFO slot is kept (its later slot expires it).
func (c *correlator) expire(now time.Time) {
	for n := len(c.fifo); n > 0 && len(c.fifo) > 0 && now.Sub(c.fifo[0].at) > corrTTL; n-- {
		c.evictFront()
	}
	if cap(c.fifo) > 1024 && len(c.fifo) < cap(c.fifo)/4 {
		c.fifo = append([]corrFIFO(nil), c.fifo...)
	}
}

// markPrimary records that a record for key was processed by a surface
// that is not part of the hook/transcript pairing (the synthesized session
// start).
func (c *correlator) markPrimary(key string, src event.Source, now time.Time) {
	if key == "" {
		return
	}
	if e, ok := c.entries[key]; ok {
		e.primary = true
		e.sources = addSource(e.sources, src)
		return
	}
	c.put(key, &corrEntry{sources: []event.Source{src}, at: now, primary: true, synthetic: true}, now)
}

// decide applies the rules above to ev; pmu is held.
func (c *correlator) decide(p *Pipeline, ev *event.Event, s *session, now time.Time, how attribution) corrAction {
	c.cur, c.curEv = nil, nil
	if s == nil || !hasNaturalKey(ev) {
		if s != nil && ev.Source == event.SourceHook {
			if sig := toolSig(ev); sig != "" {
				return c.hookWithoutID(p, ev, s, sig, now)
			}
		}
		if ev.Source == event.SourceOTel && s != nil && (toolRecord(ev) || ev.Type == event.TypePromptSubmit) &&
			(s.surfaces[event.SourceHook] || s.surfaces[event.SourceTranscript]) {
			p.ctr.uncorrelatable++
			return corrDuplicate
		}
		return corrProcess
	}
	key := ev.Dedupe
	ent := c.entries[key]
	switch ev.Source {
	case event.SourceHook:
		switch {
		case ent == nil:
			ent = &corrEntry{sources: []event.Source{event.SourceHook}, at: now, primary: true, hook: true}
			c.setFP(ent, ev)
			hookPrompt(ent, ev, nil)
			c.put(key, ent, now)
			return corrProcess
		case ent.held != nil:
			// The transcript/OTel twin was waiting for this record: the
			// record written now carries both surfaces.
			h := ent.held
			c.finish(h)
			if s.heldN > 0 {
				s.heldN--
			}
			s.dropSigHeld(h)
			ent.held = nil
			ent.primary, ent.hook = true, true
			c.setFP(ent, ev)
			if h.noBypass && !proves(ent, ev) {
				// What waited is an OTel record that named the session and
				// has no call id to show for it: the hook record is
				// written as if nothing had waited.
				ent.sources = []event.Source{event.SourceHook}
				hookPrompt(ent, ev, nil)
				p.ctr.duplicates++
				return corrProcess
			}
			if h.noBypass {
				p.noteSurface(h.ev, s, now)
			}
			takeOutcome(ev, h.ev)
			hookPrompt(ent, ev, h.ev)
			ent.sources = addSource(ent.sources, event.SourceHook)
			ev.Sources = append([]event.Source{event.SourceHook}, without(ent.sources, event.SourceHook)...)
			p.ctr.matched++
			p.markCorroborated(ent, s)
			return corrProcess
		case ent.hook:
			if toolRecord(ev) && ent.hasFP {
				if fp := c.fingerprint(ev); fp != ent.fp {
					// The key of another record, but not that record: it
					// is processed under a Dedupe of its own, which its
					// own replay then meets.
					ev.Dedupe = event.DedupeKey(key, "content", hex.EncodeToString(fp[:]))
					if c.entries[ev.Dedupe] != nil {
						p.ctr.duplicates++
						return corrDuplicate
					}
					p.ctr.keyCollisions++
					// Its id too: the one it came with may be the first
					// record's, and ids must stay unique downstream.
					ev.ID = event.StableID(ev.TS.Time, "hawkbell/engine", string(ev.Source), ev.Dedupe)
					c.put(ev.Dedupe, &corrEntry{sources: []event.Source{event.SourceHook}, at: now,
						primary: true, hook: true, fp: fp, hasFP: true}, now)
					return corrProcess
				}
			}
			// The same hook record again (at-least-once spool replay).
			p.ctr.duplicates++
			return corrDuplicate
		case ent.primary:
			// The twin was already released as the activity record.
			ent.hook = true
			c.setFP(ent, ev)
			ent.sources = addSource(ent.sources, event.SourceHook)
			if ev.Tool != nil {
				s.matchedLate(ev.Tool.UseID)
			}
			p.ctr.lateHook++
			p.corroborate(ent, event.SourceHook, s)
			return corrDuplicate
		default:
			ent.primary, ent.hook = true, true
			c.setFP(ent, ev)
			hookPrompt(ent, ev, nil)
			ent.sources = addSource(ent.sources, event.SourceHook)
			return corrProcess
		}
	case event.SourceTranscript, event.SourceOTel:
		src := []event.Source{ev.Source}
		if ent != nil && ent.held != nil && ent.held.noBypass && how == attrOwn {
			// An OTel record that named this session is waiting under the
			// key, and this is the account's own record of the action. It
			// takes the other's place: it is the record a hook twin will
			// meet, and the one that is written, and counted as a call the
			// hooks did not report, if none comes.
			old := ent.held
			c.finish(old)
			if s.heldN > 0 {
				s.heldN--
			}
			delete(c.entries, key)
			if toolRecord(ev) {
				// The call id the two share ties the waiting record to
				// the account (proves).
				p.noteSurface(old.ev, s, now)
				src = append(src, without(ent.sources, ev.Source)...)
			}
			p.ctr.duplicates++
			ent = nil
		}
		switch {
		case ent == nil:
			sig := toolSig(ev)
			if how == attrSession {
				// Tool name and input can be guessed: a record that only
				// names the session pairs by call id or not at all.
				sig = ""
			}
			if sig != "" {
				if hk := s.sigHooks.take(sig); hk != nil {
					// The hook record of this call came without a call id
					// and was processed; from here on it is known under
					// this record's key.
					hk.at = now
					hk.sources = addSource(hk.sources, ev.Source)
					c.put(key, hk, now)
					p.ctr.duplicates++
					p.ctr.sigMatched++
					p.corroborate(hk, ev.Source, s)
					return corrDuplicate
				}
			}
			// A record without an account never waits: no hook record
			// (which always has one) could match it.
			if !holdable(ev) || how == attrNone {
				// A record that only names the session is processed without
				// the account (activity): nothing of it stays under the
				// account's key, where it would make the account's own
				// record of the action a duplicate.
				if how != attrSession {
					c.put(key, &corrEntry{sources: src, at: now, primary: true}, now)
				}
				return corrProcess
			}
			h := &held{ev: ev, key: key, skey: s.key, at: now, noBypass: how != attrOwn, sig: sig, size: heldSize(ev)}
			c.put(key, &corrEntry{sources: src, at: now, held: h}, now)
			c.held = append(c.held, h)
			c.heldBytes += h.size
			s.addSigHeld(h)
			s.heldN++
			p.ctr.held++
			for len(c.held) > maxHeld || c.heldBytes > maxHeldBytes && len(c.held) > 1 {
				// Bounded: the oldest waits no longer. It is processed as
				// it is, and not counted as a call the hook missed.
				if !c.held[0].done {
					p.ctr.heldOverflow++
				}
				p.releaseOne(c.held[0], now, false)
				// The slot is cleared: the array behind the slice would
				// otherwise keep the record until it is reallocated.
				c.held[0] = nil
				c.held = c.held[1:]
			}
			return corrHeld
		default:
			// A second surface for a call already seen: corroboration only.
			if how == attrSession {
				if !proves(ent, ev) {
					// It names the session and nothing ties it to the
					// account: it is dropped and corroborates nothing.
					p.ctr.duplicates++
					return corrDuplicate
				}
				p.noteSurface(ev, s, now)
			}
			known := hasSource(ent.sources, ev.Source)
			ent.sources = addSource(ent.sources, ev.Source)
			p.ctr.duplicates++
			if ent.held != nil {
				// Not written yet: the held record carries it (and the hook
				// record, should the hook still come, takes ent.sources).
				ent.held.ev.Sources = addSource(ent.held.ev.Sources, ev.Source)
				return corrDuplicate
			}
			if ent.primary && !known {
				p.corroborate(ent, ev.Source, s)
			}
			p.twinOrigin(ent, ev, s)
			if ent.primary && ent.hook && !known {
				p.scanTwin(ev, s, now)
			}
			return corrDuplicate
		}
	}
	// Root-observed and sensor records are never folded into a hook record.
	return corrProcess
}

// proves reports whether an OTel record that took its account from the
// session it names (attribution.go) belongs to that account: ev, the record
// or its twin, is a tool record, so the two share a tool-call id, and ent
// holds a record of one of the account's own surfaces. A call id is a random
// value of the agent that only its own surfaces carry. A session id shows in
// process arguments and file names, and it is all the key of a session
// record is made of; the text of a prompt can be on a command line too.
func proves(ent *corrEntry, ev *event.Event) bool {
	if !toolRecord(ev) {
		return false
	}
	return ent.primary || ent.hook || (ent.held != nil && !ent.held.noBypass)
}

func hasSource(l []event.Source, s event.Source) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// corroborate records that surface src also reported the action of ent,
// whose activity record was processed already: added to that record's
// Sources while it is still buffered, counted once it has been written.
// The session start the pipeline synthesized is inferred, not reported by
// a surface, and is not corroborated.
func (p *Pipeline) corroborate(ent *corrEntry, src event.Source, s *session) {
	if ent.synthetic {
		return
	}
	if out := ent.out; out != nil && out.Source != src {
		orig := out.Sources
		next := append([]event.Source(nil), orig...)
		if len(next) == 0 {
			next = []event.Source{out.Source}
		}
		out.Sources = addSource(next, src)
		if p.lineFits(out) {
			p.markCorroborated(ent, s)
			return
		}
		// The record is at the line cap: it is written as it was.
		out.Sources = orig
	}
	p.markCorroborated(ent, s)
	if ent.late {
		return
	}
	ent.late = true
	p.ctr.corroboratedLate++
	if s != nil {
		s.corroboratedLate++
	}
}

// markCorroborated counts an action that another surface confirmed, once.
func (p *Pipeline) markCorroborated(ent *corrEntry, s *session) {
	if ent.corroborated {
		return
	}
	ent.corroborated = true
	p.ctr.corroborated++
	if s != nil {
		s.corroborated++
	}
}

// noteWritten links an activity record that was just buffered for writing
// to its correlation entry, until the next flush.
func (c *correlator) noteWritten(ev, out *event.Event) {
	if out == nil {
		return
	}
	var e *corrEntry
	if c.curEv == ev {
		e = c.cur
	} else if ev.Dedupe != "" {
		e = c.entries[ev.Dedupe]
	}
	if e != nil {
		e.out = out
		c.buffered = append(c.buffered, e)
	}
}

// flushed forgets the buffered records: they have reached their sinks.
func (c *correlator) flushed() {
	for _, e := range c.buffered {
		e.out = nil
	}
	clear(c.buffered)
	c.buffered = c.buffered[:0]
	if cap(c.buffered) > 4096 {
		c.buffered = nil
	}
}

func without(l []event.Source, s event.Source) []event.Source {
	out := make([]event.Source, 0, len(l))
	for _, x := range l {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}

// releaseHeld processes held records whose hook did not arrive in time
// (all of them when closing).
func (p *Pipeline) releaseHeld(now time.Time, all bool) {
	c := p.corr
	i := 0
	for ; i < len(c.held); i++ {
		h := c.held[i]
		due := now.Sub(h.at) >= HoldFor
		if !all && !due {
			break
		}
		// Released early (shutdown), a record has not had its chance to be
		// matched and does not count as a call the hook missed.
		p.releaseOne(h, now, due)
	}
	clear(c.held[:i])
	c.held = c.held[i:]
	if cap(c.held) > 1024 && len(c.held) < cap(c.held)/4 {
		c.held = append([]*held(nil), c.held...)
	}
}

// finish marks a held record as no longer waiting.
func (c *correlator) finish(h *held) {
	if !h.done {
		h.done = true
		c.heldBytes -= h.size
	}
}

func (p *Pipeline) releaseOne(h *held, now time.Time, unmatched bool) {
	if h.done {
		return
	}
	p.corr.finish(h)
	ent := p.corr.entries[h.key]
	if ent != nil && ent.held == h {
		ent.held = nil
		ent.primary = true
		h.ev.Sources = append([]event.Source(nil), ent.sources...)
		if h.noBypass {
			// Processed without the account below: nothing of it stays
			// under the account's key, so the account's own record of the
			// call, should it still come, is processed as that.
			delete(p.corr.entries, h.key)
		}
	}
	p.ctr.released++
	var s *session
	if el, ok := p.sessions[h.skey]; ok {
		s = el.Value.(*session)
		if s.heldN > 0 {
			s.heldN--
		}
		s.dropSigHeld(h)
		if !h.noBypass {
			// A hook record without a call id that comes after this is a
			// late hook.
			s.addSigLate(h)
		}
		if unmatched && !h.noBypass && toolRecord(h.ev) && h.ev.Tool != nil && h.ev.Tool.UseID != "" {
			switch {
			case !noHookTool(h.ev):
				s.unmatchedCall(h.ev.Tool.UseID, h.ev.ID, h.ev.TS.Time)
			case typedWithoutHooks(h.ev, s):
				s.typedUnmatchedCall(h.ev.Tool.UseID, h.ev.ID, h.ev.TS.Time)
			}
		}
	}
	switch {
	case p.overrun(h.ev):
		// The bookkeeping above still counts; only the rule work is not
		// done.
		p.ctr.overrunDropped++
	case h.noBypass:
		// An attributed OTel record without its twin (attribution.go).
		p.withoutAccount(h.ev, now)
	default:
		p.processHeld(h.ev, s, now)
	}
	if s != nil {
		p.maybeFinal(s, now)
	}
}

// overrun reports whether ev, taken from the queue by Tick or released
// from its wait, is dropped rather than evaluated: it is a record of the
// OTLP receiver and the Tick has already spent tickBudget evaluating
// (ingest.stale_dropped from the queue, correlate.overrun_dropped after a
// wait). Tick evaluates what is queued and what has waited long enough in
// bulk, and a flood of OTLP records that are costly to evaluate would
// otherwise keep it, and with it the heartbeat, the timers and a stop,
// busy for as long as thousands of them take. Records of the other
// sources, and every record outside Tick, are always evaluated.
func (p *Pipeline) overrun(ev *event.Event) bool {
	return ev != nil && ev.Source == event.SourceOTel && !p.tickBy.IsZero() && time.Now().After(p.tickBy)
}

// processHeld evaluates a released record. Its session may have been
// evicted meanwhile; it is then processed without session bookkeeping.
func (p *Pipeline) processHeld(ev *event.Event, s *session, now time.Time) {
	defer func() {
		if r := recover(); r != nil {
			p.ctr.panics++
			p.ctr.errors++
		}
	}()
	p.evaluate(ev, s, now)
}

// hookRun wraps otelrecv.IsHookRun.
func hookRun(ev *event.Event) (string, int, bool) {
	if ev.Source != event.SourceOTel {
		return "", 0, false
	}
	return otelrecv.IsHookRun(ev)
}

// noHookTool reports a record of a tool call for which the agent's hook
// protocol has no event (toolmap.NoHook: Codex's code-mode wrapper and
// write_stdin). Such a record can never have a hook twin, so its release
// without one says nothing about the hooks. It is held and evaluated like
// any other record: releasing it early would let it overtake the held
// records of the calls before it, and rules that follow a session depend
// on their order. The label is the session-log parser's (it also marks a
// result whose record does not name the tool); it is not taken from other
// surfaces.
func noHookTool(ev *event.Event) bool {
	if ev.Source == event.SourceTranscript && ev.Labels[toolmap.LabelNoHook] == "true" {
		return true
	}
	return ev.Agent != nil && ev.Tool != nil && toolmap.NoHook(ev.Agent.ID, ev.Tool.Name)
}

// typedWithoutHooks reports a write_stdin record (toolmap.TypedInput) in a
// session that has had no hook tool record. The hook protocol has no event
// for write_stdin, but where the hooks do not fire at all the text it types
// into a running shell is a call they did not report like any other: the
// session log is then the only record of it, and a session that only types
// into one long-running shell would otherwise never count as bypassing its
// hooks. Once a hook tool record arrives the call is exempt again
// (session.hookToolRecord). Codex's code-mode wrapper stays exempt always:
// its nested items are records of the same commands and count themselves.
func typedWithoutHooks(ev *event.Event, s *session) bool {
	if ev.Agent == nil || ev.Tool == nil || !toolmap.TypedInput(ev.Agent.ID, ev.Tool.Name) {
		return false
	}
	return s.hookRecords[event.TypeToolPre]+s.hookRecords[event.TypeToolPost] == 0
}

// takeOutcome gives a hook tool result that could not say how the call
// ended the outcome its held session-log twin recorded. Codex's PostToolUse
// payload for a shell command carries the output but no status, while its
// session log has the exit code. Only a held twin can be asked: one that
// arrives after the hook record was processed (the usual order in the
// daemon) is dropped as before.
func takeOutcome(hk, twin *event.Event) {
	if hk.Type != event.TypeToolPost || twin.Source != event.SourceTranscript || twin.Outcome == nil {
		return
	}
	o := hk.Outcome
	if o != nil && (o.Status != "" && o.Status != "unknown" || o.ExitCode != nil || o.Decision != "") {
		return
	}
	t := twin.Outcome
	if (t.Status == "" || t.Status == "unknown") && t.ExitCode == nil {
		return
	}
	if o == nil {
		o = &event.Outcome{}
		hk.Outcome = o
	}
	o.Status, o.Error = t.Status, t.Error
	if t.ExitCode != nil {
		v := *t.ExitCode
		o.ExitCode = &v
	}
	if o.DurationMS == 0 {
		o.DurationMS = t.DurationMS
	}
}

// ---- pairing without a call id ----

const (
	// maxSigHooks bounds the hook records without a call id a session
	// keeps for their twins; the oldest is forgotten first. A twin arrives
	// within a poll of the session-log tailer, so the queue is short unless
	// the log does not deliver at all.
	maxSigHooks = 1024
	// maxSigLate bounds the released twins a session remembers for a late
	// hook record.
	maxSigLate = maxUnmatched
)

// pairsBySignature reports whether the agent's hook records carry no call
// id, so that its hook record and the record of the same call from another
// surface can only be paired by what the call was. Every other agent's hook
// names the call: a hook record of such an agent without one was not
// written by the agent's hook, and pairing it by signature would let a line
// the user wrote take over (and silence) a call the hook never reported.
func pairsBySignature(agentID string) bool {
	switch toolmap.Canonical(agentID) {
	case toolmap.AgentGemini, toolmap.AgentCursor, toolmap.AgentCopilot:
		return true
	}
	return false
}

// toolSig is what a hook record without a call id and the record of the
// same call from another surface share: the record type, the tool name and
// the digest of the tool input (a call without arguments has none on either
// surface). The digest is computed here from the input the record carries:
// the one a record states is only a claim, and a hook record without its
// input, or one whose input the spool cut ({"_truncated":true}), does not
// pair at all. "" for a record that does not pair: not a tool record, no
// tool name, or an agent whose hook names its calls. The result is a fixed
// 16 bytes (a key of in-memory maps only, never written), so a long tool
// name costs a session nothing per record it keeps.
func toolSig(ev *event.Event) string {
	if !toolRecord(ev) || ev.Tool == nil || ev.Tool.Name == "" || ev.Agent == nil ||
		!pairsBySignature(ev.Agent.ID) {
		return ""
	}
	in := ev.Tool.InputSHA256
	switch {
	case ev.Content != nil && len(ev.Content.ToolInput) > 0:
		if _, cut := ev.Content.ToolInput["_truncated"]; cut {
			return ""
		}
		in = toolmap.InputHash(ev.Content.ToolInput)
	case ev.Source == event.SourceHook && ev.Content == nil:
		return ""
	case ev.Source == event.SourceHook:
		// The hook record carries its (empty) input: a call without
		// arguments.
		in = ""
	}
	h := sha256.New()
	h.Write([]byte(ev.Type))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(len(ev.Tool.Name)) + ":" + ev.Tool.Name))
	h.Write([]byte{0})
	h.Write([]byte(in))
	return string(h.Sum(nil)[:16])
}

// sigRec is one hook tool record that came without a call id, until the
// record of the same call from another surface takes it.
type sigRec struct {
	sig  string
	ent  *corrEntry
	gone bool
}

// sigQueue is a session's multiset of such records.
type sigQueue struct {
	by    map[string][]*sigRec // by signature, oldest first
	order []*sigRec            // arrival order, for the cap
	n     int                  // records not yet taken
}

func (q *sigQueue) add(sig string, ent *corrEntry) {
	if q.by == nil {
		q.by = map[string][]*sigRec{}
	}
	for q.n >= maxSigHooks {
		q.dropOldest()
	}
	r := &sigRec{sig: sig, ent: ent}
	q.by[sig] = append(q.by[sig], r)
	q.order = append(q.order, r)
	q.n++
	if len(q.order) > 2*maxSigHooks {
		// Taken records behind one that never found its twin.
		live := q.order[:0]
		for _, x := range q.order {
			if !x.gone {
				live = append(live, x)
			}
		}
		clear(q.order[len(live):])
		q.order = live
	}
}

func (q *sigQueue) dropOldest() {
	for len(q.order) > 0 {
		r := q.order[0]
		q.order[0] = nil
		q.order = q.order[1:]
		if !r.gone {
			q.remove(r)
			return
		}
	}
	q.n = 0
}

// remove takes r, the oldest record of its signature, out of the multiset.
func (q *sigQueue) remove(r *sigRec) {
	l := q.by[r.sig]
	if len(l) > 0 && l[0] == r {
		l[0] = nil
		if l = l[1:]; len(l) == 0 {
			delete(q.by, r.sig)
		} else {
			q.by[r.sig] = l
		}
	}
	r.gone = true
	q.n--
}

// take returns the entry of the oldest record with the signature and
// removes it; nil when there is none.
func (q *sigQueue) take(sig string) *corrEntry {
	l := q.by[sig]
	if len(l) == 0 {
		return nil
	}
	r := l[0]
	q.remove(r)
	for len(q.order) > 0 && q.order[0].gone {
		q.order[0] = nil
		q.order = q.order[1:]
	}
	return r.ent
}

// lateTwin is a released record a hook record without a call id may still
// come for.
type lateTwin struct{ key, useID string }

func (s *session) addSigHeld(h *held) {
	if h.sig == "" {
		return
	}
	if s.sigHeld == nil {
		s.sigHeld = map[string][]*held{}
	}
	s.sigHeld[h.sig] = append(s.sigHeld[h.sig], h)
}

// dropSigHeld removes a held record that is no longer waiting.
func (s *session) dropSigHeld(h *held) {
	if h.sig == "" {
		return
	}
	l := s.sigHeld[h.sig]
	for i, x := range l {
		if x == h {
			l = append(l[:i], l[i+1:]...)
			break
		}
	}
	if len(l) == 0 {
		delete(s.sigHeld, h.sig)
	} else {
		s.sigHeld[h.sig] = l
	}
	h.sig = ""
}

// takeSigHeld returns the oldest held record with the signature.
func (s *session) takeSigHeld(sig string) *held {
	for _, h := range s.sigHeld[sig] {
		if !h.done {
			return h
		}
	}
	return nil
}

func (s *session) addSigLate(h *held) {
	sig := toolSig(h.ev)
	if sig == "" || s.sigLateN >= maxSigLate {
		return
	}
	if s.sigLate == nil {
		s.sigLate = map[string][]lateTwin{}
	}
	lt := lateTwin{key: h.key}
	if h.ev.Tool != nil {
		lt.useID = shortKey(h.ev.Tool.UseID)
	}
	s.sigLate[sig] = append(s.sigLate[sig], lt)
	s.sigLateN++
}

func (s *session) takeSigLate(sig string) (lateTwin, bool) {
	l := s.sigLate[sig]
	if len(l) == 0 {
		return lateTwin{}, false
	}
	lt := l[0]
	if l = l[1:]; len(l) == 0 {
		delete(s.sigLate, sig)
	} else {
		s.sigLate[sig] = l
	}
	s.sigLateN--
	return lt, true
}

// hookWithoutID applies the correlation rules to a hook tool record that
// carries no call id, pairing it by signature (see the top of the file).
func (c *correlator) hookWithoutID(p *Pipeline, ev *event.Event, s *session, sig string, now time.Time) corrAction {
	if h := s.takeSigHeld(sig); h != nil {
		// The twin was waiting for this record: the record written now
		// carries both surfaces.
		c.finish(h)
		if s.heldN > 0 {
			s.heldN--
		}
		s.dropSigHeld(h)
		ent := c.entries[h.key]
		if ent == nil || ent.held != h {
			ent = &corrEntry{sources: []event.Source{h.ev.Source}, at: now}
		}
		ent.held = nil
		ent.primary, ent.hook = true, true
		c.setFP(ent, ev)
		ent.sources = addSource(ent.sources, event.SourceHook)
		ev.Sources = append([]event.Source{event.SourceHook}, without(ent.sources, event.SourceHook)...)
		takeOutcome(ev, h.ev)
		p.ctr.matched++
		p.ctr.sigMatched++
		p.markCorroborated(ent, s)
		c.cur, c.curEv = ent, ev
		return corrProcess
	}
	if lt, ok := s.takeSigLate(sig); ok {
		// The twin was already released as the activity record.
		if ent := c.entries[lt.key]; ent != nil {
			ent.hook = true
			c.setFP(ent, ev)
			ent.sources = addSource(ent.sources, event.SourceHook)
			p.corroborate(ent, event.SourceHook, s)
		}
		s.matchedLate(lt.useID)
		p.ctr.lateHook++
		p.ctr.sigMatched++
		return corrDuplicate
	}
	ent := &corrEntry{sources: []event.Source{event.SourceHook}, at: now, primary: true, hook: true}
	c.setFP(ent, ev)
	s.sigHooks.add(sig, ent)
	c.cur, c.curEv = ent, ev
	return corrProcess
}

// ---- content fingerprint ----

// fpLen is the size of a content fingerprint: enough of a SHA-256 that two
// different records cannot be made to share one.
const fpLen = 16

// setFP remembers what the hook tool record of an entry said.
func (c *correlator) setFP(ent *corrEntry, ev *event.Event) {
	if !toolRecord(ev) {
		return
	}
	ent.fp, ent.hasFP = c.fingerprint(ev), true
}

// fingerprint digests what a tool record says about the call: the tool,
// what it acts on, the working directory and the content detection reads.
// Time, ids, the hook's own process and labels are left out, so the two
// records a twice-registered hook writes for one call are equal. It is one
// pass over a record whose size its collector has already bounded (the
// spool caps a line at 1 MiB), is kept in memory only (never written, so
// it needs no key), and costs 16 bytes per correlation entry.
func (c *correlator) fingerprint(ev *event.Event) (fp [fpLen]byte) {
	h := sha256.New()
	if cap(c.fpBuf) == 0 {
		c.fpBuf = make([]byte, 0, 4096)
	}
	w := func(s string) {
		// Length first, so no value can shift bytes into the next one.
		b := strconv.AppendInt(c.fpBuf[:0], int64(len(s)), 10)
		h.Write(append(b, ':'))
		for len(s) > 0 {
			n := copy(c.fpBuf[:cap(c.fpBuf)], s)
			h.Write(c.fpBuf[:n])
			s = s[n:]
		}
	}
	list := func(l []string) {
		w(strconv.Itoa(len(l)))
		for _, x := range l {
			w(x)
		}
	}
	w(ev.Type)
	if t := ev.Tool; t != nil {
		w(t.Name)
		w(string(t.Kind))
		w(t.InputSHA256)
		w(t.MCPServer)
		w(t.MCPTool)
	} else {
		w("")
	}
	if t := ev.Target; t != nil {
		w(t.Command)
		w(t.Path)
		list(t.Paths)
		w(t.URL)
		w(t.Host)
		list(t.Hosts)
		w(t.Query)
	} else {
		w("")
	}
	if ev.Session != nil {
		w(ev.Session.CWD)
	} else {
		w("")
	}
	if ct := ev.Content; ct != nil {
		fpInput(h, ct.ToolInput)
		w(ct.ToolOutput)
		w(ct.FileContent)
	} else {
		w("")
	}
	copy(fp[:], h.Sum(nil))
	return fp
}

// fpInput writes the tool input in canonical form (encoding/json sorts
// object keys). The input was decoded from JSON, so it encodes again; one
// that does not is written as the error, which is equal for equal inputs.
func fpInput(h hash.Hash, in map[string]any) {
	if len(in) == 0 {
		h.Write([]byte{0})
		return
	}
	b, err := json.Marshal(in)
	if err != nil {
		b = []byte("error: " + err.Error())
	}
	h.Write(strconv.AppendInt(nil, int64(len(b)), 10))
	h.Write([]byte{':'})
	h.Write(b)
}
