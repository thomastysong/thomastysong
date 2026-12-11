package engine

import (
	"sort"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/features"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

// processSafe is process behind a recover: one hostile or malformed record
// must never take the daemon down.
func (p *Pipeline) processSafe(ev *event.Event, now time.Time) {
	defer func() {
		if r := recover(); r != nil {
			p.ctr.panics++
			p.ctr.errors++
		}
	}()
	p.process(ev, now)
}

// process runs one arriving record through the pipeline; pmu is held.
func (p *Pipeline) process(ev *event.Event, now time.Time) {
	if ev == nil {
		return
	}
	p.ctr.processed++
	p.clipFields(ev)
	if p.mode != ModeDetect {
		// Only the pipeline says that it bounded a record's time
		// (normalize); a re-evaluation keeps what its input was written
		// with.
		delete(ev.Labels, LabelClaimedTS)
	}
	// Surface health counts arrivals, whatever becomes of the record.
	p.observeSurface(ev, now)
	p.processAs(ev, now, attrOwn)
	p.adoptPending(now)
}

// processAsSafe is processAs behind a recover, for records processed after
// a wait (attribution).
func (p *Pipeline) processAsSafe(ev *event.Event, now time.Time, how attribution) {
	defer func() {
		if r := recover(); r != nil {
			p.ctr.panics++
			p.ctr.errors++
		}
	}()
	p.processAs(ev, now, how)
}

// processAs processes a record whose account came from how.
func (p *Pipeline) processAs(ev *event.Event, now time.Time, how attribution) {
	// 0. A record without an account (OTel) takes the account of the one
	// live session it belongs to, or waits for it (attribution.go).
	if how == attrOwn && needsAccount(ev) {
		var ok bool
		if how, ok = p.attribute(ev, now, false); !ok {
			return
		}
	}
	// 1. Exclusions first, before any content is looked at. An excluded
	// session stays excluded even for its later records that lack the
	// identity fields the exclusion matched on.
	skey := ""
	if ev.Session != nil && ev.Session.ID != "" {
		skey = rules.SessionKey(ev)
	}
	if skey != "" {
		rules, ok := p.excluded[skey]
		if !ok && p.exclMem.has(domExcludedSession, skey, now) {
			// Excluded before the daemon restarted (excluded.go).
			ok = true
			if len(p.excluded) >= maxExcluded {
				clear(p.excluded)
			}
			p.excluded[skey] = nil
			p.excludeAttr(p.attrKeyOf(ev), uidOf(ev.User))
		}
		if ok {
			p.ctr.excluded++
			p.rememberExcluded(skey, p.attrKeyOf(ev), uidOf(ev.User), rules, now)
			return
		}
	}
	if p.pol.Excluded(ev) {
		p.ctr.excluded++
		// The record is dropped on what it says of itself. Its session is
		// excluded with it, unless the record only borrowed the account
		// from the session it names (attribution.go): anyone on the host
		// can post such a record, and one naming an excluded repository
		// would switch off what the sensor sees of another account.
		if skey != "" && (how != attrSession || p.provenCall(ev, now)) {
			if len(p.excluded) >= maxExcluded {
				clear(p.excluded)
			}
			rules := p.matchedRules(ev)
			p.excluded[skey] = rules
			p.excludeAttr(p.attrKeyOf(ev), uidOf(ev.User))
			p.dropSession(skey)
			p.rememberExcluded(skey, p.attrKeyOf(ev), uidOf(ev.User), rules, now)
		}
		return
	}
	// The hook excluded the session and noted it; the telemetry of the
	// session says nothing an exclusion could match (exclnote.go).
	if p.notedExcluded(p.o.ExclusionNoted, ev) {
		p.ctr.excluded++
		return
	}
	// 2. Identity.
	p.normalize(ev, now)

	switch ev.Kind {
	case event.KindActivity:
		p.activity(ev, skey, now, how)
	case event.KindInventory:
		p.inventory(ev, now)
	case event.KindDetection:
		// Detections from another sensor (adapter). They are not ours to
		// re-evaluate; they are routed, filtered by class and summarised.
		p.foreignDetection(ev, now)
	default:
		// posture, health, summary records from collectors and scans.
		p.emit(ev, now, true)
	}
}

// provenCall reports whether ev, an OTel record that took its account from
// the session it names, carries the tool-call id of a record that one of
// the account's own surfaces delivered (proves). Only its identity fields
// are derived for the answer; its content is not looked at.
func (p *Pipeline) provenCall(ev *event.Event, now time.Time) bool {
	if !toolRecord(ev) || !hasNaturalKey(ev) {
		return false
	}
	p.normalize(ev, now)
	ent := p.corr.entries[ev.Dedupe]
	return ent != nil && proves(ent, ev)
}

// userKind are the surfaces the monitored user can write: they are
// user-integrity whatever the process that read them (design/DECISIONS.md
// A6, A28).
func userSurface(s event.Source) bool {
	switch s {
	case event.SourceHook, event.SourceTranscript, event.SourceOTel, event.SourceAdapter:
		return true
	}
	return false
}

// knownSource reports a Source of the closed vocabulary.
func knownSource(s event.Source) bool {
	switch s {
	case event.SourceHook, event.SourceTranscript, event.SourceProcess, event.SourceScan,
		event.SourceOTel, event.SourceOsquery, event.SourceAdapter, event.SourceSensor:
		return true
	}
	return false
}

// knownToolKind reports a ToolKind of the closed vocabulary.
func knownToolKind(k event.ToolKind) bool {
	switch k {
	case event.ToolShell, event.ToolFileRead, event.ToolFileWrite, event.ToolFileEdit, event.ToolFileList,
		event.ToolWebFetch, event.ToolWebSearch, event.ToolMCP, event.ToolSubagent, event.ToolBrowser, event.ToolOther:
		return true
	}
	return false
}

// normalize sets V, kind, ts, host, integrity, Dedupe and ID, bounds ts,
// and clears what only the pipeline may set.
func (p *Pipeline) normalize(ev *event.Event, now time.Time) {
	if ev.V == 0 {
		ev.V = event.SchemaVersion
	}
	switch ev.Kind {
	case event.KindActivity, event.KindInventory, event.KindPosture, event.KindDetection, event.KindHealth, event.KindSummary:
	default:
		// Closed vocabulary: anything else is treated as activity, which
		// is also what the privacy stage does with unknown kinds.
		ev.Kind = event.KindActivity
	}
	// Emitted is the time this pipeline writes the record (SIEM rules
	// schedule on it) and Sources the surfaces this pipeline correlated; a
	// value a (user-writable) source carries would move the record out of
	// detection windows or claim corroboration that never happened. Detect
	// mode re-evaluates records an earlier pipeline correlated, so it keeps
	// their Sources.
	ev.Emitted = event.Time{}
	if p.mode != ModeDetect {
		ev.Sources = nil
	}
	// Tool.Kind keys per-session counters and the summary: an unknown kind
	// from a user-written record becomes "other" instead of a new key.
	if ev.Tool != nil && ev.Tool.Kind != "" && !knownToolKind(ev.Tool.Kind) {
		ev.Tool.Kind = event.ToolOther
		p.ctr.unknownVocab++
	}
	// ts is bounded by this clock. No source can have observed a time
	// ahead of it or before 1970, and a source the monitored user writes
	// could claim one to put a finding outside every search scheduled on
	// coalesce(emitted, ts); Fluent Bit's inputs also cannot pack a time
	// outside 1970..2106 and would drop the line. The record is written
	// with the time it arrived and keeps what it claimed in a label
	// (process removes one a record brings). LateAfter is the allowance
	// for clocks that differ.
	switch {
	case ev.TS.IsZero():
		ev.TS = event.At(now)
	case ev.TS.Time.After(now.Add(LateAfter)) || ev.TS.Time.Before(time.Unix(0, 0)):
		if ev.Labels == nil {
			ev.Labels = map[string]string{}
		}
		ev.Labels[LabelClaimedTS] = ev.TS.Time.UTC().Format(event.TimeLayout)
		ev.TS = event.At(now)
		p.ctr.tsClamped++
	}
	if p.forceHost {
		h := p.o.Host
		ev.Host = &h
	}
	if userSurface(ev.Source) {
		ev.Integrity = event.IntegrityUser
	}
	if ev.Integrity == "" {
		ev.Integrity = p.integrity
	}
	if p.integrity == event.IntegrityUser && ev.Integrity == event.IntegrityRoot {
		// An unprivileged process cannot vouch for anything.
		ev.Integrity = event.IntegrityUser
	}
	if ev.Integrity != event.IntegrityRoot && ev.Integrity != event.IntegrityUser {
		ev.Integrity = event.IntegrityUser
	}

	host, user, agent, sess := idParts(ev)
	if ev.Kind == event.KindActivity {
		if nat := p.naturalKey(ev); nat != "" {
			// Every surface gets the same Dedupe for the same action. It is
			// recomputed even when the source set one, because the host was
			// just forced and a hook running unprivileged may have used a
			// different host id. The user id is part of it so one account
			// can never collapse another's record downstream. A key derived
			// from content (the prompt text) is an HMAC under the identity
			// key, because every other part is in the shipped record.
			ev.Dedupe = event.DedupeKey(host, user, agent, sess, nat, ev.Type)
		}
	}
	if ev.Dedupe == "" {
		if ev.ID == "" {
			// A source id is kept as it is (it is the source's join key);
			// one derived here from content is keyed (contentKey).
			ev.ID = event.StableID(ev.TS.Time, "hawkbell/engine", string(ev.Source), ev.Type, p.contentKey(ev))
		}
		ev.Dedupe = event.DedupeKey(host, user, agent, sess, "id:"+ev.ID, ev.Type)
	}
	if ev.ID == "" {
		ev.ID = event.StableID(ev.TS.Time, "hawkbell/engine", string(ev.Source), ev.Dedupe)
	}
}

func idParts(ev *event.Event) (host, user, agent, sess string) {
	if ev.Host != nil {
		host = ev.Host.ID
	}
	if ev.User != nil {
		user = ev.User.ID
	}
	if ev.Agent != nil {
		agent = ev.Agent.ID
	}
	if ev.Session != nil {
		sess = ev.Session.ID
	}
	return
}

// activity handles one activity record.
func (p *Pipeline) activity(ev *event.Event, skey string, now time.Time, how attribution) {
	var s *session
	if skey != "" {
		s = p.sessionFor(ev, skey, now)
	}
	if s != nil && ev.Type == event.TypePromptSubmit {
		p.promptDedupe(ev, s)
	}
	if how != attrSession {
		// An OTel record that took its account from the session it names
		// has shown nothing about that account: anyone on the host can
		// post one. It is noted only when the correlator finds the call id
		// of one of the account's own records on it (proves).
		p.noteSurface(ev, s, now)
	}
	if hookEvent, runs, ok := hookRun(ev); ok && s != nil {
		// A record that borrowed the account from the session it names is
		// the account's own report only when the receiver saw one of the
		// account's processes post it.
		s.noteOTelHookRun(hookEvent, runs, now, how != attrSession || peerIsOwner(ev, s))
	}
	if ev.Source == event.SourceHook && s != nil && toolRecord(ev) {
		// Only tool hooks are compared with OTel hook-run counts.
		s.hookToolRecord(ev.Type)
	}
	switch p.corr.decide(p, ev, s, now, how) {
	case corrHeld, corrDuplicate:
		return
	}
	if how == attrSession {
		// Not folded into a twin: on its own it is not that account's.
		p.withoutAccount(ev, now)
		return
	}
	p.evaluate(ev, s, now)
	if s != nil {
		p.maybeFinal(s, now)
	}
}

// noteSurface records that the surface of ev delivered: for the coverage of
// its agent and account, and for its session, which it also keeps from
// going idle.
func (p *Pipeline) noteSurface(ev *event.Event, s *session, now time.Time) {
	p.observeCoverage(ev, s, now)
	if s != nil {
		// Source is a free string in a user-written record: only the
		// closed vocabulary becomes a key of the session's surfaces.
		if knownSource(ev.Source) {
			s.surfaces[ev.Source] = true
		}
		s.lastWall = now
	}
}

// evaluate computes features, runs the rules and writes the activity record
// and any detections; pmu is held.
func (p *Pipeline) evaluate(ev *event.Event, s *session, now time.Time) {
	res := p.detect(ev, now)
	if s != nil {
		s.add(ev)
	}
	if ev.Kind == event.KindActivity {
		p.emitActivity(ev, s, now)
	}
	for _, d := range res.Detections {
		claimedTS(ev, d)
		p.ruleDetection(d, s, now)
	}
	if s != nil {
		p.pushContext(s, ev)
		if ev.Type == event.TypeSessionEnd {
			s.ended = true
			// Records of the session still waiting for their hook twin
			// belong in its final summary: it is written when the last of
			// them has been processed, and not before HoldFor after the
			// end (maybeFinal).
			s.finalDue = true
			if s.endAt.IsZero() {
				s.endAt = now
			}
		}
	}
}

// detect computes the features of a record and runs the rules on it.
func (p *Pipeline) detect(ev *event.Event, now time.Time) rules.Result {
	uid, name := "", ""
	if ev.User != nil {
		uid, name = ev.User.ID, ev.User.Name
	}
	ctx := features.Context{Home: p.homes.home(uid, name, now)}
	if ev.Host != nil {
		ctx.OS = ev.Host.OS
	}
	// Compute is idempotent: the rules engine's own call becomes a no-op,
	// so features see this account's home rather than one engine-wide home.
	features.Compute(ev, ctx)
	p.firstSeen(ev)
	res := p.eng.Eval(ev)
	if res.Timeout {
		p.incomplete(ev, now)
	}
	if flow, _ := ev.Feat["session.secret_flow"].(bool); flow {
		// This record carries a credential value read earlier in the
		// session, in some encoding (base64, hex, URL) the redactor cannot
		// recognise on its own. Detection is done; nothing written from it
		// (record, detections, context, summary) may carry the value.
		p.ctr.flowScrubbed++
		scrubFlow(ev)
		for _, d := range res.Detections {
			scrubFlow(d)
		}
	}
	return res
}

// incomplete counts a record for which the deadline ended the evaluation
// before every rule was evaluated, and writes a health.error that names
// it. Outside the standard and full profiles the activity record stays on
// the host, so without this record "nothing found" and "not every rule was
// asked" would look the same to whoever reads the outbox. It is
// content-free: the record's id and whose record it was.
func (p *Pipeline) incomplete(ev *event.Event, now time.Time) {
	p.ctr.ruleTimeouts++
	h := &event.Event{
		V:         event.SchemaVersion,
		TS:        event.At(now),
		Kind:      event.KindHealth,
		Type:      event.TypeHealthError,
		Source:    event.SourceSensor,
		Fidelity:  event.FidelityObserved,
		Integrity: p.integrity,
		Host:      ev.Host,
		User:      ev.User,
		Agent:     ev.Agent,
		Health: &event.Health{
			SensorVersion: p.o.SensorVersion,
			Mode:          p.mode,
			Reason:        ReasonRulesIncomplete,
			Detail:        "the per-record deadline ended the evaluation of one record before every rule was evaluated",
		},
		Labels: map[string]string{LabelIncompleteEvent: ev.ID},
	}
	if ev.Session != nil && ev.Session.ID != "" {
		h.Session = &event.Session{ID: ev.Session.ID}
	}
	p.emit(h, now, false)
}

// scanTwin runs the rules on the session log's record of a subagent start
// whose hook record was processed before it. The two are one action and
// one record, but only the log's copy holds the instruction the subagent
// was given: it is evaluated here, and its detections are written, without
// a second activity record or a second count.
func (p *Pipeline) scanTwin(ev *event.Event, s *session, now time.Time) {
	if ev.Type != event.TypeSubagentStart || ev.Source != event.SourceTranscript ||
		ev.Content == nil || ev.Content.PromptText == "" {
		return
	}
	p.ctr.twinScanned++
	for _, d := range p.detect(ev, now).Detections {
		claimedTS(ev, d)
		p.ruleDetection(d, s, now)
	}
}

// maybeFinal writes the final summary of an ended session once none of its
// records is held and HoldFor has passed since the session ended. The wait
// is the correlation hold window: the other surfaces' copies of the
// session's last records (the transcript tailer polls, OTel batches) arrive
// within it, after the SessionEnd hook record that ends the session, and
// the summary's surfaces and coverage must include them. In the real-agent
// run the transcript delivered 0.2 s after SessionEnd, and a summary
// written at once said surfaces [hook], coverage partial, while the
// coverage table said covered. Tick writes it when the window has passed
// (sweepSessions); Close writes it at once.
func (p *Pipeline) maybeFinal(s *session, now time.Time) {
	if !s.finalDue || s.heldN > 0 || now.Sub(s.endAt) < HoldFor {
		return
	}
	s.finalDue = false
	p.summary(s, now, true, "session_end")
}

// emitActivity writes an activity record unless a token bucket is empty
// (limits.go): detection has already run on it either way, so the limit
// only bounds volume, never what is detected.
func (p *Pipeline) emitActivity(ev *event.Event, s *session, now time.Time) {
	at := now
	if p.mode == ModeDetect || p.mode == ModeScan {
		// Replays run at disk speed; their rate is the recorded one.
		at = ev.TS.Time
	}
	if !p.allowActivity(ev, s, at) {
		if s != nil {
			s.suppressed++
		}
		p.ctr.activitySuppressed++
		return
	}
	if out, ok := p.emit(ev, now, false); ok {
		p.corr.noteWritten(ev, out)
	}
}

// inventory evaluates inventory rules (they yield posture failures) and
// routes the asset. An asset a differential scan returned only for its
// rules (Asset.PostureOnly) gets its posture failures written and no
// inventory record.
func (p *Pipeline) inventory(ev *event.Event, now time.Time) {
	p.observeInventory(ev, now)
	features.Compute(ev, features.Context{})
	p.firstSeenAsset(ev)
	res := p.eng.Eval(ev)
	if res.Timeout {
		p.incomplete(ev, now)
	}
	if ev.Asset == nil || !ev.Asset.PostureOnly {
		p.emit(ev, now, true)
	}
	for _, d := range res.Detections {
		claimedTS(ev, d)
		p.ruleDetection(d, nil, now)
	}
}

// claimedTS carries the time a record claimed (normalize) onto a detection
// it raised: outside the standard and full profiles the activity record
// stays on the host, and the finding is all an analyst sees of it.
func claimedTS(ev, d *event.Event) {
	c := ev.Labels[LabelClaimedTS]
	if c == "" || d == nil {
		return
	}
	if d.Labels == nil {
		d.Labels = map[string]string{}
	}
	d.Labels[LabelClaimedTS] = c
}

// stamp labels a finding with the content that produced it, so a rule
// that searches content is attributable: the pack and its version and the
// rules hash come from the rules engine; the set version and the bundle
// version are added here.
func (p *Pipeline) stamp(d *event.Event) {
	if d.Labels == nil {
		d.Labels = map[string]string{}
	}
	if p.rulesVer != "" {
		d.Labels[LabelRulesVersion] = p.rulesVer
	}
	if p.bundleVer != "" {
		d.Labels[LabelBundleVersion] = p.bundleVer
	}
	if _, ok := d.Labels["rules_hash"]; !ok && len(p.rulesHash) >= 12 {
		d.Labels["rules_hash"] = p.rulesHash[:12]
	}
}

// Label keys stamped on findings and heartbeats; they match the names the
// state package reads from heartbeats.
const (
	LabelRulesVersion  = "rules_version"
	LabelBundleVersion = "bundle_version"
)

// LabelClaimedTS is on a record whose source dated it ahead of this clock
// or before 1970, and on the detections it raised: the time the source
// claimed, while ts is the time the record reached the pipeline
// (normalize).
const LabelClaimedTS = "ts_claimed"

// ReasonRulesIncomplete is the health.reason of the record written when the
// rules were not all evaluated for a record (the per-record deadline ended
// the evaluation), and LabelIncompleteEvent the label that holds the id of
// that record.
const (
	ReasonRulesIncomplete = "rules.eval_incomplete"
	LabelIncompleteEvent  = "event_id"
)

// ruleDetection handles one record from rules.Result.Detections.
func (p *Pipeline) ruleDetection(d *event.Event, s *session, now time.Time) {
	if d == nil {
		return
	}
	p.stamp(d)
	if d.Kind == event.KindPosture {
		p.emit(d, now, true)
		return
	}
	if d.Detection == nil {
		return
	}
	// Evidence is rebuilt through the privacy allowlist from the record's
	// own fields, Content and Feat: prompt text and tool output can never
	// be evidence outside the full profile, whatever the rule asked for.
	if len(d.Detection.Evidence) > 0 {
		keys := make([]string, 0, len(d.Detection.Evidence))
		for k := range d.Detection.Evidence {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		d.Detection.Evidence = p.pol.Evidence(d, keys)
	}
	p.detection(d, s, now)
}

// foreignDetection routes a detection another sensor produced.
func (p *Pipeline) foreignDetection(d *event.Event, now time.Time) {
	var s *session
	if d.Session != nil && d.Session.ID != "" {
		if el, ok := p.sessions[rules.SessionKey(d)]; ok {
			s = el.Value.(*session)
		}
	}
	if d.Detection == nil {
		// A detection-kind record without a detection is not something any
		// collector produces: keep it local, never ship it as a finding.
		p.ctr.malformed++
		return
	}
	p.detection(d, s, now)
}

// detection applies the class floor and writes a finding with its context.
func (p *Pipeline) detection(d *event.Event, s *session, now time.Time) {
	if s != nil {
		s.addDetection(d.Detection)
	}
	if event.ClassRank(d.Detection.Class) < p.minRank {
		// Signals still count into the session summary (above).
		p.ctr.belowMinClass++
		return
	}
	if _, ok := p.emit(d, now, true); !ok {
		return
	}
	p.ctr.detections++
	if s == nil || p.contextN == 0 || event.ClassRank(d.Detection.Class) < event.ClassRank(event.ClassFinding) {
		return
	}
	for _, c := range p.pol.ContextFor(d.ID, s.ring, p.contextN) {
		if c == nil {
			continue
		}
		p.ctr.contextRecords++
		p.write(c, true, now)
	}
}
