package engine

import (
	"sort"
	"strconv"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// Coverage (design/BUILD-C.md section C2 item 4, design/DECISIONS.md A1,
// A3, A6).
//
// Per (agent, account) the engine remembers when each surface last
// delivered and which agent processes the process monitor reported. The
// state is:
//
//	blind    a running, root-observed agent process that is hook-free or
//	         persistence-free, or that has been running for BlindAfter with
//	         no hook and no transcript/OTel activity since it started
//	covered  hook records and another surface (transcript or OTel) delivered
//	         within coverageWindow, and the hook did not fall silent while
//	         the other surface kept delivering (hookStaleAfter)
//	partial  one of them delivered, or only the process monitor sees it
//	absent   known (inventory, earlier activity) but nothing delivers
//
// The hook-bypass FINDING needs an independent root-observed surface: the
// process monitor must have seen that agent running for the same account
// while the session made the calls (rootSawSession), at least
// BypassMinUnmatched tool calls must have reached hawkbell on another surface
// without a hook record (or the agent's OTel hook-run counts must exceed
// the hook records received by as many), and Options.Hooked must say hooks
// should be there. OTel hook-run counts count towards the finding only when
// they are the account's own report: posted by a process of the account
// (the receiver looks the sender up, Linux only) or delivered under the
// account by a collector; counts from a sender nobody identified can come
// from any local account that knows the session id, so when only they reach
// the threshold the record is the signal (label otel_evidence). With only
// self-reported surfaces it is a low-severity signal, at most one per
// session. Everything is keyed by the account the
// collector established, so one account's records never count for
// another's.
//
// A process that stopped is remembered for procLinger. The calls of a run
// that lasts a few seconds are counted only after it has ended (the session
// log is read by polling and its records wait HoldFor for their hook
// twins), and by then the monitor no longer sees the process.
//
// The process table only takes agent.process.start and stop records that
// are root-integrity and come from the process monitor or osquery: a
// monitored user can write any Source into a spool record (it is then
// user-integrity), and a forged stop must not remove the root-observed
// process the hook-bypass finding and Fleet's agent_processes table rest
// on, nor a forged start add one. A pipeline that runs unprivileged has no
// root-integrity records, so it keeps no process table (Options.RootSaw
// still applies).
//
// Coverage entries are bounded per account (maxCoveragePerUser; a new entry
// evicts that account's oldest), and with a catalog only its agent ids are
// tracked, so records naming made-up agent ids cannot evict another
// account's coverage.

// Engine-generated rule ids. The 9xx range is reserved for the engine so
// that rule packs never collide with them.
const (
	RuleHookBypass       = "HB-COV-901" // finding: root-observed agent, hooks expected, calls without hook records
	RuleHookBypassSignal = "HB-COV-902" // signal: the same from self-reported surfaces only
)

// Labels on the hook-bypass records.
const (
	LabelHooksState       = "hooks_state"          // Options.Hooked for the agent and account
	LabelSurfaces         = "surfaces"             // surfaces that reported the session
	LabelUnmatchedCalls   = "unmatched_tool_calls" // calls seen without a hook record
	LabelOTelHookMismatch = "otel_hook_mismatch"   // OTel tool-hook firings beyond hook records
	LabelRootObserved     = "root_observed"        // the process monitor saw the agent
	// LabelOTelEvidence, set when otel_hook_mismatch is not 0, says whose
	// report the OTel hook-run counts are: OTelEvidenceOwn when every
	// firing counted was posted by a process of the account (or reached
	// hawkbell under the account), OTelEvidenceUnauthenticated when some
	// came from a sender the receiver could not identify.
	LabelOTelEvidence           = "otel_evidence"
	OTelEvidenceOwn             = "account_process"
	OTelEvidenceUnauthenticated = "unauthenticated_telemetry"
)

type covKey struct{ agent, user string }

type covEntry struct {
	agent, user, userID       string
	lastHook, lastOther, last time.Time
	updated                   time.Time
}

type proc struct {
	ap        state.AgentProcess
	key       covKey
	hookFree  bool
	integrity event.Integrity
	seen      time.Time
	// stopped is when the monitor reported the process gone (zero while
	// it runs) and gone when this pipeline learned that.
	stopped, gone time.Time
}

const (
	// procLinger is how long a stopped agent process is remembered: the
	// hold window and a generous allowance for the polls that deliver the
	// last records of its session.
	procLinger = HoldFor + time.Minute
	// procSlack allows for the precision of a start time read from the
	// operating system.
	procSlack = 2 * time.Second
)

// userKey is how an account is named to Hooked, RootSaw and in Coverage:
// its name when the collector knows it, else its uid/SID.
func userKey(u *event.User) string {
	if u == nil {
		return ""
	}
	if u.Name != "" {
		return u.Name
	}
	return u.ID
}

// covEntry returns the coverage entry of an agent and account, creating
// it; nil when the agent is not one the catalog knows.
func (p *Pipeline) covEntry(agent string, u *event.User, now time.Time) *covEntry {
	k := covKey{agent, userKey(u)}
	e := p.cov[k]
	if e == nil {
		if p.o.Catalog != nil {
			if _, ok := p.o.Catalog.Get(agent); !ok {
				p.ctr.covUnknownAgent++
				return nil
			}
		}
		if p.covPerUser[k.user] >= maxCoveragePerUser {
			p.evictCoverage(k.user, true)
		}
		if len(p.cov) >= maxCoverage {
			p.evictCoverage("", false)
		}
		e = &covEntry{agent: agent, user: k.user}
		p.cov[k] = e
		p.covPerUser[k.user]++
	}
	if u != nil && u.ID != "" {
		e.userID = u.ID
	}
	e.updated = now
	return e
}

// evictCoverage removes the least recently updated entry (of one account
// when sameUser is set).
func (p *Pipeline) evictCoverage(user string, sameUser bool) {
	var oldest covKey
	var at time.Time
	first := true
	for k, e := range p.cov {
		if sameUser && k.user != user {
			continue
		}
		if first || e.updated.Before(at) {
			oldest, at, first = k, e.updated, false
		}
	}
	if first {
		return
	}
	delete(p.cov, oldest)
	if p.covPerUser[oldest.user] <= 1 {
		delete(p.covPerUser, oldest.user)
	} else {
		p.covPerUser[oldest.user]--
	}
}

// observeCoverage records which surface delivered for the agent and
// account of an activity record, duplicates included: a transcript twin of
// a hook record still proves the transcript is delivering.
func (p *Pipeline) observeCoverage(ev *event.Event, s *session, now time.Time) {
	if ev.Agent == nil || ev.Agent.ID == "" {
		return
	}
	switch ev.Type {
	case event.TypeAgentProcessStart:
		p.trackProcess(ev, now, true)
	case event.TypeAgentProcessStop:
		p.trackProcess(ev, now, false)
	}
	e := p.covEntry(ev.Agent.ID, ev.User, now)
	if e == nil {
		return
	}
	switch ev.Source {
	case event.SourceHook:
		e.lastHook = now
		e.last = now
	case event.SourceTranscript, event.SourceOTel:
		e.lastOther = now
		e.last = now
	}
}

func (p *Pipeline) observeInventory(ev *event.Event, now time.Time) {
	a := ev.Asset
	if a == nil || a.CatalogID == "" || a.Owner == "" || a.Change == event.ChangeRemoved {
		return
	}
	if a.Kind != event.AssetAgent {
		return
	}
	p.covEntry(a.CatalogID, &event.User{Name: a.Owner}, now)
}

func procKey(pr *event.Process) string {
	return strconv.Itoa(pr.PID) + "@" + strconv.FormatInt(pr.StartTime.UnixNano(), 10)
}

// trackProcess maintains the set of running agent roots from the process
// monitor's start and stop records.
func (p *Pipeline) trackProcess(ev *event.Event, now time.Time, start bool) {
	if ev.Process == nil || ev.Process.PID <= 0 {
		return
	}
	if ev.Source != event.SourceProcess && ev.Source != event.SourceOsquery {
		return
	}
	if ev.Integrity != event.IntegrityRoot {
		// A user-written record (normalize has set its integrity) never
		// changes what the process monitor saw.
		p.ctr.untrustedProcess++
		return
	}
	k := procKey(ev.Process)
	if !start {
		pr := p.procs[k]
		if pr == nil {
			// The start never arrived (a monitor that began later, a full
			// queue). The stop still says when the process lived.
			pr = p.addProc(k, ev, now)
		}
		if pr.stopped.IsZero() {
			pr.stopped, pr.gone = ev.TS.Time, now
			if pr.stopped.IsZero() {
				pr.stopped = now
			}
		}
		if ev.Session != nil && ev.Session.ID != "" {
			// The monitor names the session at the end, when it has read it.
			pr.ap.SessionID = ev.Session.ID
		}
		return
	}
	p.addProc(k, ev, now)
}

// addProc puts the process of a start or stop record into the table.
func (p *Pipeline) addProc(k string, ev *event.Event, now time.Time) *proc {
	if _, known := p.procs[k]; !known && len(p.procs) >= maxProcs {
		// A stopped process goes before a running one.
		var oldest string
		var at time.Time
		first, stopped := true, false
		for pk, pr := range p.procs {
			st := !pr.stopped.IsZero()
			if first || (st && !stopped) || (st == stopped && pr.seen.Before(at)) {
				oldest, at, first, stopped = pk, pr.seen, false, st
			}
		}
		delete(p.procs, oldest)
	}
	pr := &proc{
		key:       covKey{ev.Agent.ID, userKey(ev.User)},
		integrity: ev.Integrity,
		seen:      now,
		hookFree:  ev.Labels["hook_free"] == "true" || ev.Labels["persistence_free"] == "true",
	}
	pr.ap = state.AgentProcess{
		PID:       ev.Process.PID,
		StartTime: ev.Process.StartTime.Time,
		AgentID:   ev.Agent.ID,
		Exe:       ev.Process.Exe,
		Flags:     append([]string(nil), ev.Process.Flags...),
	}
	if ev.User != nil {
		pr.ap.User, pr.ap.UserID = ev.User.Name, ev.User.ID
	}
	if ev.Session != nil {
		pr.ap.SessionID = ev.Session.ID
	}
	if ev.Container != nil {
		pr.ap.ContainerID = ev.Container.ID
	}
	p.procs[k] = pr
	return pr
}

// pruneProcs forgets processes that stopped procLinger ago.
func (p *Pipeline) pruneProcs(now time.Time) {
	for k, pr := range p.procs {
		if !pr.gone.IsZero() && now.Sub(pr.gone) >= procLinger {
			delete(p.procs, k)
		}
	}
}

// rootSaw reports whether the process monitor sees the agent running for
// the account now: Options.RootSaw when given, else the root-integrity
// process records this pipeline received.
func (p *Pipeline) rootSaw(agent, user string) bool {
	if p.o.RootSaw != nil {
		return p.o.RootSaw(agent, user)
	}
	for _, pr := range p.procs {
		if pr.stopped.IsZero() && pr.key.agent == agent && pr.key.user == user && pr.integrity == event.IntegrityRoot {
			return true
		}
	}
	return false
}

// rootSawSession reports whether the process monitor saw the agent of a
// session running while the session made the calls its hooks did not
// report. A process counts when the monitor read this session's id from
// it, or when it belongs to the same agent and account and its lifetime
// (running or remembered after its stop) overlaps the time of those calls.
// A process of the same agent and account that started only afterwards
// says nothing about the session. When the process records name no process
// of that agent and account at all (a pipeline that runs unprivileged
// keeps none), Options.RootSaw's answer about the present is all there is.
func (p *Pipeline) rootSawSession(s *session) bool {
	agent, user := s.agent.ID, userKey(s.user)
	from, to := s.unmFirst, s.unmLast
	if from.IsZero() {
		// Only the OTel hook-run counts differ: the session as a whole.
		from, to = s.first, s.last
	}
	known := false
	for _, pr := range p.procs {
		if pr.key.agent != agent || pr.key.user != user || pr.integrity != event.IntegrityRoot {
			continue
		}
		known = true
		if pr.ap.SessionID != "" && pr.ap.SessionID == s.sess.ID {
			return true
		}
		begin := pr.ap.StartTime
		if begin.IsZero() {
			begin = pr.seen
		}
		if begin.Add(-procSlack).After(to) {
			continue
		}
		if !pr.stopped.IsZero() && pr.stopped.Add(procSlack).Before(from) {
			continue
		}
		return true
	}
	if known || p.o.RootSaw == nil {
		return false
	}
	return p.o.RootSaw(agent, user)
}

// hooked returns discovery's hook state for the agent and account, or
// "unsupported" when the catalog knows the agent has no hook dialect hawkbell
// speaks, or "" when unknown.
func (p *Pipeline) hooked(agent, user string) string {
	if p.o.Hooked != nil {
		return p.o.Hooked(agent, user)
	}
	if p.o.Catalog != nil {
		if prod, ok := p.o.Catalog.Get(agent); ok && (prod.Hooks == nil || prod.Hooks.Dialect == "") {
			return "unsupported"
		}
	}
	return ""
}

// hooksExpected reports whether hook records should be arriving. Without
// discovery's view, hooks are expected once they have delivered for this
// agent and account before.
func (p *Pipeline) hooksExpected(agent, user string) bool {
	if p.o.Hooked != nil {
		switch p.o.Hooked(agent, user) {
		case "managed", "user", "modified":
			return true
		}
		return false
	}
	if e := p.cov[covKey{agent, user}]; e != nil {
		return !e.lastHook.IsZero()
	}
	return false
}

// coverage builds the per-agent, per-account statement; pmu is held.
func (p *Pipeline) coverage(now time.Time) []event.Coverage {
	type agg struct {
		n        int
		hookFree bool
		since    time.Time
	}
	running := map[covKey]*agg{}
	for _, pr := range p.procs {
		if !pr.stopped.IsZero() {
			continue
		}
		a := running[pr.key]
		if a == nil {
			a = &agg{since: pr.seen}
			running[pr.key] = a
		}
		a.n++
		a.hookFree = a.hookFree || pr.hookFree
		if pr.seen.Before(a.since) {
			a.since = pr.seen
		}
		if p.cov[pr.key] == nil {
			p.covEntry(pr.key.agent, &event.User{Name: pr.key.user, ID: pr.ap.UserID}, pr.seen)
		}
	}
	out := make([]event.Coverage, 0, len(p.cov))
	for k, e := range p.cov {
		c := event.Coverage{AgentID: k.agent, User: k.user, Hooks: p.hooked(k.agent, k.user)}
		r := running[k]
		if r != nil {
			c.Processes = r.n
		}
		isRunning := r != nil || p.rootSaw(k.agent, k.user)
		if !e.lastOther.IsZero() && now.Sub(e.lastOther) <= coverageWindow {
			c.Transcript = "tailing"
		}
		hookOK := !e.lastHook.IsZero() && now.Sub(e.lastHook) <= coverageWindow &&
			!(e.lastOther.Sub(e.lastHook) > hookStaleAfter)
		otherOK := c.Transcript == "tailing"
		switch {
		case isRunning && r != nil && r.hookFree:
			c.State = "blind"
		case isRunning && r != nil && now.Sub(r.since) >= BlindAfter && !e.last.After(r.since):
			c.State = "blind"
		case hookOK && otherOK:
			c.State = "covered"
		case hookOK || otherOK || isRunning:
			c.State = "partial"
		default:
			c.State = "absent"
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AgentID != out[j].AgentID {
			return out[i].AgentID < out[j].AgentID
		}
		return out[i].User < out[j].User
	})
	return out
}

// checkBypass evaluates the hook-bypass logic for every live session.
func (p *Pipeline) checkBypass(now time.Time) {
	keys := make([]string, 0, len(p.sessions))
	for k := range p.sessions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		s := p.sessions[k].Value.(*session)
		if s.bypassFinding || s.agent == nil || userKey(s.user) == "" {
			// A session without an account (OTel no session claimed) has
			// nobody a coverage detection could be about.
			continue
		}
		unmatched := len(s.unmatched)
		mismatch, own := s.otelMismatch(now)
		if max(unmatched, mismatch) < BypassMinUnmatched {
			continue
		}
		user := userKey(s.user)
		if !p.hooksExpected(s.agent.ID, user) {
			continue
		}
		root := p.rootSawSession(s)
		// OTel hook-run counts that no process of the account was seen to
		// post can come from any local account naming the session id: they
		// make a signal, never the finding on the account.
		if root && max(unmatched, own) >= BypassMinUnmatched {
			s.bypassFinding = true
			p.ctr.bypassFindings++
			p.detection(p.bypassRecord(s, now, unmatched, mismatch, own, root, true), s, now)
			continue
		}
		if !s.bypassSignal {
			s.bypassSignal = true
			p.ctr.bypassSignals++
			p.detection(p.bypassRecord(s, now, unmatched, mismatch, own, root, false), s, now)
		}
	}
}

// bypassRecord writes HB-COV-901 (finding) or HB-COV-902. mismatch is the
// OTel hook-run excess, own the part of it the account's own reports make.
func (p *Pipeline) bypassRecord(s *session, now time.Time, unmatched, mismatch, own int, root, finding bool) *event.Event {
	rule, class, sev, conf := RuleHookBypassSignal, event.ClassSignal, event.SevLow, "low"
	title := "Agent tool calls without hook records (self-reported surfaces only)"
	if root {
		title = "Agent tool-hook runs without hook records (reported only by OTel telemetry that is not authenticated)"
	}
	integ := event.IntegrityUser
	if finding {
		rule, class, sev, conf = RuleHookBypass, event.ClassFinding, event.SevHigh, "medium"
		title = "Hook bypass suspected: a root-observed agent made tool calls its hooks did not report"
		integ = p.integrity
	}
	ss := s.sess
	d := &event.Event{
		V:         event.SchemaVersion,
		TS:        event.At(now),
		Kind:      event.KindDetection,
		Type:      event.TypeDetectionFinding,
		Source:    event.SourceSensor,
		Fidelity:  event.FidelityInferred,
		Integrity: integ,
		Host:      s.host,
		User:      s.user,
		Agent:     s.agent,
		Session:   &ss,
		// The coverage facts have no field in the event contract, so they
		// are labels; Detection.Evidence is reserved for matched field
		// values (and the privacy allowlist only passes registered fields).
		Labels: map[string]string{
			LabelHooksState:       p.hooked(s.agent.ID, userKey(s.user)),
			LabelSurfaces:         surfaceList(s),
			LabelUnmatchedCalls:   strconv.Itoa(unmatched),
			LabelOTelHookMismatch: strconv.Itoa(mismatch),
			LabelRootObserved:     strconv.FormatBool(root),
		},
		Detection: &event.Detection{
			RuleID:     rule,
			Title:      title,
			Class:      class,
			Severity:   sev,
			Confidence: conf,
			Maturity:   "experimental",
			Category:   "coverage",
			// T1562.001 Impair Defenses: Disable or Modify Tools.
			Tags:     []string{"attack.t1562.001", "hawkbell.coverage"},
			EventIDs: append([]string(nil), s.unmatchedIDs...),
			Count:    1,
			Remedy:   "Run `hawkbell hooks status` for this user and agent; check for a higher-precedence managed settings source, a removed or edited hook entry, or an agent started in a hook-free mode.",
		},
	}
	if mismatch > 0 {
		d.Labels[LabelOTelEvidence] = OTelEvidenceOwn
		if own < mismatch {
			d.Labels[LabelOTelEvidence] = OTelEvidenceUnauthenticated
		}
	}
	if len(d.Detection.EventIDs) > 16 {
		d.Detection.EventIDs = d.Detection.EventIDs[:16]
	}
	host, user, agent, sid := idParts(d)
	d.Dedupe = event.DedupeKey("detection", rule, host, user, agent, sid)
	d.ID = event.StableID(now, "hawkbell/coverage", rule, d.Dedupe)
	d.Detection.DedupKey = event.DedupeKey(rule, s.key)
	p.stamp(d)
	return d
}

func surfaceList(s *session) string {
	var l []string
	for _, src := range []event.Source{event.SourceHook, event.SourceTranscript, event.SourceOTel, event.SourceProcess, event.SourceOsquery} {
		if s.surfaces[src] {
			l = append(l, string(src))
		}
	}
	out := ""
	for i, x := range l {
		if i > 0 {
			out += ","
		}
		out += x
	}
	return out
}

// stateProcesses is the agent_processes table content, with the account
// pseudonymized exactly as the privacy stage pseudonymizes it in records
// and the executable path as a shipped record shows process.exe (the
// account's home as "~", no account name with pseudonyms): the table is
// read by osquery and must not show more than the outbox does.
func (p *Pipeline) stateProcesses() []state.AgentProcess {
	out := make([]state.AgentProcess, 0, len(p.procs))
	for _, pr := range p.procs {
		if !pr.stopped.IsZero() {
			continue
		}
		ap := pr.ap
		ap.Flags = append([]string(nil), pr.ap.Flags...)
		ap.Exe = p.pol.HomePath(ap.Exe, ap.User, p.o.Host.OS)
		ap.User, ap.UserID = p.pseudoUser(ap.User, ap.UserID)
		out = append(out, ap)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PID != out[j].PID {
			return out[i].PID < out[j].PID
		}
		return out[i].StartTime.Before(out[j].StartTime)
	})
	return out
}

// pseudoUser mirrors privacy's identity pass: with pseudonyms on, the name
// (or, without a name, the id) becomes the keyed pseudonym, and without a
// key the account is removed.
func (p *Pipeline) pseudoUser(name, id string) (string, string) {
	if !p.pol.PseudonymizeUsers {
		return name, id
	}
	if name != "" {
		ps := p.pol.Pseudonym(name)
		return ps, ps
	}
	return "", p.pol.Pseudonym(id)
}
