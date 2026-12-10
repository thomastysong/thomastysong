package engine

import (
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/otelrecv"
)

// Account attribution for records that arrive without one (OTel).
//
// The OTel receiver listens on loopback and its records have no User: any
// local process can post one, naming any session. Sessions, Dedupe and
// coverage are keyed by the account, so an account-less OTel record of a
// call the hook already reported would never meet its twin: it would become
// a second activity record in a second, account-less session, and the OTel
// hook-run counts would never be compared with that account's hook records.
//
// The engine therefore attributes such a record to the one live session,
// with an account, that has the same host, agent and session id:
//
//   - exactly one: the record takes that session's account, but only as a
//     correlation key. Any local user can post OTel, so an attributed
//     record only corroborates and is compared: it folds into its twin
//     (same Dedupe) and feeds the hook-run comparison. A record that does
//     not fold (no twin within HoldFor, or nothing to fold into) is
//     processed without an account, like a record no session claimed, so
//     its content, and any rule finding from it, is never put on an
//     account it cannot prove; for the same reason it never counts as a
//     tool call the hook missed (the input of the hook-bypass finding).
//     Naming a session proves nothing either (a session id can show in
//     the arguments of the agent's process, which other accounts can
//     read), so the record leaves no mark on the account's session or
//     coverage (its surface, the last activity, the coverage clock) and
//     takes no place in the account's correlation state unless it carries
//     the tool-call id of a call that the account's own hook or
//     session-log record reported: that id is known to the agent and to
//     whoever can read the account's records. The same proof decides
//     whether a record that matches an exclusion (it names an excluded
//     repository) excludes the account's session, or is only dropped
//     itself.
//   - several (two accounts claim the same session id, which only a forgery
//     produces): the record is dropped and counted.
//   - none yet: the record waits up to HoldFor (OTel batches usually arrive
//     after the hook record, but not always); a session created for the
//     key in the meantime adopts it. After the wait it is processed without
//     an account, so an agent that only OTel reports on keeps its coverage.
//     Such records never wait again for a hook twin (a hook record always
//     has an account and could never match).
//   - an excluded session has the key: the record is excluded too.
//
// Where the receiver could establish which account's process posted a
// record (otelrecv.Peer: Linux; never on macOS or Windows), that account
// must be the one of the session the record names. A record whose known
// sender is another account (another user, root, a collector forwarding
// from another account) is never attributed: it is counted
// (correlate.otel_peer_mismatch) and processed without an account, like a
// record no session claimed. A known sender equal to the session's account
// makes the record's hook-run counts the account's own report; from an
// unknown sender they are compared all the same, but can only raise the
// hook-bypass signal, never the finding (coverage.go).

// attribution says where an activity record's account came from.
type attribution uint8

const (
	attrOwn     attribution = iota // the collector established it (or there is none to find)
	attrSession                    // OTel record given the account of the one live session with its id
	attrNone                       // OTel record no account's session claimed within HoldFor
)

// pendingRec is an OTel record waiting for its account.
type pendingRec struct {
	ev   *event.Event
	key  string
	at   time.Time
	size int // heldSize, counted in the pipeline's pendingBytes
}

// needsAccount reports whether ev is an OTel record without an account that
// names a session it could be attributed to.
func needsAccount(ev *event.Event) bool {
	if ev.Source != event.SourceOTel {
		return false
	}
	if ev.User != nil && (ev.User.ID != "" || ev.User.Name != "") {
		return false
	}
	return ev.Session != nil && ev.Session.ID != "" && ev.Agent != nil && ev.Agent.ID != ""
}

func attrKey(host, agent, sid string) string {
	return host + "\x00" + agent + "\x00" + sid
}

// attrKeyOf is the attribution key of an incoming record: the host it will
// carry after normalize (the forced host when there is one).
func (p *Pipeline) attrKeyOf(ev *event.Event) string {
	host := ""
	if p.forceHost {
		host = p.o.Host.ID
	} else if ev.Host != nil {
		host = ev.Host.ID
	}
	agent, sid := "", ""
	if ev.Agent != nil {
		agent = ev.Agent.ID
	}
	if ev.Session != nil {
		sid = ev.Session.ID
	}
	if agent == "" || sid == "" {
		return ""
	}
	return attrKey(host, agent, sid)
}

// indexSession makes a new session with an account findable for
// attribution, and schedules the adoption of records waiting for it.
func (p *Pipeline) indexSession(s *session) {
	if s.user == nil || userKey(s.user) == "" || s.agent == nil || s.agent.ID == "" || s.sess.ID == "" {
		return
	}
	host := ""
	if s.host != nil {
		host = s.host.ID
	}
	s.attrKey = attrKey(host, s.agent.ID, s.sess.ID)
	set := p.attrIdx[s.attrKey]
	if set == nil {
		set = map[string]struct{}{}
		p.attrIdx[s.attrKey] = set
	}
	set[s.key] = struct{}{}
	if p.pendingKeys[s.attrKey] > 0 {
		p.adopt = append(p.adopt, s.attrKey)
	}
}

func (p *Pipeline) unindexSession(s *session) {
	if s.attrKey == "" {
		return
	}
	if set := p.attrIdx[s.attrKey]; set != nil {
		delete(set, s.key)
		if len(set) == 0 {
			delete(p.attrIdx, s.attrKey)
		}
	}
}

// excludeAttr remembers that the session behind key is excluded, so OTel
// records of it are excluded too (they carry nothing an exclusion could
// match on). uid is the account of the excluded record.
func (p *Pipeline) excludeAttr(key, uid string) {
	if key == "" {
		return
	}
	if len(p.attrExcl) >= maxExcluded {
		clear(p.attrExcl)
	}
	p.attrExcl[key] = uid
}

// telemetryExcluded reports whether the OTel record ev, matched to a
// session by k, belongs to an excluded session. The key has no account: a
// record of any account naming the session id excluded it. So when the
// receiver established who posted ev (otelrecv.Peer), and that is not the
// account whose record excluded the key, the record is not dropped when it
// belongs to a live session of its sender that is not excluded: another
// account cannot switch off a session's telemetry by naming its id from an
// excluded directory. A record whose sender is unknown (the receiver
// establishes it only on Linux) or a third account (a collector
// forwarding) is dropped as before: it could be the excluded session's
// own.
func (p *Pipeline) telemetryExcluded(ev *event.Event, k string, now time.Time) bool {
	by, inMem := p.attrExcl[k]
	if !inMem && !p.exclMem.has(domExcludedAttr, k, now) {
		return false
	}
	uid, known := otelrecv.Peer(ev)
	if !known {
		return true
	}
	if inMem && by == uid || p.exclMem.hasTag(domExcludedAttr, k, p.exclMem.byTag(k, uid), now) {
		return true
	}
	for sk := range p.attrIdx[k] {
		el, live := p.sessions[sk]
		if !live {
			continue
		}
		s := el.Value.(*session)
		if s.user == nil || s.user.ID != uid {
			continue
		}
		if _, ex := p.excluded[sk]; !ex && !p.exclMem.has(domExcludedSession, sk, now) {
			return false
		}
	}
	return true
}

// attribute tries to give ev an account. ok reports whether ev should be
// processed now (with how); otherwise it was queued, excluded or dropped,
// and counted. final is set after the wait: no candidate then means "no
// account".
func (p *Pipeline) attribute(ev *event.Event, now time.Time, final bool) (how attribution, ok bool) {
	k := p.attrKeyOf(ev)
	if p.telemetryExcluded(ev, k, now) {
		p.ctr.excluded++
		return attrOwn, false
	}
	set := p.attrIdx[k]
	if len(set) > 1 {
		p.ctr.otelAmbiguous++
		return attrOwn, false
	}
	for sk := range set {
		if el, live := p.sessions[sk]; live {
			s := el.Value.(*session)
			if uid, known := otelrecv.Peer(ev); known && s.user.ID != "" && uid != s.user.ID {
				// The kernel says another account's process posted it: a
				// forgery, or a collector forwarding from another account.
				// Either way it proves nothing about this account.
				p.ctr.otelPeerMismatch++
				return attrNone, true
			}
			u := *s.user
			ev.User = &u
			p.ctr.otelAttributed++
			return attrSession, true
		}
	}
	if final {
		p.ctr.otelUnattributed++
		return attrNone, true
	}
	p.pend(ev, k, now)
	return attrOwn, false
}

func (p *Pipeline) pend(ev *event.Event, key string, now time.Time) {
	r := &pendingRec{ev: ev, key: key, at: now, size: heldSize(ev)}
	p.pending = append(p.pending, r)
	p.pendingKeys[key]++
	p.pendingBytes += r.size
	p.ctr.otelPending++
	// Bounded in number and in what the records hold together (any local
	// account can post telemetry): the oldest waits no longer.
	for len(p.pending) > maxHeld || p.pendingBytes > maxHeldBytes && len(p.pending) > 1 {
		r := p.pending[0]
		p.pending[0] = nil
		p.pending = p.pending[1:]
		p.unpend(r)
		p.ctr.heldOverflow++
		p.resolvePending(r, now, true)
	}
}

func (p *Pipeline) unpend(r *pendingRec) {
	p.pendingBytes -= r.size
	if p.pendingKeys[r.key] <= 1 {
		delete(p.pendingKeys, r.key)
	} else {
		p.pendingKeys[r.key]--
	}
}

// resolvePending attributes a waiting record again and processes it.
func (p *Pipeline) resolvePending(r *pendingRec, now time.Time, final bool) {
	if p.overrun(r.ev) {
		p.ctr.overrunDropped++
		return
	}
	how, ok := p.attribute(r.ev, now, final)
	if ok {
		p.processAsSafe(r.ev, now, how)
	}
}

// adoptPending processes the records that were waiting for a session that
// has just been created. It runs after the record that created the session,
// so that record is processed first, as it arrived first.
func (p *Pipeline) adoptPending(now time.Time) {
	for len(p.adopt) > 0 {
		k := p.adopt[0]
		p.adopt = p.adopt[1:]
		if p.pendingKeys[k] == 0 {
			continue
		}
		var take []*pendingRec
		keep := p.pending[:0:0]
		for _, r := range p.pending {
			if r.key == k {
				take = append(take, r)
				p.unpend(r)
			} else {
				keep = append(keep, r)
			}
		}
		p.pending = keep
		for _, r := range take {
			p.resolvePending(r, now, false)
		}
	}
}

// peerIsOwner reports whether the receiver established that ev was posted
// by a process of s's account (otelrecv.Peer). Only then is what an OTel
// record says about s's hooks the account's own report.
func peerIsOwner(ev *event.Event, s *session) bool {
	uid, known := otelrecv.Peer(ev)
	return known && s != nil && s.user != nil && s.user.ID != "" && uid == s.user.ID
}

// withoutAccount processes an attributed OTel record that did not fold into
// a twin as a record without an account.
func (p *Pipeline) withoutAccount(ev *event.Event, now time.Time) {
	ev.User = nil
	ev.Dedupe = "" // derived again, without the account
	p.ctr.otelUnmatched++
	p.processAsSafe(ev, now, attrNone)
}

// releasePending ends the wait of records older than HoldFor (all of them
// when closing).
func (p *Pipeline) releasePending(now time.Time, all bool) {
	i := 0
	for ; i < len(p.pending); i++ {
		if !all && now.Sub(p.pending[i].at) < HoldFor {
			break
		}
	}
	if i == 0 {
		return
	}
	due := p.pending[:i]
	p.pending = append([]*pendingRec(nil), p.pending[i:]...)
	for _, r := range due {
		p.unpend(r)
	}
	for _, r := range due {
		p.resolvePending(r, now, true)
	}
}

// uidOf is the account id of u (the uid the OTel receiver establishes for
// a sender is compared with it), "" when unknown.
func uidOf(u *event.User) string {
	if u == nil {
		return ""
	}
	return u.ID
}
