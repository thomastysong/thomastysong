package engine

import "github.com/thomastysong/thomastysong/hawkbell/internal/event"

// Exclusion notes left by the hook.
//
// A hook that excluded a session (privacy.exclude matched its directory or
// repository) drops the session's records and keeps a note in the account's
// spool, so that its later runs skip the session without looking again.
// The pipeline then never sees a record of the session that an exclusion
// could match, while the agent's OTel exporter, which knows nothing of the
// exclusion, still posts the session's telemetry. ExclusionNoted lets the
// daemon answer from those notes, and notedExcluded drops such telemetry.
//
// Any local process can post OTel, and every account writes what it likes
// into its own spool, so a note is held to its writer's reach. Account A's
// note drops an OTel record of the session it names only when the record is
// not attributed to any other account: it took A's account, or it took
// none and no other account has a live session with that id. The worst a
// forged note does is hide telemetry of sessions the forger could have
// attributed to itself, which the account can also do by switching its
// exporter off. A note never drops a hook or session-log record (those are
// the account's own and meet the exclusions on what they say themselves)
// and never marks the session excluded. For the same reason it is not
// written to the daemon's memory of excluded sessions (excluded.go), whose
// telemetry entries are matched without an account: the note stays on disk
// as long as the hook keeps it, and is asked again after a restart.

// ExclusionNoted reports whether account u's hook noted that it excluded
// the agent's session sessionID; with u nil, whether any account's hook
// did. It is called with the pipeline's lock held and must neither block
// nor call back into the pipeline.
type ExclusionNoted func(agentID, sessionID string, u *event.User) bool

// notedExcluded reports whether ev, an OTel record whose account has been
// settled (attribution.go), is dropped because of an exclusion note. noted
// is the daemon's answer; nil drops nothing. pmu is held.
func (p *Pipeline) notedExcluded(noted ExclusionNoted, ev *event.Event) bool {
	if noted == nil || ev == nil || ev.Source != event.SourceOTel {
		return false
	}
	if ev.Agent == nil || ev.Agent.ID == "" || ev.Session == nil || ev.Session.ID == "" {
		return false
	}
	agentID, sid := ev.Agent.ID, ev.Session.ID
	if ev.User != nil && userKey(ev.User) != "" {
		// The account it took from the session it names, or the one its
		// collector established: only that account's note counts.
		u := *ev.User
		return noted(agentID, sid, &u)
	}
	// No account. If an account has a live session with this id, the
	// record belongs to it (it took that account and did not fold into a
	// twin, or it arrived when the session had just ended): only that
	// account's note counts, and with two such accounts none does.
	var owner *event.User
	for sk := range p.attrIdx[p.attrKeyOf(ev)] {
		el, live := p.sessions[sk]
		if !live {
			continue
		}
		u := el.Value.(*session).user
		if u == nil {
			continue
		}
		if owner != nil && userKey(owner) != userKey(u) {
			return false
		}
		owner = u
	}
	if owner != nil {
		u := *owner
		return noted(agentID, sid, &u)
	}
	return noted(agentID, sid, nil)
}
