package hookinstall

import (
	"strconv"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/catalog"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// What a hook file may hold depends on the release of the agent that reads
// it. For Claude Code two facts set the limits.
//
// The entries are written in the exec form ("command" plus "args", see
// claudeHandler), which Claude Code has had since 2.1.139 (changelog,
// 2.1.139: "Added hook args: string[] field (exec form)"). An older release
// runs "command" alone. Seen with Claude Code 2.1.42 on 2026-12-10: a
// handler with "args" was started with no argument at all. hawkbell started
// that way with a hook payload on its input exits 0 and writes nothing to
// the agent (cmd/hawkbell bareHookCall): it records one health note per
// call (hook_started_without_arguments) and neither records nor blocks the
// call itself.
//
// A release that does not know a hook event named in a settings file
// ignores the whole file before 2.1.101 (seen with 2.1.42: a hook under an
// event it knows, beside one it does not, never ran) and opens a dialog at
// each start from then on (changelog, 2.1.101 and 2.1.332). The events
// registered for every release are known from 2.1.89 (PermissionDenied;
// ConfigChange from 2.1.49, InstructionsLoaded from 2.1.69, Elicitation and
// PostCompact from 2.1.76), the ones hookio.NewerEvents lists from the
// release each of them names.
//
// So a release before 2.1.89 ignores the file hawkbell writes, with the
// user's own settings when it is the user's file: only there does writing
// the file cost the user something, and only there is install refused. A
// release from 2.1.89 to 2.1.138 loads it and starts hawkbell without its
// arguments, which costs a process start per event and shows as the health
// note; no release in that range was run.
const (
	// claudeOldest is the oldest Claude Code release the registration
	// works with.
	claudeOldest = "2.1.139"
	// claudeEventsSince is the first release that knows every event
	// registered for all releases.
	claudeEventsSince = "2.1.89"
	// claudeKeepsFile is the first release that keeps the rest of a
	// settings file that names a hook event it does not know.
	claudeKeepsFile = "2.1.101"
)

// oldestRelease is, per dialect, the oldest release of the agent the
// registration works with.
var oldestRelease = map[string]string{"claude": claudeOldest}

// ignoredBefore is, per dialect, the release before which the agent
// ignores the whole file hawkbell writes: the one case where writing it
// takes something from the user, and so the one where install is refused.
var ignoredBefore = map[string]string{"claude": claudeEventsSince}

// ReducedByHomeDetail is in the Status detail of a managed or system file
// from which an event only newer releases know was left out because of
// installations that all lie in homes: any account can keep the event out
// of the machine-wide file that way, so the detail names each one with its
// home, and this text lets a query find such files.
const ReducedByHomeDetail = "reduced by a release in a home"

// OtherReleaseDetail starts the Status detail of entries that are exactly
// what install writes for another release of the agent than the ones
// found: not tampered with, and an install brings them up to date.
const OtherReleaseDetail = "written for another release of the agent"

// maxReleasesNamed bounds how many installations one note or detail
// quotes: a home can hold any number of planted ones.
const maxReleasesNamed = 3

// releaseDependent reports whether what is written for a dialect depends
// on the release of the agent.
func releaseDependent(dialect string) bool {
	return oldestRelease[dialect] != "" || len(hookio.NewerEvents(dialect)) > 0
}

// ReleaseAware returns the catalog ids, among the requested agents (empty:
// every agent with a hook dialect), whose registration depends on the
// installed release, so the caller knows which agents to list in
// Options.Installed.
func ReleaseAware(c *catalog.Catalog, agents []string) []string {
	if c == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(p catalog.Product) {
		if p.Hooks == nil || seen[p.ID] || !releaseDependent(p.Hooks.Dialect) {
			return
		}
		seen[p.ID] = true
		out = append(out, p.ID)
	}
	if len(agents) == 0 {
		for _, p := range c.Products() {
			add(p)
		}
		return out
	}
	for _, id := range agents {
		p, ok := c.Get(id)
		if !ok {
			p, ok = c.Resolve(id)
		}
		if ok {
			add(p)
		}
	}
	return out
}

// relView is what the caller told about the installations that read one
// target's file.
type relView struct {
	// asked is false when the agent is not in Options.Installed.
	asked bool
	found []Release
	// elsewhere are the Release.Elsewhere ones: outside found, since they
	// decide no event.
	elsewhere  []Release
	incomplete string
}

// releasesFor selects the installations that read t's file: all of them
// for a machine-wide file, the machine-wide ones and those in the user's
// home for a user's file.
func releasesFor(t target, o Options) relView {
	in, ok := o.Installed[t.agentID]
	if !ok {
		return relView{}
	}
	v := relView{asked: true, incomplete: in.Incomplete}
	if v.incomplete == "" && t.scope != event.ScopeUser {
		v.incomplete = in.OtherHomes
	}
	for _, r := range in.Releases {
		if t.scope == event.ScopeUser && r.Home != "" && !sameDir(r.Home, o.Home, o.GOOS) {
			continue
		}
		if r.Elsewhere {
			v.elsewhere = append(v.elsewhere, r)
			continue
		}
		v.found = append(v.found, r)
	}
	// A command also found in a place the search reads (the caller's
	// PATH) is that place's, not one outside.
	kept := v.elsewhere[:0]
	for _, e := range v.elsewhere {
		dup := false
		for _, r := range v.found {
			dup = dup || r.Path == e.Path
		}
		if !dup {
			kept = append(kept, e)
		}
	}
	v.elsewhere = kept
	return v
}

func sameDir(a, b, goos string) bool {
	trim := func(p string) string {
		if goos == "windows" {
			p = strings.ReplaceAll(p, "/", `\`)
			return strings.TrimRight(p, `\`)
		}
		return strings.TrimRight(p, "/")
	}
	return pathKey(trim(a), goos) == pathKey(trim(b), goos)
}

// readable reports whether v starts with a release number.
func readable(v string) bool { return hookio.ReleaseAtLeast(v, "0") }

type knowledge uint8

const (
	// unknownRelease: nobody looked, nothing was found, a release could
	// not be read or the search was incomplete, and no installation found
	// is older.
	unknownRelease knowledge = iota
	// everyRelease: every installation was found and is new enough.
	everyRelease
	// olderRelease: at least one installation is older.
	olderRelease
)

// reached says whether the installations that read the file are at or
// after the release since.
func (v relView) reached(since string) knowledge {
	sure := v.asked && v.incomplete == "" && len(v.found) > 0
	for _, r := range v.found {
		switch {
		case !readable(r.Version):
			sure = false
		case !hookio.ReleaseAtLeast(r.Version, since):
			return olderRelease
		}
	}
	if sure {
		return everyRelease
	}
	return unknownRelease
}

// before returns the installations whose release was read and is older
// than since.
func (v relView) before(since string) []Release {
	var out []Release
	for _, r := range v.found {
		if readable(r.Version) && !hookio.ReleaseAtLeast(r.Version, since) {
			out = append(out, r)
		}
	}
	return out
}

// lowest returns the lowest release read, "" when none was.
func (v relView) lowest() string {
	low := ""
	for _, r := range v.found {
		if readable(r.Version) && (low == "" || !hookio.ReleaseAtLeast(r.Version, low)) {
			low = r.Version
		}
	}
	return relText(low, 40)
}

// whyUnknown says why reached could not answer.
func (v relView) whyUnknown(agent string) string {
	switch {
	case !v.asked:
		return "the installed " + agent + " release was not looked up"
	case v.incomplete != "":
		return "the search for " + agent + " installations was incomplete (" + relText(v.incomplete, 200) + ")"
	case len(v.found) == 0 && len(v.elsewhere) > 0:
		return "no " + agent + " installation was found in the layouts searched, only " + elsewhereNames(v.elsewhere, agent)
	case len(v.found) == 0:
		return "no " + agent + " installation was found"
	}
	var paths []string
	for _, r := range v.found {
		if !readable(r.Version) {
			paths = append(paths, relText(r.Path, 200))
		}
	}
	return "the release of the " + agent + " at " + someOf(paths) + " could not be read"
}

// name renders one installation for a note.
func (r Release) name(agent string) string {
	s := agent + " " + relText(r.Version, 40)
	if r.Path != "" {
		s += " (" + relText(r.Path, 200) + ")"
	}
	return s
}

// nameWhere is name with the home the installation lies in, for a
// machine-wide file that installations in homes decide about.
func (r Release) nameWhere(agent string) string {
	s := r.name(agent)
	if r.Home != "" {
		s += " in the home " + relText(r.Home, 200)
	}
	return s
}

// elsewhereNames names commands of unknown release seen outside the
// layouts searched.
func elsewhereNames(rs []Release, agent string) string {
	paths := make([]string, 0, len(rs))
	for _, r := range rs {
		paths = append(paths, relText(r.Path, 200))
	}
	return "the " + agent + " command at " + someOf(paths) + ", whose release could not be read"
}

func nameAll(rs []Release, agent string) string {
	names := make([]string, 0, len(rs))
	for _, r := range rs {
		names = append(names, r.name(agent))
	}
	return someOf(names)
}

// someOf joins the first few of a list and counts the rest.
func someOf(list []string) string {
	if len(list) > maxReleasesNamed {
		return strings.Join(list[:maxReleasesNamed], ", ") + " and " + strconv.Itoa(len(list)-maxReleasesNamed) + " more"
	}
	return strings.Join(list, ", ")
}

// relText makes a caller-supplied release or path printable and bounded:
// both can come from a file in a user's home.
func relText(s string, max int) string {
	if len(s) > max {
		s = s[:max] + "..."
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '�' {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// eventsFor lists the events to register in t's file. An event only newer
// releases know is listed when every installation that reads the file is
// known to have reached it, left out when one is known to be older, and
// otherwise kept as the file has it (has reports a hawkbell entry under an
// event; nil for a file without any): what an earlier install registered
// with that knowledge is not taken out for lack of it.
func eventsFor(t target, o Options, has func(event string) bool) []hookio.HookEvent {
	v := releasesFor(t, o)
	upto := ""
	for _, ne := range hookio.NewerEvents(t.dialect) {
		switch v.reached(ne.Since) {
		case olderRelease:
			continue
		case unknownRelease:
			if has == nil || !has(ne.Name) {
				continue
			}
		}
		if upto == "" || !hookio.ReleaseAtLeast(upto, ne.Since) {
			upto = ne.Since
		}
	}
	return hookio.EventsFor(t.dialect, upto)
}

// eventsAsIn lists the events of the release level the file's own entries
// are at, whatever is installed.
func eventsAsIn(dialect string, has func(event string) bool) []hookio.HookEvent {
	upto := ""
	for _, ne := range hookio.NewerEvents(dialect) {
		if has != nil && has(ne.Name) && (upto == "" || !hookio.ReleaseAtLeast(upto, ne.Since)) {
			upto = ne.Since
		}
	}
	return hookio.EventsFor(dialect, upto)
}

func listsEvent(evs []hookio.HookEvent, name string) bool {
	for _, he := range evs {
		if he.Name == name {
			return true
		}
	}
	return false
}

// eventGap says what the agent does without a hook for an event only newer
// releases know.
func eventGap(name string) string {
	if name == "PreSkillShellCommand" {
		return "the shell commands of skills and slash commands pass no hook"
	}
	return "the agent calls no hook for it"
}

// unknownEventEffect says what a release does with a settings file that
// names a hook event it does not know.
func unknownEventEffect(t target, r Release) string {
	if t.dialect == "claude" && !hookio.ReleaseAtLeast(r.Version, claudeKeepsFile) {
		return "that release ignores the whole settings file because of it"
	}
	return "that release opens a dialog at each start because of it"
}

// tooOldEffect says what a release older than the oldest supported one
// does with the file; names reports the events the file registers.
func tooOldEffect(t target, r Release, names func(event string) bool) string {
	ignores := false
	if t.dialect == "claude" {
		ignores = !hookio.ReleaseAtLeast(r.Version, claudeEventsSince)
		if !ignores && names != nil && !hookio.ReleaseAtLeast(r.Version, claudeKeepsFile) {
			for _, ne := range hookio.NewerEvents(t.dialect) {
				if names(ne.Name) && !hookio.ReleaseAtLeast(r.Version, ne.Since) {
					ignores = true
				}
			}
		}
	}
	if ignores {
		s := "it ignores this settings file altogether"
		if t.scope == event.ScopeUser {
			s += ", the user's own settings in it included"
		}
		return s
	}
	if t.dialect == "claude" {
		return claudeNoArgs
	}
	return "these hooks do not work with it"
}

// claudeNoArgs says what a Claude Code release from 2.1.89 to 2.1.138 does
// with the file.
const claudeNoArgs = "it starts a hook's command without its arguments, so hawkbell records only a health note (hook_started_without_arguments) for each call there and neither records nor blocks the call"

// tooOld returns the installations that are older than the oldest release
// the registration works with.
func tooOld(t target, v relView) []Release {
	oldest := oldestRelease[t.dialect]
	if oldest == "" {
		return nil
	}
	return v.before(oldest)
}

// releaseRefusal returns why nothing is written for t: every installation
// that would read the file ignores it whole, so writing it would only take
// the user's own settings in it away from them. A release that loads the
// file but cannot use the hooks is no reason (the hooks then cost a process
// start and say so in a health note), and nothing is refused on a guess (an
// unread release, an incomplete search, an installation no command found
// leads to, a command of unknown release seen anywhere): the search reads
// known layouts only, and an installation elsewhere may be the one in use.
// Nor does the content of a home alone, or of a machine-wide place an
// ordinary account can write, keep a machine-wide file from being written:
// a planted old installation must not cost every other user the hooks.
func releaseRefusal(t target, v relView, names func(event string) bool) string {
	before := ignoredBefore[t.dialect]
	if before == "" || !v.asked || v.incomplete != "" || len(v.found) == 0 || len(v.elsewhere) > 0 {
		return ""
	}
	machine := false
	for _, r := range v.found {
		if !r.Launched || !readable(r.Version) || hookio.ReleaseAtLeast(r.Version, before) {
			return ""
		}
		if r.Home == "" && r.AdminOnly {
			machine = true
		}
	}
	if t.scope != event.ScopeUser && !machine {
		return ""
	}
	agent := t.product.Name
	return "every " + agent + " found is older than " + before + " (" + nameAll(v.found, agent) + "): " +
		tooOldEffect(t, v.found[0], names) + "; nothing written; update " + agent + " and install again, or install with --ignore-release to write the file all the same"
}

// releaseNotes states what the release of the agent means for the plan:
// the oldest release the hooks work with, the installations older than
// that, where installations were looked for, and what was decided for each
// event only newer releases know. It returns the notes a caller that
// prints one line per file must not drop: installations the hooks do not
// work with, and events left out because of an older installation.
func releaseNotes(t target, o Options, evs []hookio.HookEvent, n *notes) (warnings []string) {
	if !releaseDependent(t.dialect) {
		return nil
	}
	agent := t.product.Name
	v := releasesFor(t, o)
	names := func(name string) bool { return listsEvent(evs, name) }
	warn := func(s string) {
		n.add(s)
		warnings = append(warnings, s)
	}
	if oldest := oldestRelease[t.dialect]; oldest != "" {
		if t.dialect == "claude" {
			n.add("these hooks need " + agent + " " + oldest + " or later: an older release starts a hook's command without its arguments, so hawkbell records only a health note for each call there and neither records nor blocks the call, and a release before " + claudeEventsSince + " ignores the whole settings file, because it names hook events that release does not know")
		} else {
			n.add("these hooks need " + agent + " " + oldest + " or later")
		}
		for _, r := range capReleases(tooOld(t, v), n) {
			warn(r.name(agent) + " is older than " + oldest + ": " + tooOldEffect(t, r, names) + "; update or remove it")
		}
	}
	if in, ok := o.Installed[t.agentID]; ok && in.Searched != "" {
		n.add(agent + " installations were looked for in " + relText(in.Searched, 600) + "; one installed elsewhere is not seen")
	}
	if len(v.elsewhere) > 0 {
		n.add("also seen: " + elsewhereNames(v.elsewhere, agent) + ", outside the layouts searched; it does not decide which events are registered, and while it is there nothing is refused")
	}
	if releaseRefusal(t, v, names) == "" {
		// Say so when only installations no command leads to stood
		// between the file and a refusal.
		all := v
		all.found = make([]Release, len(v.found))
		var idle []string
		for i, r := range v.found {
			if !r.Launched {
				idle = append(idle, r.name(agent))
				r.Launched = true
			}
			all.found[i] = r
		}
		if len(idle) > 0 && releaseRefusal(t, all, names) != "" {
			n.add("not refused although every " + agent + " found is older than " + ignoredBefore[t.dialect] + ": no command found leads to " + someOf(idle) + ", which may be left over from an earlier install")
		}
	}
	for _, ne := range hookio.NewerEvents(t.dialect) {
		registered := listsEvent(evs, ne.Name)
		since := agent + " knows from " + ne.Since
		switch k := v.reached(ne.Since); {
		case registered && k == everyRelease:
			n.add(ne.Name + ", which " + since + ", is registered as well: every " + agent + " found has it (lowest release " + v.lowest() + "); a release before " + ne.Since + " that is installed later does not accept a settings file that names it, which hooks status then reports")
		case registered:
			n.add(ne.Name + ", which " + since + ", stays registered from an earlier install: " + v.whyUnknown(agent) + ", so it is neither confirmed nor taken out")
		case k == olderRelease:
			warn(ne.Name + ", which " + since + ", is not registered: " + nameAllWhere(t, v.before(ne.Since), agent) + " does not know it; until it is, " + eventGap(ne.Name) + " (install again once every " + agent + " here is " + ne.Since + " or later)")
		default:
			n.add(ne.Name + ", which " + since + ", is not registered: " + v.whyUnknown(agent) + "; until it is, " + eventGap(ne.Name) + " (install again once every " + agent + " here is known to be " + ne.Since + " or later)")
		}
	}
	return warnings
}

// nameAllWhere names installations, with their homes when the file is a
// machine-wide one.
func nameAllWhere(t target, rs []Release, agent string) string {
	if t.scope == event.ScopeUser {
		return nameAll(rs, agent)
	}
	names := make([]string, 0, len(rs))
	for _, r := range rs {
		names = append(names, r.nameWhere(agent))
	}
	return someOf(names)
}

// reducedOnlyByHomes reports whether every installation in rs lies in a
// home.
func reducedOnlyByHomes(rs []Release) bool {
	for _, r := range rs {
		if r.Home == "" {
			return false
		}
	}
	return len(rs) > 0
}

// capReleases returns the first few installations and notes how many more
// there are.
func capReleases(rs []Release, n *notes) []Release {
	if len(rs) > maxReleasesNamed {
		n.add(strconv.Itoa(len(rs)-maxReleasesNamed) + " more installations are older than the oldest supported release")
		return rs[:maxReleasesNamed]
	}
	return rs
}

// releaseStatus is what the release of the agent adds to a Status detail.
type releaseStatus struct {
	// warn leads the detail: installations the file does not work with.
	warn []string
	// reduced follows it: events left out of the file because of an older
	// installation, for as long as that lasts.
	reduced []string
	// blind is what could not be decided.
	blind []string
}

// releaseStatusOf looks at a file whose hawkbell entries are in place (has
// reports an entry under an event).
func releaseStatusOf(t target, o Options, has func(event string) bool) releaseStatus {
	var rs releaseStatus
	if !releaseDependent(t.dialect) {
		return rs
	}
	agent := t.product.Name
	v := releasesFor(t, o)
	if oldest := oldestRelease[t.dialect]; oldest != "" {
		old := tooOld(t, v)
		for i, r := range old {
			if i == maxReleasesNamed {
				rs.warn = append(rs.warn, strconv.Itoa(len(old)-i)+" more installations are older than "+oldest)
				break
			}
			rs.warn = append(rs.warn, r.name(agent)+" is older than "+oldest+", the oldest release these hooks work with: "+tooOldEffect(t, r, has)+"; update or remove it")
		}
	}
	for _, ne := range hookio.NewerEvents(t.dialect) {
		k := v.reached(ne.Since)
		if k == olderRelease && (has == nil || !has(ne.Name)) {
			// Left out as install leaves it out: not an outdated file, but
			// a gap that must stay in view while it lasts.
			old := v.before(ne.Since)
			part := ne.Name + ", which " + agent + " knows from " + ne.Since + ", is not registered because of " + nameAllWhere(t, old, agent) + ", which does not know it, so " + eventGap(ne.Name)
			if t.scope != event.ScopeUser && reducedOnlyByHomes(old) {
				part = ReducedByHomeDetail + ": " + part + "; any account can keep it out of this machine-wide file that way"
			}
			rs.reduced = append(rs.reduced, part)
			continue
		}
		if k != unknownRelease {
			continue
		}
		state := "is not registered, so " + eventGap(ne.Name)
		if has != nil && has(ne.Name) {
			state = "is registered, and a release that does not know it does not accept the settings file"
		}
		rs.blind = append(rs.blind, "whether every installed "+agent+" knows "+ne.Name+" ("+ne.Since+" and later), which "+state+": "+v.whyUnknown(agent))
	}
	return rs
}

// otherReleaseDetail compares the events the file's entries cover (have)
// with the ones install would register now (want), for a file whose
// entries are otherwise exactly what install writes. It returns "" when
// the two sets are the same.
func otherReleaseDetail(t target, o Options, have, want []hookio.HookEvent) string {
	agent := t.product.Name
	v := releasesFor(t, o)
	var parts []string
	for _, ne := range hookio.NewerEvents(t.dialect) {
		inFile, wanted := listsEvent(have, ne.Name), listsEvent(want, ne.Name)
		switch {
		case wanted && !inFile:
			parts = append(parts, ne.Name+" is not registered although every "+agent+" found knows it (lowest release "+v.lowest()+"), so "+eventGap(ne.Name)+"; install again to update")
		case inFile && !wanted:
			old := v.before(ne.Since)
			if len(old) == 0 {
				continue
			}
			parts = append(parts, ne.Name+" is registered, which "+nameAll(old, agent)+" does not know: "+unknownEventEffect(t, old[0])+"; update that "+agent+", or install again to register only what it knows")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return OtherReleaseDetail + ": " + strings.Join(parts, "; ")
}
