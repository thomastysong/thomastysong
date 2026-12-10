package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
)

// Bounds of what an arriving record brings and of what a live session
// keeps of it.
//
// The agents' hooks clip identifiers, names and paths when they write a
// record (internal/hookio/fields.go) and the session-log parsers clip
// theirs, but a line the monitored account writes into its own spool by
// hand reaches the pipeline as written, up to the spool's 1 MiB per line,
// and so can a record of any other source. The pipeline keeps several of
// these values for as long as a session lives (the session's own fields,
// tool-call and record ids, the context ring), across up to maxSessions
// sessions, so a few thousand such lines would hold the daemon's memory.
// clipFields therefore cuts them with the hooks' limits before anything
// keeps them: the cut field is named in Truncated and the record counted
// (ingest.fields_clipped). The record is still processed. What the rules
// match on (target, process, prompt, outcome, content) is not cut: it is
// evaluated whole, and only the copy the context ring keeps of it is
// bounded (ringCopy).

const (
	maxIDField    = 256
	maxNameField  = 256
	maxPathField  = 4096
	maxLabelKey   = 128
	maxLabelValue = 4096
	maxListField  = 64 // entries of a list of names (tool input keys, sources, truncated)

	// maxSummaryItem bounds one entry of a session summary list (hosts,
	// MCP servers, installs ...).
	maxSummaryItem = 256

	// maxRingField bounds a string the context ring keeps; the policy's
	// field cap applies below it (ringField).
	maxRingField = 16 << 10
	// maxRingBytes bounds the strings all context rings keep together.
	// Past it a record enters its session's ring as a skeleton (kind,
	// type, ids, time, tool): a detection's context then names the
	// records before it without their details.
	maxRingBytes = 32 << 20
	// ringOverhead is what a ring entry costs beyond its strings.
	ringOverhead = 512

	// maxHeldBytes bounds what the records waiting for their hook twin
	// hold together (correlate.go), and again what the telemetry records
	// waiting for an account hold (attribution.go). A record waits whole,
	// content included, for up to HoldFor, and a spool line can say it
	// comes from the session log; a few thousand such lines of 1 MiB would
	// otherwise be held at once. Past the budget the oldest record waits
	// no longer, as when maxHeld records wait (correlate.held_overflow).
	// The daemon's units cap its memory at 256 MiB (MemoryHigh) and 512 MiB
	// (MemoryMax), and the garbage collector lets the heap grow to about
	// twice what is live: 32 MiB each keeps what these waits hold well
	// below that, with the queue (maxQueueBytes) and the context rings.
	maxHeldBytes = 32 << 20
	// maxQueueBytes bounds what the records in the daemon's queue hold
	// from the moment they are queued until they have been processed,
	// counted apart for the collectors that wait (IngestWait, IngestNow:
	// hook spools, session logs) and for those that cannot. The queue's
	// count bound (QueueSize) does not bound memory: any local account can
	// post OTLP records of up to the receiver's body cap, and 16,384 of
	// them hold gigabytes. While what the collectors that cannot wait have
	// queued is at the budget, records of the OTLP receiver are dropped
	// (ingest.bytes_dropped); the daemon's own collectors (process
	// monitor, scans) bound their records at the source and are not. The
	// collectors that wait wait for byte room as they wait for places,
	// with a budget of their own, so a flood of one kind cannot keep the
	// other out. A record goes in while its lane is below the budget, so
	// a lane holds at most the budget and one record.
	maxQueueBytes = 16 << 20
	// heldWalk bounds the values of a tool input heldSize counts; an input
	// with more counts as a whole spool line.
	heldWalk  = 4096
	heldLarge = 1 << 20
)

// heldSize estimates what a waiting record holds: its strings, content
// and tool input.
func heldSize(ev *event.Event) int {
	n := ringOverhead + len(ev.ID) + len(ev.Dedupe)
	if t := ev.Target; t != nil {
		n += len(t.Command) + len(t.Path) + len(t.URL) + len(t.Host) + len(t.Query)
		for _, s := range t.Paths {
			n += len(s)
		}
		for _, s := range t.Hosts {
			n += len(s)
		}
	}
	if pr := ev.Prompt; pr != nil {
		n += len(pr.Text)
	}
	walk := heldWalk
	if t := ev.Tool; t != nil {
		n += len(t.Output) + valueSize(t.Input, &walk)
	}
	if c := ev.Content; c != nil {
		n += len(c.PromptText) + len(c.ToolOutput) + len(c.FileContent) + len(c.Raw) + valueSize(c.ToolInput, &walk)
	}
	if walk <= 0 {
		n += heldLarge
	}
	return n
}

// queuedSize estimates what a record holds while it waits in the daemon's
// queue: what heldSize counts and a process record's command line.
func queuedSize(ev *event.Event) int {
	if ev == nil {
		return 0 // dropped by the worker as malformed
	}
	n := heldSize(ev)
	if pr := ev.Process; pr != nil {
		n += len(pr.Exe) + len(pr.Name)
		for _, a := range pr.Args {
			n += len(a) + 16
		}
	}
	return n
}

// valueSize adds up the strings of a decoded JSON value, visiting at most
// *walk values.
func valueSize(v any, walk *int) int {
	*walk--
	if *walk < 0 {
		return 0
	}
	switch x := v.(type) {
	case string:
		return len(x) + 16
	case map[string]any:
		n := 48
		for k, e := range x {
			n += len(k) + 16 + valueSize(e, walk)
			if *walk < 0 {
				break
			}
		}
		return n
	case []any:
		n := 24
		for _, e := range x {
			n += 16 + valueSize(e, walk)
			if *walk < 0 {
				break
			}
		}
		return n
	}
	return 16
}

// clipper cuts the fields of one record.
type clipper struct {
	ev  *event.Event
	cut bool
}

// str cuts *s to max bytes on a UTF-8 boundary. The cut value is a copy,
// so the original (up to a whole spool line) is not kept alive by it.
func (c *clipper) str(name string, s *string, max int) {
	if len(*s) <= max {
		return
	}
	*s = strings.Clone(cutUTF8(*s, max))
	c.mark(name)
}

func (c *clipper) mark(name string) {
	c.cut = true
	for _, x := range c.ev.Truncated {
		if x == name {
			return
		}
	}
	c.ev.Truncated = append(c.ev.Truncated, name)
}

// list keeps at most maxListField entries of at most max bytes each.
func (c *clipper) list(name string, l *[]string, max int) {
	if len(*l) > maxListField {
		*l = append([]string(nil), (*l)[:maxListField]...)
		c.mark(name)
	}
	for i := range *l {
		if len((*l)[i]) > max {
			(*l)[i] = strings.Clone(cutUTF8((*l)[i], max))
			c.mark(name)
		}
	}
}

// clipFields applies the bounds above to an arriving record.
func (p *Pipeline) clipFields(ev *event.Event) {
	c := clipper{ev: ev}
	if len(ev.Truncated) > maxListField {
		ev.Truncated = append([]string(nil), ev.Truncated[:maxListField]...)
		c.cut = true
	}
	for i, t := range ev.Truncated {
		if len(t) > maxNameField {
			ev.Truncated[i] = strings.Clone(cutUTF8(t, maxNameField))
			c.cut = true
		}
	}
	c.str("id", &ev.ID, maxIDField)
	c.str("dedupe", &ev.Dedupe, maxIDField)
	c.str("type", &ev.Type, maxNameField)
	c.str("writer", &ev.Writer, maxNameField)
	c.str("privacy", &ev.Privacy, maxNameField)
	if len(ev.Sources) > maxListField {
		ev.Sources = append([]event.Source(nil), ev.Sources[:maxListField]...)
		c.mark("sources")
	}
	for i := range ev.Sources {
		if s := string(ev.Sources[i]); len(s) > maxNameField {
			ev.Sources[i] = event.Source(strings.Clone(cutUTF8(s, maxNameField)))
			c.mark("sources")
		}
	}
	for _, f := range []struct {
		name string
		s    *string
	}{{"source", (*string)(&ev.Source)}, {"fidelity", (*string)(&ev.Fidelity)}, {"integrity", (*string)(&ev.Integrity)}, {"kind", (*string)(&ev.Kind)}} {
		c.str(f.name, f.s, maxNameField)
	}
	if h := ev.Host; h != nil {
		c.str("host.id", &h.ID, maxIDField)
		c.str("host.name", &h.Name, maxNameField)
		c.str("host.os", &h.OS, maxNameField)
		c.str("host.arch", &h.Arch, maxNameField)
	}
	if u := ev.User; u != nil {
		c.str("user.id", &u.ID, maxIDField)
		c.str("user.name", &u.Name, maxNameField)
	}
	if a := ev.Agent; a != nil {
		c.str("agent.id", &a.ID, maxNameField)
		c.str("agent.name", &a.Name, maxNameField)
		c.str("agent.version", &a.Version, maxNameField)
		c.str("agent.surface", &a.Surface, maxNameField)
	}
	if a := ev.Account; a != nil {
		c.str("account.id", &a.ID, maxIDField)
		c.str("account.org", &a.Org, maxNameField)
		c.str("account.kind", &a.Kind, maxNameField)
	}
	if s := ev.Session; s != nil {
		c.str("session.id", &s.ID, maxIDField)
		c.str("session.parent_id", &s.ParentID, maxIDField)
		c.str("session.turn_id", &s.TurnID, maxIDField)
		c.str("session.subagent_id", &s.SubagentID, maxIDField)
		c.str("session.subagent_type", &s.SubagentType, maxNameField)
		c.str("session.permission_mode", &s.PermissionMode, maxNameField)
		c.str("session.model", &s.Model, maxNameField)
		c.str("session.cwd", &s.CWD, maxPathField)
		c.str("session.transcript", &s.Transcript, maxPathField)
	}
	if t := ev.Tool; t != nil {
		c.str("tool.name", &t.Name, maxNameField)
		c.str("tool.kind", (*string)(&t.Kind), maxNameField)
		c.str("tool.use_id", &t.UseID, maxIDField)
		c.str("tool.mcp_server", &t.MCPServer, maxNameField)
		c.str("tool.mcp_tool", &t.MCPTool, maxNameField)
		c.list("tool.input_keys", &t.InputKeys, maxNameField)
		// A digest is 64 hex characters; anything else in its place is not
		// one, and is not kept.
		if t.InputSHA256 != "" && !sha256Hex(t.InputSHA256) {
			t.InputSHA256 = ""
			c.mark("tool.input_sha256")
		}
		if t.OutputSHA256 != "" && !sha256Hex(t.OutputSHA256) {
			t.OutputSHA256 = ""
			c.mark("tool.output_sha256")
		}
	}
	if k := ev.Container; k != nil {
		c.str("container.id", &k.ID, maxIDField)
		c.str("container.runtime", &k.Runtime, maxNameField)
		c.str("container.image", &k.Image, maxPathField)
		c.str("container.name", &k.Name, maxNameField)
		c.str("container.pod", &k.Pod, maxNameField)
		c.str("container.pod_uid", &k.PodUID, maxIDField)
		c.str("container.namespace", &k.Namespace, maxNameField)
		c.str("container.node", &k.Node, maxNameField)
	}
	if r := ev.Repo; r != nil {
		c.str("repo.root", &r.Root, maxPathField)
		c.str("repo.remote", &r.Remote, maxPathField)
		c.str("repo.branch", &r.Branch, maxNameField)
	}
	if len(ev.Labels) > 0 {
		c.labels()
	}
	if c.cut {
		p.ctr.fieldsClipped++
	}
}

// labels keeps at most maxListField labels (the first by key), keys of at
// most maxLabelKey bytes and values of at most maxLabelValue.
func (c *clipper) labels() {
	ls := c.ev.Labels
	over := len(ls) > maxListField
	if !over {
		for k, v := range ls {
			if len(k) > maxLabelKey || len(v) > maxLabelValue {
				over = true
				break
			}
		}
	}
	if !over {
		return
	}
	keys := make([]string, 0, len(ls))
	for k := range ls {
		if len(k) <= maxLabelKey {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) > maxListField {
		keys = keys[:maxListField]
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		v := ls[k]
		if len(v) > maxLabelValue {
			v = strings.Clone(cutUTF8(v, maxLabelValue))
		}
		out[k] = v
	}
	c.ev.Labels = out
	c.mark("labels")
}

// cutUTF8 returns the longest prefix of s of at most max bytes that does
// not end inside a UTF-8 sequence.
func cutUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func sha256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// shortKey is the key a session's memory of ids uses: the id itself when it
// is of ordinary length, otherwise a fixed-size digest of it, so that a
// session remembering a thousand ids holds at most 64 bytes for each.
func shortKey(id string) string {
	if len(id) <= 64 {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return "\x00" + string(sum[:16])
}

// ---- the context ring ----

// ringField is the longest string a context ring entry keeps: the policy's
// field cap (a context record never ships more of a field), at most
// maxRingField.
func (p *Pipeline) ringField() int {
	n := privacy.DefaultMaxField
	if p.pol != nil && p.pol.MaxField > 0 {
		n = max(p.pol.MaxField, privacy.MinMaxField)
	}
	return min(n, maxRingField)
}

// ringCopy is the copy of a processed record the context ring keeps. The
// ring is only read to write the context records of a later detection,
// which are rendered with the standard policy: no content, and no field
// longer than the field cap. The copy has no content and no features, and
// a string longer than the cap is left out whole (named in the copy's
// Truncated) rather than cut, because a cut could end inside a credential
// the renderer would then no longer recognise. A tool's output is kept as
// its length and digest, which is all the standard policy writes of it.
// size is what the copy holds, for the pipeline's ring budget.
func ringCopy(ev *event.Event, field int, skeleton bool) (c *event.Event, size int) {
	cp := *ev
	c = &cp
	c.Content, c.Feat = nil, nil
	size = ringOverhead + len(c.ID) + len(c.Dedupe) + len(c.Type) + len(c.Writer)
	drop := func(name string) {
		for _, x := range c.Truncated {
			if x == name {
				return
			}
		}
		// The copy's list is its own: the record's is not changed.
		c.Truncated = append(c.Truncated[:len(c.Truncated):len(c.Truncated)], name)
	}
	keep := func(name string, s *string) {
		if len(*s) > field {
			*s = ""
			drop(name)
			return
		}
		size += len(*s)
	}
	keepList := func(name string, l []string) []string {
		var out []string
		total := 0
		for _, v := range l {
			if len(v) > field || total+len(v) > field || len(out) >= maxListField {
				drop(name)
				break
			}
			total += len(v)
			out = append(out, v)
		}
		size += total
		return out
	}
	if skeleton {
		*c = event.Event{V: ev.V, ID: ev.ID, TS: ev.TS, Dedupe: ev.Dedupe, Kind: ev.Kind, Type: ev.Type,
			Source: ev.Source, Integrity: ev.Integrity, Truncated: []string{"context"}}
		size = ringOverhead + len(c.ID) + len(c.Dedupe) + len(c.Type)
		if ev.Agent != nil {
			c.Agent = &event.Agent{ID: ev.Agent.ID}
			size += len(ev.Agent.ID)
		}
		if ev.Session != nil {
			c.Session = &event.Session{ID: ev.Session.ID}
			size += len(ev.Session.ID)
		}
		if ev.Tool != nil {
			c.Tool = &event.Tool{Name: ev.Tool.Name, Kind: ev.Tool.Kind, UseID: ev.Tool.UseID}
			size += len(ev.Tool.Name) + len(ev.Tool.UseID)
		}
		return c, size
	}
	if s := ev.Session; s != nil {
		size += len(s.ID) + len(s.ParentID) + len(s.TurnID) + len(s.CWD) + len(s.Transcript) +
			len(s.SubagentID) + len(s.SubagentType) + len(s.PermissionMode) + len(s.Model)
	}
	if ev.Labels != nil {
		total, l := 0, make(map[string]string, len(ev.Labels))
		for k, v := range ev.Labels {
			if len(k)+len(v) > field || total+len(k)+len(v) > field {
				drop("labels")
				continue
			}
			total += len(k) + len(v)
			l[k] = v
		}
		c.Labels = l
		size += total
	}
	if ev.Target != nil {
		t := *ev.Target
		keep("target.command", &t.Command)
		keep("target.path", &t.Path)
		keep("target.url", &t.URL)
		keep("target.host", &t.Host)
		keep("target.query", &t.Query)
		t.Paths = keepList("target.paths", t.Paths)
		t.Hosts = keepList("target.hosts", t.Hosts)
		c.Target = &t
	}
	if ev.Process != nil {
		pr := *ev.Process
		keep("process.name", &pr.Name)
		keep("process.exe", &pr.Exe)
		keep("process.user", &pr.User)
		pr.Args = keepList("process.args", pr.Args)
		pr.Ancestors = keepList("process.ancestors", pr.Ancestors)
		pr.EnvMarkers = keepList("process.env_markers", pr.EnvMarkers)
		pr.Flags = keepList("process.flags", pr.Flags)
		c.Process = &pr
	}
	if ev.Prompt != nil {
		pm := *ev.Prompt
		keep("prompt.text", &pm.Text)
		keep("prompt.sha256", &pm.SHA256)
		c.Prompt = &pm
	}
	if ev.Outcome != nil {
		o := *ev.Outcome
		keep("outcome.status", &o.Status)
		keep("outcome.error", &o.Error)
		keep("outcome.decision", &o.Decision)
		keep("outcome.decision_source", &o.DecisionSource)
		c.Outcome = &o
	}
	if ev.Tool != nil {
		t := *ev.Tool
		size += len(t.Name) + len(t.UseID) + len(t.MCPServer) + len(t.MCPTool) + len(t.InputSHA256) + len(t.OutputSHA256)
		for _, k := range t.InputKeys {
			size += len(k)
		}
		if t.Output != "" {
			if t.OutputLen == 0 {
				t.OutputLen = len(t.Output)
			}
			if !sha256Hex(t.OutputSHA256) {
				sum := sha256.Sum256([]byte(t.Output))
				t.OutputSHA256 = hex.EncodeToString(sum[:])
			}
			t.Output = ""
		}
		if t.Input != nil {
			if b, err := json.Marshal(t.Input); err != nil || len(b) > field {
				t.Input = nil
				drop("tool.input")
			} else {
				size += len(b)
			}
		}
		c.Tool = &t
	}
	size += len(c.Privacy)
	if r := ev.Repo; r != nil {
		size += len(r.Root) + len(r.Remote) + len(r.Branch)
	}
	if a := ev.Account; a != nil {
		size += len(a.ID) + len(a.Org) + len(a.Kind)
	}
	if k := ev.Container; k != nil {
		size += len(k.ID) + len(k.Runtime) + len(k.Image) + len(k.Name) + len(k.Pod) + len(k.PodUID) + len(k.Namespace) + len(k.Node)
	}
	return c, size
}
