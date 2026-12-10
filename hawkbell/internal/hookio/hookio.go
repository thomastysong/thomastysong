package hookio

import (
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// Decision actions.
const (
	ActionNone  = "none"
	ActionAllow = "allow"
	ActionDeny  = "deny"
	ActionAsk   = "ask"
)

// Input limits applied before any JSON decoding.
const (
	// MaxInput is the largest hook payload Parse decodes.
	MaxInput = 8 << 20
	// MaxDepth is the deepest object/array nesting Parse decodes.
	MaxDepth = 64
)

// EnvHookEvent names the environment variable that supplies the hook event
// name when the payload does not carry one (Copilot's camelCase payloads).
// The hook entrypoint sets it from its --event flag, or the hook config sets
// it through the agent's per-hook env map.
const EnvHookEvent = "HAWKBELL_HOOK_EVENT"

// Agent ids, as used in event.Agent.ID and the catalog.
const (
	AgentClaude  = "claude-code"
	AgentCodex   = "codex"
	AgentCopilot = "copilot-cli"
	AgentGemini  = "gemini-cli"
	AgentCursor  = "cursor"
)

// Errors returned by Parse. They never quote payload content.
var (
	ErrEmpty     = errors.New("hookio: empty hook input")
	ErrTooLarge  = errors.New("hookio: hook input exceeds the 8 MiB cap")
	ErrTooDeep   = errors.New("hookio: hook input nests deeper than 64 levels")
	ErrMalformed = errors.New("hookio: hook input is not one JSON object")
	ErrNoEvent   = errors.New("hookio: hook input names no event")
	ErrInternal  = errors.New("hookio: internal error")
)

// Decision is what hawkbell wants the agent to do with the hooked action.
type Decision struct {
	Action string // none | allow | deny | ask
	Reason string
	RuleID string
	// Confirm, with Action "ask", asks for the agent's own confirmation
	// dialog where the agent honours one its hook reference does not
	// describe. Only the Gemini dialect reads it (see its respond); the
	// other dialects ask wherever their agent documents it, whatever this
	// says. It is for a deployment that opted in, and for a rule match
	// only: an "ask" that stands in for a verdict hawkbell does not have
	// (guard timeout, worker failure) must leave it false, because the
	// dialog holds the tool call until somebody answers and in a headless
	// run nobody can. As a second guard it has no effect without a RuleID.
	Confirm bool
}

// Request is the context Respond needs about the invocation Parse decoded.
type Request struct {
	AgentID   string
	EventName string // the agent's own hook event name
	// Blocking is true when the agent will honour a deny for this event
	// (pre-tool, prompt submit, permission request, and Claude Code's
	// ConfigChange for non-policy sources).
	Blocking bool
	Raw      map[string]any
}

// Dialect is one agent's hook wire format.
type Dialect interface {
	// ID is the dialect name: claude | codex | copilot | gemini | cursor.
	ID() string
	// Parse converts one hook invocation (stdin bytes) into normalized
	// events (usually one). env is the hook process environment, used for
	// session and project fallbacks. Input is capped at MaxInput bytes and
	// MaxDepth levels; on ErrTooLarge and ErrTooDeep the returned events and
	// request are a best-effort salvage and are still valid to emit.
	Parse(stdin []byte, env map[string]string) ([]*event.Event, *Request, error)
	// Respond renders the agent-specific reply. For Action "none" (and for
	// any action on an event the agent will not gate) it returns empty
	// stdout, empty stderr and exit code 0, which every supported agent
	// treats as "proceed unchanged".
	Respond(req *Request, d Decision) (stdout []byte, stderr []byte, exitCode int)
	// Events lists the agent hook event names hawkbell wants registered, and
	// whether each should be registered async (pure telemetry) when the
	// agent supports it. Every release of the agent hawkbell supports knows
	// these names; events only newer releases know are in NewerEvents.
	Events() []HookEvent
}

// HookEvent is one hook registration hawkbell asks for.
type HookEvent struct {
	Name string
	// Matcher is the agent's matcher value. Empty means "match everything":
	// omit the matcher field from the generated config. A literal "*" is not
	// used because Copilot compiles matchers as anchored regular expressions
	// and skips a hook whose pattern does not compile.
	Matcher string
	// Async asks for background execution; only set where the agent supports
	// it and the event is never gated.
	Async bool
	// Blocking marks events whose reply the agent honours as a gate.
	Blocking bool
	// Since is set only on the events NewerEvents returns: the first
	// release of the agent that knows the event.
	Since string
}

// impl is what each dialect file provides; guard adapts it to Dialect.
type impl interface {
	id() string
	agentID() string
	// build maps a decoded payload to events. raw is the trimmed stdin, or
	// nil when p was salvaged from undecodable input.
	build(p obj, env map[string]string, raw []byte) ([]*event.Event, *Request, error)
	respond(req *Request, d Decision) ([]byte, []byte, int)
	events() []HookEvent
}

// registry is every dialect, in the order All returns them.
var registry = []impl{
	claudeWire{codex: false},
	claudeWire{codex: true},
	copilot{},
	gemini{},
	cursor{},
}

// aliases lets callers pass either the dialect id or the catalog agent id.
var aliases = map[string]string{
	"claude": "claude", "claude-code": "claude", "claudecode": "claude",
	"codex": "codex", "codex-cli": "codex",
	"copilot": "copilot", "copilot-cli": "copilot", "github-copilot": "copilot",
	"gemini": "gemini", "gemini-cli": "gemini",
	"cursor": "cursor", "cursor-agent": "cursor", "cursor-cli": "cursor",
}

// Get returns the dialect for a dialect id (claude, codex, copilot, gemini,
// cursor) or the matching agent id (claude-code, copilot-cli, gemini-cli ...).
func Get(id string) (Dialect, bool) {
	want, ok := aliases[strings.ToLower(strings.TrimSpace(id))]
	if !ok {
		return nil, false
	}
	for _, d := range registry {
		if d.id() == want {
			return guard{d}, true
		}
	}
	return nil, false
}

// All returns every dialect in a stable order.
func All() []Dialect {
	out := make([]Dialect, 0, len(registry))
	for _, d := range registry {
		out = append(out, guard{d})
	}
	return out
}

// newerEvent is an event only newer releases of an agent know, and the
// event it is registered after.
type newerEvent struct {
	ev    HookEvent
	after string
}

// newer holds, per dialect id, the events hawkbell handles that are not
// registered for every release.
//
// Claude Code added PreSkillShellCommand in 2.1.332. A release that does
// not know a hook event named in a settings file does not skip it quietly:
// before 2.1.101 the whole file is ignored, managed settings included, so
// every hook in it stops running (seen with 2.1.42: a PreToolUse hook beside
// an event of a later release did not run, and nothing was printed), and
// from 2.1.101 to 2.1.331 "a settings file naming it opens a dialog at
// start" (Claude Code changelog, 2.1.101 and 2.1.332). 2.1.332 itself
// ignores an unknown event and keeps the rest of the file. So the event
// must be registered only where the installed release is known to be
// 2.1.332 or later.
var newer = map[string][]newerEvent{
	"claude": {
		{ev: HookEvent{Name: "PreSkillShellCommand", Blocking: true, Since: "2.1.332"}, after: "PreToolUse"},
	},
}

// NewerEvents lists the events of a dialect (dialect id or agent id) that
// hawkbell parses and answers but that only newer releases of the agent
// know, each with Since set. They are not in Dialect.Events: naming one in
// the hook configuration of an older release can cost every hook in that
// file. Register one only for an installation whose release is at least
// Since (EventsFor does that).
func NewerEvents(dialectID string) []HookEvent {
	list := newer[aliases[strings.ToLower(strings.TrimSpace(dialectID))]]
	if len(list) == 0 {
		return nil
	}
	out := make([]HookEvent, len(list))
	for i, n := range list {
		out[i] = n.ev
	}
	return out
}

// EventsFor returns the events to register for one installation of an
// agent: the dialect's Events, and each of its NewerEvents that the given
// release of the agent knows, placed where it belongs in the list. A
// version that is empty or does not read as a release number gets Events
// only. It returns nil for an unknown dialect.
func EventsFor(dialectID, agentVersion string) []HookEvent {
	d, ok := Get(dialectID)
	if !ok {
		return nil
	}
	out := d.Events()
	for _, n := range newer[d.ID()] {
		if !ReleaseAtLeast(agentVersion, n.ev.Since) {
			continue
		}
		at := len(out)
		for i, he := range out {
			if he.Name == n.after {
				at = i + 1
				break
			}
		}
		out = append(out[:at], append([]HookEvent{n.ev}, out[at:]...)...)
	}
	return out
}

// ReleaseAtLeast reports whether version is a release number at or after
// since. A release number is dot-separated decimal fields, optionally
// after a "v"; whatever follows it ("2.1.332 (Claude Code)", a pre-release
// suffix) is ignored and missing fields count as zero. A version that does
// not start with a release number is not at least anything.
func ReleaseAtLeast(version, since string) bool {
	if since == "" {
		return true
	}
	v, ok1 := releaseFields(version)
	s, ok2 := releaseFields(since)
	if !ok1 || !ok2 {
		return false
	}
	for i := 0; i < len(v) || i < len(s); i++ {
		var a, b int
		if i < len(v) {
			a = v[i]
		}
		if i < len(s) {
			b = s[i]
		}
		if a != b {
			return a > b
		}
	}
	return true
}

// releaseFields reads the leading release number of s: up to eight fields
// of up to nine digits.
func releaseFields(s string) ([]int, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	end := 0
	for end < len(s) && end < 80 && (s[end] >= '0' && s[end] <= '9' || s[end] == '.') {
		end++
	}
	if end == 0 {
		return nil, false
	}
	parts := strings.Split(s[:end], ".")
	if len(parts) > 8 {
		return nil, false
	}
	out := make([]int, len(parts))
	for i, p := range parts {
		if p == "" || len(p) > 9 {
			return nil, false
		}
		n := 0
		for _, c := range []byte(p) {
			n = n*10 + int(c-'0')
		}
		out[i] = n
	}
	return out, true
}

// AgentIDFor maps a dialect id (or alias) to the agent id its events carry.
func AgentIDFor(dialectID string) (string, bool) {
	want, ok := aliases[strings.ToLower(strings.TrimSpace(dialectID))]
	if !ok {
		return "", false
	}
	for _, d := range registry {
		if d.id() == want {
			return d.agentID(), true
		}
	}
	return "", false
}

// guard is the package boundary: it bounds and decodes input, salvages what
// it can from undecodable input, and converts panics into errors so a hostile
// payload can never crash the hook process (a crash is a non-zero exit, which
// Copilot treats as a deny and the others as a silent fail-open).
type guard struct{ d impl }

func (g guard) ID() string { return g.d.id() }

func (g guard) Parse(stdin []byte, env map[string]string) (evs []*event.Event, req *Request, err error) {
	defer func() {
		if r := recover(); r != nil {
			evs, req, err = nil, nil, internalError(r)
		}
	}()
	m, raw, derr := decodeObject(stdin)
	if derr != nil {
		if !errors.Is(derr, ErrTooLarge) && !errors.Is(derr, ErrTooDeep) {
			return nil, nil, derr
		}
		// The agent sent something real that we refuse to decode. Report
		// what the top level says so the drop is visible and gateable.
		evs, req, berr := g.d.build(obj(salvage(stdin)), env, nil)
		if berr != nil {
			return nil, req, derr
		}
		code := "too_large"
		if errors.Is(derr, ErrTooDeep) {
			code = "too_deep"
		}
		for _, e := range evs {
			label(e, "hook_error", code)
			e.Truncated = appendUnique(e.Truncated, "content")
		}
		return evs, req, derr
	}
	return g.d.build(obj(m), env, raw)
}

func (g guard) Respond(req *Request, d Decision) (stdout, stderr []byte, exitCode int) {
	defer func() {
		if r := recover(); r != nil {
			// Rendering failed. If the caller wanted a block on a gateable
			// event, fall back to the nearest thing to a universal block:
			// exit 2 with a reason on stderr (honoured by Codex, Gemini,
			// Copilot and by Claude Code except on PermissionRequest;
			// UNVERIFIED for Cursor). Otherwise stay out of the agent's way.
			if req != nil && req.Blocking && d.Action == ActionDeny {
				stdout, stderr, exitCode = nil, []byte("hawkbell: blocked by policy\n"), 2
				return
			}
			stdout, stderr, exitCode = nil, nil, 0
		}
	}()
	if req == nil {
		return nil, nil, 0
	}
	switch d.Action {
	case ActionAllow, ActionDeny, ActionAsk:
	default:
		return nil, nil, 0
	}
	return g.d.respond(req, d)
}

func (g guard) Events() []HookEvent {
	return append([]HookEvent(nil), g.d.events()...)
}

// internalError describes a recovered panic without echoing payload bytes:
// runtime errors (index, nil map, type assertion) have fixed-format messages,
// anything else is reduced to its type.
func internalError(r any) error {
	if re, ok := r.(runtime.Error); ok {
		return fmt.Errorf("%w: %s", ErrInternal, re.Error())
	}
	return fmt.Errorf("%w: panic of type %T", ErrInternal, r)
}
