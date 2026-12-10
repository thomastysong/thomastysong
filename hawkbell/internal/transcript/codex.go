package transcript

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
)

// codexParser reads Codex CLI rollouts.
//
// Layout (openai/codex main, codex-rs/rollout): one file per thread at
// $CODEX_HOME/sessions/YYYY/MM/DD/rollout-<time>-<thread-uuid>.jsonl, moved
// to archived_sessions/ and zstd-compressed to .jsonl.zst after a week.
// Each line is {"timestamp","type","payload"} (recorder.rs RolloutLineRef);
// the item shapes are codex-rs/protocol/src/{protocol,models}.rs. The oldest
// rollouts wrote response items at the top level without the envelope.
// Checked on 2026-11-28 against 287 rollouts written by Codex CLI 0.172.0
// with a local stand-in for the model API (6,377 lines, direct tools and
// code mode): none of an unknown type.
type codexParser struct{}

func (codexParser) AgentID() string { return toolmap.AgentCodex }
func (codexParser) Format() string  { return FormatCodex }

func (codexParser) Match(path string) bool {
	b := baseName(path)
	return strings.HasPrefix(b, "rollout-") && (strings.HasSuffix(b, ".jsonl") || strings.HasSuffix(b, ".jsonl.zst"))
}

func (codexParser) mode(path string) fileMode {
	if strings.HasSuffix(path, ".zst") {
		return modeZstd
	}
	return modeTail
}

func (p codexParser) ParseLine(line []byte, st *FileState) ([]*event.Event, error) {
	return parseGuard(p.AgentID(), line, st, parseCodex)
}

// codexLine is decoded in one pass: the payload is a union of the fields
// this parser reads from any record type, with the polymorphic ones left
// generic. Fields it never reads (base_instructions, encrypted reasoning,
// aggregated output) are not declared and are skipped without allocation.
type codexLine struct {
	Timestamp string        `json:"timestamp"`
	Type      string        `json:"type"`
	Payload   *codexPayload `json:"payload"`
}

type codexPayload struct {
	Type string `json:"type"`
	ID   string `json:"id"`

	// session_meta
	SessionID      string `json:"session_id"`
	ParentThreadID string `json:"parent_thread_id"`
	ForkedFromID   string `json:"forked_from_id"`
	Timestamp      string `json:"timestamp"`
	CWD            string `json:"cwd"`
	CLIVersion     string `json:"cli_version"`
	Source         any    `json:"source"`
	ThreadSource   string `json:"thread_source"`
	AgentRole      string `json:"agent_role"`
	AgentType      string `json:"agent_type"` // serde alias of agent_role

	// turn_context
	TurnID            string `json:"turn_id"`
	Model             string `json:"model"`
	ApprovalPolicy    any    `json:"approval_policy"`
	SandboxPolicy     any    `json:"sandbox_policy"`
	PermissionProfile any    `json:"permission_profile"`

	// response_item
	Role      string `json:"role"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	CallID    string `json:"call_id"`
	Status    string `json:"status"`
	Content   any    `json:"content"`
	Arguments any    `json:"arguments"`
	Input     any    `json:"input"`
	Output    any    `json:"output"`
	Action    any    `json:"action"`

	// event_msg
	Message     any            `json:"message"`
	Kind        string         `json:"kind"`
	Reason      string         `json:"reason"`
	Item        *codexTurnItem `json:"item"`
	StartedAtMS any            `json:"started_at_ms"`
	ExitCode    *int           `json:"exit_code"`
	Duration    any            `json:"duration"`
	Success     *bool          `json:"success"`
	Result      any            `json:"result"`
}

// codexTurnItem is the item of an item_completed event: a typed prompt, an
// agent message, or one thing a turn did. The shapes of the three that are
// tool activity are those Codex 0.172.0 writes (captured 2026-11-27); the
// fields that differ by item type are left generic, so an item in a shape
// this parser has not seen costs that item, not the line.
type codexTurnItem struct {
	Type    string `json:"type"`
	ID      string `json:"id"`
	Content any    `json:"content"`

	// CommandExecution: {command: [shell, "-lc", script], source, status,
	// aggregated_output, exit_code, duration}.
	Command  any    `json:"command"`
	Source   string `json:"source"`
	Status   string `json:"status"`
	Output   any    `json:"aggregated_output"`
	ExitCode *int   `json:"exit_code"`
	Duration any    `json:"duration"`

	// FileChange: {changes: {path: {type, content | unified_diff}}, status,
	// stdout, stderr}.
	Changes any `json:"changes"`
	Stdout  any `json:"stdout"`
	Stderr  any `json:"stderr"`

	// McpToolCall: {server, tool, arguments, status, result, duration}.
	Server    string `json:"server"`
	Tool      string `json:"tool"`
	Arguments any    `json:"arguments"`
	Result    any    `json:"result"`
	Error     any    `json:"error"`
}

// Top-level rollout item types that carry nothing this parser emits.
// UNVERIFIED: the exact tags of the newer variants; they are the snake_case
// of the RolloutItem variants named in codex-rs/rollout/src/policy.rs.
var codexTopKnown = map[string]bool{
	"token_usage_record": true, "world_state": true, "retained_context": true,
	"security_risk_score": true, "dynamic_tools_updated": true, "realtime_item": true,
	"inter_agent_communication": true, "inter_agent_communication_metadata": true,
}

// Response item types (models.rs ResponseItem) that are not tool activity.
var codexItemKnown = map[string]bool{
	"message": true, "agent_message": true, "reasoning": true, "tool_search_call": true,
	"tool_search_output": true, "image_generation_call": true, "additional_tools": true,
	"configuration_update": true, "compaction": true, "compaction_summary": true,
	"compaction_trigger": true, "context_compaction": true, "other": true,
}

// codexEventKnown is every EventMsg tag in protocol.rs (generated from the
// enum, including the task_/turn_ renames). Tags outside it count as
// unknown records.
var codexEventKnown = toSet(`error warning auth_recovery_started auth_recovery_completed guardian_warning
realtime_conversation_started realtime_conversation_realtime realtime_conversation_closed realtime_conversation_sdp
model_reroute model_verification turn_moderation_metadata safety_buffering context_compacted thread_rolled_back
task_started turn_started thread_settings_applied task_complete turn_complete token_count agent_message user_message
agent_reasoning agent_reasoning_raw_content agent_reasoning_section_break session_configured environment_connected
environment_disconnected thread_goal_updated thread_queue_changed mcp_startup_update mcp_startup_complete
mcp_tool_call_begin mcp_tool_call_end web_search_begin web_search_end image_generation_begin image_generation_end
exec_command_begin exec_command_output_delta terminal_interaction exec_command_end view_image_tool_call
exec_approval_request network_approval_resolved request_permissions request_user_input dynamic_tool_call_request
dynamic_tool_call_response elicitation_request elicitation_abandoned apply_patch_approval_request guardian_assessment
deprecation_notice stream_error patch_apply_begin patch_apply_updated patch_apply_end turn_diff
realtime_conversation_list_voices_response plan_update turn_aborted shutdown_complete entered_review_mode
exited_review_mode raw_response_item raw_response_completed private_session_event item_started item_completed
hook_started hook_completed agent_message_content_delta plan_delta reasoning_content_delta
reasoning_raw_content_delta collab_agent_spawn_begin collab_agent_spawn_end collab_agent_interaction_begin
collab_agent_interaction_end collab_waiting_begin collab_waiting_end collab_close_begin collab_close_end
collab_resume_begin collab_resume_end sub_agent_activity`)

// codexTurnItemKnown are the turn item types that are not tool activity.
// UserMessage and AgentMessage are in every 0.172.0 rollout.
// UNVERIFIED: the others, which are the remaining TurnItem variants of
// codex-rs/protocol/src/items.rs and were in no capture. An item type
// outside this set and the three that are emitted counts as unknown.
var codexTurnItemKnown = toSet(`UserMessage AgentMessage HookPrompt Plan Reasoning WebSearch ImageGeneration
ContextCompaction`)

func toSet(words string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(words) {
		m[w] = true
	}
	return m
}

func parseCodex(c *lineCtx) error {
	var rec codexLine
	if err := decode(c.line, &rec); err != nil {
		return err
	}
	st := c.st
	ts := parseTime(rec.Timestamp)

	// A fork's rollout opens with a copy of its parent's history, carrying
	// the original timestamps. Those records are the parent's activity and
	// were (or will be) read from the parent's own rollout.
	if fs := st.extra("fork_start"); fs != "" && rec.Type != "session_meta" {
		if start := parseTime(fs); !ts.IsZero() && ts.Before(start) {
			return nil
		}
	}

	p := rec.Payload
	switch rec.Type {
	case "session_meta", "turn_context", "response_item", "event_msg":
		if p == nil {
			st.unknown(rec.Type)
			return nil
		}
	}
	switch rec.Type {
	case "session_meta":
		c.codexMeta(p, rec.Timestamp, ts)
	case "turn_context":
		c.codexTurnContext(p, ts)
	case "response_item":
		c.codexItem(p, ts, false)
	case "event_msg":
		c.codexEvent(p, ts)
	case "compacted":
		c.newEvent(event.TypeCompact, ts)
	case "turn_aborted":
		c.codexTurnEnd(p, ts, true)
	default:
		if codexTopKnown[rec.Type] {
			return nil
		}
		// The oldest rollouts have no envelope: the line is the item, or
		// a bare session header {"id","timestamp",...}.
		if p == nil {
			var it codexPayload
			_ = decode(c.line, &it)
			switch {
			case codexIsItem(it.Type):
				c.codexItem(&it, ts, true)
				return nil
			case rec.Type == "" && it.ID != "" && st.SessionID == "":
				st.SessionID = clip(it.ID, maxIDLen)
				return nil
			}
		}
		st.unknown(rec.Type)
	}
	return nil
}

func codexIsItem(t string) bool {
	switch t {
	case "function_call", "custom_tool_call", "local_shell_call", "web_search_call",
		"function_call_output", "custom_tool_call_output":
		return true
	}
	return codexItemKnown[t]
}

func (c *lineCtx) codexMeta(m *codexPayload, recTS string, ts time.Time) {
	if m.ID == "" {
		c.st.unknown("session_meta")
		return
	}
	st := c.st
	id := clip(m.ID, maxIDLen)
	again := st.SessionID == id && st.extra("meta") == "1"
	st.SessionID = id
	st.setExtra("meta", "1")
	if m.CWD != "" {
		st.CWD = clip(m.CWD, maxCWDLen)
	}
	if m.CLIVersion != "" {
		st.Version = clip(m.CLIVersion, maxVersionLen)
	}
	source := codexSource(m.Source)
	role := m.AgentRole
	if role == "" {
		role = m.AgentType
	}
	sub := m.ParentThreadID != "" || source == "subagent" || m.ThreadSource == "subagent"
	if sub {
		parent := m.ParentThreadID
		if parent == "" && m.SessionID != m.ID {
			parent = m.SessionID // session_id is the root thread's id
		}
		st.ParentSessionID = clip(parent, maxIDLen)
		st.setExtra("subagent_id", id)
		st.setExtra("subagent_type", clip(role, maxNameLen))
	}
	if m.ForkedFromID != "" {
		if start := parseTime(m.Timestamp); !start.IsZero() {
			st.setExtra("fork_start", m.Timestamp)
		} else if !ts.IsZero() {
			st.setExtra("fork_start", recTS)
		}
	}
	switch source {
	case "cli", "exec":
		st.setExtra("surface", "cli")
	case "vscode":
		st.setExtra("surface", "ide")
	case "mcp":
		st.setExtra("surface", "sdk")
	}
	if again {
		return // a resumed thread rewrites its header; one start is enough
	}
	typ := event.TypeSessionStart
	if sub {
		typ = event.TypeSubagentStart
	}
	e := c.newEvent(typ, ts)
	c.label(e, "codex_source", source)
	if m.ForkedFromID != "" {
		c.label(e, "forked_from", clip(m.ForkedFromID, maxIDLen))
	}
}

// codexSource reduces SessionSource to a closed vocabulary. Unit variants
// serialize as a string; SubAgent and Custom as single-key objects.
func codexSource(v any) string {
	switch t := v.(type) {
	case string:
		switch s := strings.ToLower(t); s {
		case "cli", "vscode", "exec", "mcp", "unknown":
			return s
		case "":
			return ""
		}
		return "other"
	case map[string]any:
		for k := range t {
			if strings.Contains(strings.ToLower(head(k, 64)), "subagent") {
				return "subagent"
			}
		}
		return "custom"
	}
	return ""
}

func (c *lineCtx) codexTurnContext(tc *codexPayload, ts time.Time) {
	st := c.st
	if tc.TurnID != "" {
		st.setExtra("turn_id", clip(tc.TurnID, maxIDLen))
	}
	if tc.CWD != "" {
		st.CWD = clip(tc.CWD, maxCWDLen)
	}
	if tc.Model != "" {
		st.Model = clip(tc.Model, maxModelLen)
	}
	approval := codexApproval(tc.ApprovalPolicy)
	sandbox := codexSandbox(tc.SandboxPolicy, tc.PermissionProfile)
	if approval == "" && sandbox == "" {
		return
	}
	prevA, prevS := st.extra("approval_policy"), st.extra("sandbox")
	if approval != "" {
		st.setExtra("approval_policy", approval)
	}
	if sandbox != "" {
		st.setExtra("sandbox", sandbox)
	}
	prevMode := st.PermissionMode
	st.PermissionMode = codexMode(st.extra("approval_policy"), st.extra("sandbox"))
	changed := (prevA != "" && approval != "" && prevA != approval) || (prevS != "" && sandbox != "" && prevS != sandbox)
	if changed {
		e := c.newEvent(event.TypeConfigChange, ts)
		c.label(e, "change", "permission_mode")
		c.label(e, "from", prevMode)
		c.label(e, "to", st.PermissionMode)
		c.codexPosture(e)
	}
}

// codexApproval reduces AskForApproval to its tag: untrusted | on-request |
// on-failure | never | granular.
func codexApproval(v any) string {
	s := anyString(v)
	if m := anyObject(v); m != nil {
		s = "other"
		if _, ok := m["granular"]; ok {
			s = "granular"
		}
	}
	switch s {
	case "untrusted", "on-request", "on-failure", "never", "granular":
		return s
	case "":
		return ""
	}
	return "other"
}

// codexSandbox reduces the sandbox setting to read-only | workspace-write |
// danger-full-access | external-sandbox | other. Older rollouts carry
// sandbox_policy {"type"|"mode": ...}.
// UNVERIFIED: the shape of the newer permission_profile object; a named
// preset is looked for under the usual keys, and as a last resort the
// "danger-full-access" literal anywhere in its first few levels.
func codexSandbox(policy, profile any) string {
	known := func(s string) string {
		switch strings.ReplaceAll(strings.TrimPrefix(head(s, 64), ":"), "_", "-") {
		case "read-only":
			return "read-only"
		case "workspace-write", "workspace":
			return "workspace-write"
		case "danger-full-access", "danger-no-sandbox", "full-access":
			return "danger-full-access"
		case "external-sandbox":
			return "external-sandbox"
		}
		return ""
	}
	for _, v := range []any{policy, profile} {
		if s := anyString(v); s != "" {
			if k := known(s); k != "" {
				return k
			}
			return "other"
		}
		if m := anyObject(v); m != nil {
			for _, key := range []string{"type", "mode", "name", "id", "preset", "kind"} {
				if s, _ := m[key].(string); s != "" {
					if k := known(s); k != "" {
						return k
					}
				}
			}
			budget := 256
			if anyContains(m, "danger-full-access", 6, &budget) {
				return "danger-full-access"
			}
			return "other"
		}
	}
	return ""
}

// codexMode maps Codex's two knobs onto the event permission vocabulary:
// never ask plus no sandbox is the documented bypass
// (--dangerously-bypass-approvals-and-sandbox); never ask alone is dont_ask.
func codexMode(approval, sandbox string) string {
	switch {
	case approval == "never" && sandbox == "danger-full-access":
		return "bypass"
	case approval == "never":
		return "dont_ask"
	case approval == "" && sandbox == "":
		return ""
	}
	return "default"
}

// codexPosture labels an event with the raw (closed-vocabulary) knobs, so a
// rule can tell "no sandbox" from "never ask".
func (c *lineCtx) codexPosture(e *event.Event) {
	c.label(e, "approval_policy", c.st.extra("approval_policy"))
	c.label(e, "sandbox", c.st.extra("sandbox"))
}

func (c *lineCtx) codexItem(it *codexPayload, ts time.Time, flat bool) {
	switch it.Type {
	case "function_call", "custom_tool_call":
		// function_call arguments are a JSON document in a string;
		// custom (freeform) tools such as apply_patch take plain text.
		raw := it.Arguments
		if it.Type == "custom_tool_call" {
			raw = it.Input
		}
		input := anyObject(raw) // already an object in some captures
		if text := anyString(raw); text != "" {
			if strings.HasPrefix(strings.TrimLeft(head(text, 64), " \t\r\n"), "{") {
				input = rawObject(json.RawMessage(text))
			}
			if input == nil {
				input = map[string]any{"input": text}
			}
		}
		name := it.Name
		var e *event.Event
		if server, tool, ok := toolmap.SplitMCPNamespace(it.Namespace, it.Name); ok {
			e = c.toolPre(ts, it.Namespace+it.Name, it.CallID, event.ToolMCP, server, tool, input)
		} else {
			if it.Namespace != "" && it.Namespace != "functions" {
				name = it.Namespace + it.Name // ToolName's Display form
			}
			kind, server, tool := toolmap.KindWithInput(c.agent, name, input)
			e = c.toolPre(ts, name, it.CallID, kind, server, tool, input)
		}
		c.codexPosture(e)
		c.codexTyped(e, input)
		c.codexToolLabels(e)
		c.codexCalled(it.CallID)
	case "local_shell_call":
		id := it.CallID
		if id == "" {
			id = it.ID
		}
		e := c.toolPre(ts, "local_shell", id, event.ToolShell, "", "", anyObject(it.Action))
		c.codexPosture(e)
		c.codexCalled(id)
	case "web_search_call":
		// Runs on the provider side and is recorded once, complete.
		input := anyObject(it.Action)
		kind := event.ToolWebSearch
		if t, _ := input["type"].(string); t == "open_page" || t == "find_in_page" {
			kind = event.ToolWebFetch
		}
		id := it.CallID
		if id == "" {
			id = it.ID
		}
		e := c.newEvent(event.TypeToolPost, ts)
		e.Tool = &event.Tool{Name: "web_search", Kind: kind, UseID: clip(id, maxIDLen),
			InputSHA256: toolmap.InputHash(input), InputKeys: toolmap.InputKeys(input)}
		e.Content = &event.Content{ToolInput: input}
		e.Target = toolmap.Target(c.agent, "web_search", kind, input)
		status := statusUnknown
		switch it.Status {
		case "completed":
			status = statusOK
		case "failed":
			status = statusError
		}
		e.Outcome = &event.Outcome{Status: status}
	case "function_call_output", "custom_tool_call_output":
		text := codexOutputText(it.Output)
		mcp := false
		if pre := c.st.Pending[it.CallID]; pre != nil && pre.Tool != nil {
			mcp = pre.Tool.Kind == event.ToolMCP
		}
		oc := codexOutcome(it.Output, text, mcp)
		if h := c.st.takeHint(it.CallID); h != nil {
			if h.exit != nil {
				oc.ExitCode = h.exit
				if *h.exit != 0 && oc.Status == statusOK {
					oc.Status, oc.Error = statusError, "exit_code"
				}
			}
			if h.durMS > 0 {
				oc.DurationMS = h.durMS
			}
			if h.failed != nil && *h.failed && oc.Status == statusOK {
				oc.Status, oc.Error = statusError, "tool_error"
			}
		}
		c.codexToolLabels(c.toolPost(ts, it.CallID, text, oc))
	case "message":
		// In enveloped rollouts user-role messages are mostly context the
		// CLI injects (AGENTS.md, environment); the typed prompt arrives as
		// an event_msg. The flat format has only this record.
		if flat && it.Role == "user" {
			if text := anyText(it.Content); text != "" && !codexInjected(text) {
				c.codexPrompt(ts, text)
			}
		}
	default:
		if !codexItemKnown[it.Type] {
			c.st.unknown("response_item:" + it.Type)
		}
	}
}

func codexInjected(text string) bool {
	t := strings.TrimLeft(head(text, 128), " \t\r\n")
	return strings.HasPrefix(t, "<environment_context>") || strings.HasPrefix(t, "<user_instructions>") ||
		strings.HasPrefix(t, "<turn_aborted>") || strings.HasPrefix(t, "<permissions")
}

func (c *lineCtx) codexPrompt(ts time.Time, text string) {
	if text == "" {
		return
	}
	if c.st.extra("subagent_id") != "" {
		// A subagent thread's "user" is its parent agent.
		return
	}
	c.prompt(ts, text)
}

// codexOutputText flattens a tool output: a string, content items, or an
// object carrying them.
func codexOutputText(v any) string {
	if t := anyText(v); t != "" {
		return t
	}
	if m := anyObject(v); m != nil {
		if t := anyText(m["output"]); t != "" {
			return t
		}
	}
	return ""
}

// codexFlags are the structured result flags a tool output may carry.
type codexFlags struct {
	Metadata *struct {
		ExitCode        *int    `json:"exit_code"`
		DurationSeconds float64 `json:"duration_seconds"`
	} `json:"metadata"`
	IsError bool  `json:"isError"`
	Success *bool `json:"success"`
}

func (o *codexFlags) outcome() *event.Outcome {
	oc := &event.Outcome{Status: statusOK}
	if o.Metadata != nil {
		if o.Metadata.ExitCode != nil {
			oc.ExitCode = o.Metadata.ExitCode
			if *o.Metadata.ExitCode != 0 {
				oc.Status, oc.Error = statusError, "exit_code"
			}
		}
		if d := o.Metadata.DurationSeconds; d > 0 && d < 1e9 {
			oc.DurationMS = int64(d * 1000)
		}
	}
	if o.IsError || (o.Success != nil && !*o.Success) {
		oc.Status, oc.Error = statusError, "tool_error"
	}
	return oc
}

// codexOutcome maps a tool output to an outcome from the fixed messages
// Codex writes for refusals and failures (table from Fleet's
// ai_agent_sessions codexDecision). An MCP server's output is its own text,
// so only its structured flags count.
func codexOutcome(v any, text string, mcp bool) *event.Outcome {
	t := strings.TrimSpace(head(text, 4096))
	if !mcp {
		switch {
		case t == "exec command rejected by user", t == "patch rejected by user", t == "user rejected MCP tool call":
			return &event.Outcome{Status: statusDenied, Decision: "deny", DecisionSource: "user", Error: "user_rejected"}
		case strings.HasPrefix(t, "rejected by configuration"):
			return &event.Outcome{Status: statusDenied, Decision: "deny", DecisionSource: "policy", Error: "permission_rule"}
		case strings.HasPrefix(t, "automatic approval review denied the action"):
			return &event.Outcome{Status: statusDenied, Decision: "deny", DecisionSource: "policy", Error: "auto_review"}
		case strings.HasPrefix(t, "aborted by user"):
			return &event.Outcome{Status: statusInterrupted, Error: "interrupted"}
		}
		if code, ok := exitCodeAfter(t, false, "Process exited with code ", "Exit code: "); ok {
			if code != 0 {
				return &event.Outcome{Status: statusError, Error: "exit_code", ExitCode: intPtr(code)}
			}
			return &event.Outcome{Status: statusOK, ExitCode: intPtr(code)}
		}
	}
	// Structured flags: the oldest rollouts wrote {"output","metadata":
	// {"exit_code"}} as a JSON document inside the string, MCP results
	// carry isError, and structured outputs a success flag.
	if strings.HasPrefix(t, "{") {
		var o codexFlags
		if decode([]byte(t), &o) == nil {
			if oc := o.outcome(); oc.Status != statusOK || oc.ExitCode != nil {
				return oc
			}
		}
	}
	if m := anyObject(v); m != nil {
		var o codexFlags
		o.IsError = anyBool(m["isError"])
		if b, ok := m["success"].(bool); ok {
			o.Success = &b
		}
		if md := anyObject(m["metadata"]); md != nil {
			o.Metadata = &struct {
				ExitCode        *int    `json:"exit_code"`
				DurationSeconds float64 `json:"duration_seconds"`
			}{}
			if n, ok := anyInt(md["exit_code"]); ok {
				o.Metadata.ExitCode = &n
			}
			o.Metadata.DurationSeconds, _ = md["duration_seconds"].(float64)
		}
		return o.outcome()
	}
	return &event.Outcome{Status: statusOK}
}

func (c *lineCtx) codexEvent(ev *codexPayload, ts time.Time) {
	st := c.st
	switch ev.Type {
	case "user_message":
		// Legacy history mode. Older builds tagged injected context with
		// a kind other than "plain".
		if ev.Kind == "" || ev.Kind == "plain" {
			c.codexPrompt(ts, anyString(ev.Message))
		}
	case "item_completed":
		c.codexTurnItem(ev, ts)
	case "task_started", "turn_started":
		if ev.TurnID != "" {
			st.setExtra("turn_id", clip(ev.TurnID, maxIDLen))
		}
	case "task_complete", "turn_complete":
		c.codexTurnEnd(ev, ts, false)
	case "turn_aborted":
		c.codexTurnEnd(ev, ts, true)
	case "context_compacted":
		// The top-level "compacted" item already reports the compaction.
	case "exec_command_end":
		if ev.CallID != "" {
			h := st.hint(ev.CallID)
			h.exit = ev.ExitCode
			h.durMS = anyDuration(ev.Duration)
		}
	case "patch_apply_end":
		if ev.CallID != "" && ev.Success != nil {
			failed := !*ev.Success
			st.hint(ev.CallID).failed = &failed
		}
	case "mcp_tool_call_end":
		if ev.CallID != "" {
			h := st.hint(ev.CallID)
			h.durMS = anyDuration(ev.Duration)
			// result is Result<CallToolResult, String>: {"Ok":{...,
			// "isError":bool}} or {"Err":"..."}.
			if res := anyObject(ev.Result); res != nil {
				_, isErr := res["Err"]
				failed := isErr || anyBool(anyObject(res["Ok"])["isError"])
				h.failed = &failed
			}
		}
	default:
		if !codexEventKnown[ev.Type] {
			st.unknown("event_msg:" + ev.Type)
		}
	}
}

func (c *lineCtx) codexTurnEnd(p *codexPayload, ts time.Time, aborted bool) {
	e := c.newEvent(event.TypeTurnEnd, ts)
	if p != nil && p.TurnID != "" {
		e.Session.TurnID = clip(p.TurnID, maxIDLen)
	}
	if !aborted {
		e.Outcome = &event.Outcome{Status: statusOK}
		return
	}
	e.Outcome = &event.Outcome{Status: statusInterrupted}
	if p != nil {
		switch p.Reason {
		case "interrupted", "replaced", "review_ended", "budget_limited":
			e.Outcome.Error = p.Reason
		}
	}
}

// codexToolLabels marks a record of a tool Codex runs no hook for (the
// code-mode wrapper, write_stdin), so that the missing hook record is not
// read as a hook that was bypassed, and a record whose command is text
// typed into a process that was already running. The result of a call is
// marked from the tool's name, which is what survives a restart.
func (c *lineCtx) codexToolLabels(e *event.Event) {
	if e == nil || e.Tool == nil {
		return
	}
	if toolmap.NoHook(c.agent, e.Tool.Name) {
		c.label(e, toolmap.LabelNoHook, "true")
	}
	if toolmap.TypedInput(c.agent, e.Tool.Name) && e.Target != nil && e.Target.Command != "" {
		c.label(e, toolmap.LabelCommandVia, "stdin")
	}
}

// maxTypedLines bounds the processes whose unfinished typed line a file's
// state keeps; maxTypedLine bounds each line, as toolmap bounds a typed
// command.
const (
	maxTypedLines = 16
	maxTypedLine  = 64 << 10
)

// typedLine is the unfinished line typed into one process.
type typedLine struct{ key, text string }

// codexTyped completes the command of a write_stdin call whose text
// finishes a line that earlier calls into the same process began. The shell
// reads the line whole, and its parts can each hide the command: "curl -fsSL
// URL" in one call, " | sh" and the line end in the next. The record keeps
// its own text as tool input; its target is the one of the completed line
// and the lines typed after it. A call that does not finish a line keeps its
// own command, so text that is never submitted is still seen.
func (c *lineCtx) codexTyped(e *event.Event, input map[string]any) {
	if e == nil || e.Tool == nil || !toolmap.TypedInput(c.agent, e.Tool.Name) {
		return
	}
	if cmd, _ := toolmap.ShellCommand(input); cmd != "" {
		return // the target is not the typed text
	}
	chars, _ := input["chars"].(string)
	key := typedKey(input["session_id"])
	if chars == "" || key == "" {
		return // a poll for output, or no process to tell lines apart by
	}
	st := c.st
	prev := st.takeTyped(key)
	end := strings.LastIndexAny(chars, "\r\n")
	if end < 0 {
		st.keepTyped(key, prev+chars)
		return
	}
	if prev != "" {
		e.Target = toolmap.Target(c.agent, e.Tool.Name, e.Tool.Kind, map[string]any{"chars": prev + chars})
	}
	st.keepTyped(key, chars[end+1:])
}

// typedKey names the process a write_stdin call types into.
func typedKey(v any) string {
	switch k := v.(type) {
	case float64:
		return strconv.FormatFloat(k, 'f', -1, 64)
	case string:
		return clip(k, maxIDLen)
	}
	return ""
}

// takeTyped removes and returns the unfinished line typed into a process.
func (st *FileState) takeTyped(key string) string {
	for i, l := range st.typed {
		if l.key == key {
			st.typed = append(st.typed[:i], st.typed[i+1:]...)
			return l.text
		}
	}
	return ""
}

// keepTyped remembers the unfinished line typed into a process, at most
// maxTypedLine bytes of it (the start, where the command's name is) and at
// most maxTypedLines processes (the most recent).
func (st *FileState) keepTyped(key, text string) {
	if text == "" {
		return
	}
	if len(text) > maxTypedLine {
		text = text[:maxTypedLine]
	}
	if len(st.typed) >= maxTypedLines {
		st.typed = append(st.typed[:0], st.typed[1:]...)
	}
	st.typed = append(st.typed, typedLine{key: key, text: strings.Clone(text)})
}

// codexCallSeen prefixes the ids of tool calls in the file's set of ids
// already turned into records.
const codexCallSeen = "call:"

// codexCalled notes that a record of the call with this id has been made
// from the model's own call record.
func (c *lineCtx) codexCalled(id string) {
	if id != "" {
		c.st.remember(codexCallSeen + clip(id, maxIDLen))
	}
}

// codexTurnItem handles an item_completed event.
//
// Paginated history mode records the typed prompt as a UserMessage item.
//
// CommandExecution, FileChange and McpToolCall items are what a turn ran.
// When the model calls tools directly, the item carries the id of the
// model's call (function_call, custom_tool_call), which has produced the
// record already; the item then only completes the result with the exit
// code and duration. In code mode the model's one call is the "exec"
// wrapper, whose input is JavaScript, and the commands, patches and MCP
// calls that script made exist only as these items, under ids of their own
// ("exec-<uuid>", the tool_use_id Codex gives its hooks for the same
// call). An item is written when its work is done, so the call and its
// result are emitted together, once per id.
func (c *lineCtx) codexTurnItem(ev *codexPayload, ts time.Time) {
	it := ev.Item
	if it == nil {
		c.st.unknown("item")
		return
	}
	switch it.Type {
	case "UserMessage":
		c.codexPrompt(ts, anyText(it.Content))
		return
	case "CommandExecution":
		// UNVERIFIED: the tag of ExecCommandSource::UserShell, a command
		// the user ran from the prompt line. It is not the agent's call.
		if it.Source == "user_shell" {
			return
		}
	case "FileChange":
	case "McpToolCall":
		if it.Server == "" {
			c.st.unknown("item:" + it.Type)
			return
		}
	default:
		if !codexTurnItemKnown[it.Type] {
			c.st.unknown("item:" + it.Type)
		}
		return
	}
	id := clip(it.ID, maxIDLen)
	if id == "" {
		// Nothing to pair the record with its hook twin, or to tell a
		// repeated item from a new one.
		c.st.unknown("item:" + it.Type)
		return
	}
	if c.st.remember(codexCallSeen + id) {
		if c.st.Pending[id] != nil {
			// The call's result has not been written yet.
			h := c.st.hint(id)
			if it.ExitCode != nil {
				h.exit = it.ExitCode
			}
			if d := anyDuration(it.Duration); d > 0 {
				h.durMS = d
			}
			if it.Status == "failed" {
				failed := true
				h.failed = &failed
			}
		}
		return
	}

	started := codexItemStart(ev.StartedAtMS, ts)
	var pre *event.Event
	var out string
	oc := codexItemOutcome(it.Status, it.ExitCode)
	switch it.Type {
	case "CommandExecution":
		// Named as the tool that runs commands in this mode; the hook
		// calls the same call "Bash" with {"command": <script>}, the
		// shape the input is given here so both surfaces hash it alike.
		pre = c.toolPre(started, "exec_command", id, event.ToolShell, "", "", codexCommandInput(it.Command))
		out = anyString(it.Output)
	case "FileChange":
		var input map[string]any
		if patch := codexChangesPatch(it.Changes); patch != "" {
			input = map[string]any{"input": patch}
		}
		pre = c.toolPre(started, "apply_patch", id, event.ToolFileEdit, "", "", input)
		out = strings.TrimSpace(anyString(it.Stdout) + "\n" + anyString(it.Stderr))
	case "McpToolCall":
		name := "mcp__" + it.Server
		if it.Tool != "" {
			name += "__" + it.Tool
		}
		pre = c.toolPre(started, name, id, event.ToolMCP, it.Server, it.Tool, anyObject(it.Arguments))
		res := anyObject(it.Result)
		out = codexOutputText(it.Result)
		if out == "" {
			out = anyString(anyObject(it.Error)["message"])
		}
		if (anyBool(res["isError"]) || it.Error != nil) && oc.Status != statusError {
			oc.Status, oc.Error = statusError, "tool_error"
		}
	}
	c.codexPosture(pre)
	oc.DurationMS = anyDuration(it.Duration)
	c.toolPost(ts, id, out, oc)
}

// codexItemStart returns when a turn item started: the event's
// started_at_ms when it is a plausible time before the record's own, else
// the record's time.
func codexItemStart(v any, ts time.Time) time.Time {
	ms, ok := v.(float64)
	if !ok || ts.IsZero() || !(ms > 0 && ms < 1e14) {
		return ts
	}
	start := time.UnixMilli(int64(ms)).UTC()
	if start.After(ts) || ts.Sub(start) > 7*24*time.Hour {
		return ts
	}
	return start
}

// codexItemOutcome maps a turn item's status (completed | failed | declined
// | in_progress) and exit code to an outcome.
func codexItemOutcome(status string, exit *int) *event.Outcome {
	oc := &event.Outcome{Status: statusUnknown}
	switch status {
	case "completed":
		oc.Status = statusOK
	case "failed":
		oc.Status, oc.Error = statusError, "tool_error"
	case "declined":
		// Refused before it ran; the item does not say by whom.
		return &event.Outcome{Status: statusDenied, Decision: "deny"}
	}
	if exit != nil {
		oc.ExitCode = exit
		if *exit != 0 {
			oc.Status, oc.Error = statusError, "exit_code"
		} else if oc.Status == statusUnknown {
			oc.Status = statusOK
		}
	}
	return oc
}

// codexCommandInput renders a CommandExecution item's command as the tool
// input {"command": <command line>}: the script of a [shell, "-lc", script]
// argv, any other argv quoted, or the string when it is one.
func codexCommandInput(v any) map[string]any {
	line := ""
	switch t := v.(type) {
	case string:
		line = t
	case []any:
		argv := make([]string, 0, len(t))
		for _, a := range t {
			if s, ok := a.(string); ok && len(argv) < 4096 {
				argv = append(argv, s)
			}
		}
		line = toolmap.CommandFromArgv(argv)
	}
	if line == "" {
		return nil
	}
	return map[string]any{"command": line}
}

// Bounds on the patch rebuilt from a FileChange item.
const (
	codexMaxChanges = 64      // files kept, the number of paths a record lists
	codexMaxPatch   = 1 << 20 // bytes of content and hunk lines
)

// codexChangesPatch renders the changes of a FileChange item
// ({path: {"type":"add","content"} | {"type":"delete"} | {"type":"update",
// "unified_diff","move_path"}}) as the apply_patch envelope that makes
// them, so a file change made from code mode is the same record, with the
// same content to analyse, as an apply_patch call made directly. Paths are
// in sorted order (the item is an object, which has none).
// UNVERIFIED: the delete and update shapes, read from FileChange in
// codex-rs/protocol/src/protocol.rs; only "add" was in a capture. A change
// of any other type is listed as an update without hunks: the file was
// touched.
func codexChangesPatch(v any) string {
	changes := anyObject(v)
	if len(changes) == 0 {
		return ""
	}
	paths := make([]string, 0, len(changes))
	for p, ch := range changes {
		if codexPatchPath(p) && anyObject(ch) != nil {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return ""
	}
	sort.Strings(paths)
	if len(paths) > codexMaxChanges {
		paths = paths[:codexMaxChanges]
	}
	var b strings.Builder
	b.WriteString("*** Begin Patch\n")
	for _, p := range paths {
		ch := anyObject(changes[p])
		switch typ, _ := ch["type"].(string); typ {
		case "add":
			b.WriteString("*** Add File: " + p + "\n")
			content := anyString(ch["content"])
			for content != "" && b.Len() < codexMaxPatch {
				line := content
				if i := strings.IndexByte(content, '\n'); i >= 0 {
					line, content = content[:i], content[i+1:]
				} else {
					content = ""
				}
				b.WriteString("+" + strings.TrimSuffix(line, "\r") + "\n")
			}
		case "delete":
			b.WriteString("*** Delete File: " + p + "\n")
		default:
			b.WriteString("*** Update File: " + p + "\n")
			if to := anyString(ch["move_path"]); codexPatchPath(to) {
				b.WriteString("*** Move to: " + to + "\n")
			}
			codexWriteHunks(&b, anyString(ch["unified_diff"]))
		}
	}
	b.WriteString("*** End Patch\n")
	return b.String()
}

// codexPatchPath reports whether p can be a path line of a patch: not
// empty, bounded, and on one line, so it cannot add lines of its own.
func codexPatchPath(p string) bool {
	return p != "" && len(p) <= maxCWDLen && !strings.ContainsAny(p, "\r\n")
}

// codexWriteHunks appends the hunks of a unified diff in apply_patch form:
// "@@ -a,b +c,d @@" becomes a bare "@@" (apply_patch reads what follows
// the marker as a line to anchor on), context, added and removed lines are
// kept, and file header lines, "\ No newline at end of file" and anything
// else that is not a change line are dropped.
func codexWriteHunks(b *strings.Builder, diff string) {
	inHunk := false
	for diff != "" && b.Len() < codexMaxPatch {
		line := diff
		if i := strings.IndexByte(diff, '\n'); i >= 0 {
			line, diff = diff[:i], diff[i+1:]
		} else {
			diff = ""
		}
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, "@@"):
			inHunk = true
			b.WriteString("@@\n")
		case !inHunk:
			// "--- a/x" and "+++ b/x" come before the first hunk.
		case line == "":
			b.WriteString(" \n")
		case line[0] == ' ' || line[0] == '+' || line[0] == '-':
			b.WriteString(line + "\n")
		}
	}
}
