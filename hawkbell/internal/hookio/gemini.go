package hookio

import (
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
)

// gemini implements the Gemini CLI hook wire
// (google-gemini/gemini-cli docs/hooks/reference.md and
// packages/core/src/hooks/types.ts): every payload carries session_id,
// transcript_path, cwd, hook_event_name and an ISO 8601 timestamp; tool
// events add tool_name, tool_input and, for MCP tools, mcp_context.
type gemini struct{}

func (gemini) id() string      { return "gemini" }
func (gemini) agentID() string { return AgentGemini }

var geminiTypes = map[string]string{
	"SessionStart":        event.TypeSessionStart,
	"SessionEnd":          event.TypeSessionEnd,
	"BeforeAgent":         event.TypePromptSubmit,
	"AfterAgent":          event.TypeTurnEnd,
	"BeforeTool":          event.TypeToolPre,
	"AfterTool":           event.TypeToolPost,
	"PreCompress":         event.TypeCompact,
	"Notification":        event.TypeNotification,
	"BeforeModel":         event.TypeNotification,
	"AfterModel":          event.TypeNotification,
	"BeforeToolSelection": event.TypeNotification,
}

func (g gemini) build(p obj, env map[string]string, raw []byte) ([]*event.Event, *Request, error) {
	name := p.str("hook_event_name")
	if name == "" {
		name = envGet(env, EnvHookEvent)
	}
	name, _ = cleanID(name, 64)
	req := &Request{AgentID: AgentGemini, EventName: name, Raw: p}
	if name == "" {
		return nil, req, ErrNoEvent
	}
	typ, known := geminiTypes[name]
	ev := newEvent(AgentGemini, typ, name, raw)
	if !known {
		unknownEvent(ev)
	}
	// Hooks run with GEMINI_SESSION_ID, GEMINI_CWD and GEMINI_PROJECT_DIR
	// set (docs/hooks/index.md, Environment variables).
	s := sessionFields{
		id:         p.str("session_id"),
		cwd:        p.str("cwd"),
		transcript: p.str("transcript_path"),
		projectDir: envGet(env, "GEMINI_PROJECT_DIR"),
	}
	if s.id == "" {
		s.id = envGet(env, "GEMINI_SESSION_ID")
	}
	if s.cwd == "" {
		s.cwd = envGet(env, "GEMINI_CWD")
	}
	switch name {
	case "BeforeModel", "AfterModel", "BeforeToolSelection":
		s.model = p.sub("llm_request").str("model")
	}
	applySession(ev, s)

	switch name {
	case "SessionStart":
		enumLabel(ev, "session_source", p.str("source"))
	case "SessionEnd":
		enumLabel(ev, "end_reason", p.str("reason"))
	case "BeforeAgent":
		setPrompt(ev, p.str("prompt"))
		req.Blocking = true
	case "AfterAgent":
		// The prompt is repeated here; it was already reported (and
		// scanned) at BeforeAgent, so only the response is taken.
		ev.Content.ToolOutput = p.str("prompt_response")
	case "BeforeTool":
		g.tool(ev, p)
		req.Blocking = true
	case "AfterTool":
		g.tool(ev, p)
		resp := p.sub("tool_response")
		if len(resp) > 0 {
			setOutput(ev, map[string]any(resp))
		}
		// tool_response is {llmContent, returnDisplay, error?}; a present,
		// non-empty error marks the failure. A shell command that exits
		// non-zero has no error: only the text for the model says so.
		if errv, has := resp.raw("error"); has && leafText(errv) != "" {
			ev.Outcome = failure(ev, leafText(errv), false)
		} else if p.str("tool_name") == geminiShellTool {
			ev.Outcome = geminiShellOutcome(resp)
		} else {
			ev.Outcome = &event.Outcome{Status: "ok"}
		}
	case "PreCompress":
		// Gemini CLI runs this hook before every model request, ahead of
		// its own check of whether the history is long enough to compress
		// (trigger "auto"); only "manual", the /compress command, says a
		// compression is really being attempted. Anything else is kept as
		// a plain notification, so that an installation which still has
		// this hook registered does not report a compaction per request.
		trigger := p.str("trigger")
		enumLabel(ev, "compact_trigger", trigger)
		if trigger == "manual" {
			label(ev, "compact_phase", "pre")
		} else {
			ev.Type = event.TypeNotification
		}
	case "Notification":
		nt := p.str("notification_type")
		enumLabel(ev, "notification_type", nt)
		if nt == "ToolPermission" {
			// The CLI is asking the user to approve a tool: the same moment
			// as Claude Code's PermissionRequest, though a hook cannot
			// answer it here ("cannot block alerts or grant permissions").
			ev.Type = event.TypePermissionDecision
			ev.Outcome = &event.Outcome{Decision: "ask", DecisionSource: "policy"}
			g.permission(ev, p.sub("details"))
		}
	}
	return []*event.Event{ev}, req, nil
}

// permission records what a ToolPermission notification is asking about.
// details is not the tool call: it is the confirmation dialog the CLI is
// about to show, and its "type" says which dialog and so which keys follow
// (seen in Gemini CLI 0.71.1):
//
//	exec  command, rootCommand                     the shell tool
//	edit  fileName, filePath, fileDiff, contents   write_file and replace
//	mcp   serverName, toolName, toolDisplayName    an MCP tool
//	info  prompt, urls                             web_fetch and others
//
// The tool is described by kind only. The dialog names neither the tool nor
// its arguments, so no tool name and no input digest is recorded; the
// BeforeTool event of the same call has both, and the content of an edit
// with it. Other dialog types carry nothing a rule reads and are left as a
// bare decision.
func (gemini) permission(ev *event.Event, d obj) {
	switch d.str("type") {
	case "exec":
		ev.Tool = &event.Tool{Kind: event.ToolShell}
		ev.Target = toolmap.Target(AgentGemini, "", event.ToolShell, map[string]any{"command": d.str("command")})
	case "edit":
		// One dialog serves a new file and a change to an existing one.
		ev.Tool = &event.Tool{Kind: event.ToolFileEdit}
		ev.Target = toolmap.Target(AgentGemini, "", event.ToolFileEdit, map[string]any{"file_path": d.str("filePath")})
	case "mcp":
		t := &event.Tool{Kind: event.ToolMCP}
		t.MCPServer, _ = cleanID(d.str("serverName"), maxName)
		t.MCPTool, _ = cleanID(d.str("toolName"), maxName)
		ev.Tool = t
	case "info":
		// Several tools raise this dialog, so no kind is claimed; the
		// addresses are read the way a fetch's are.
		in := map[string]any{"prompt": d.str("prompt")}
		if urls := d.arr("urls"); len(urls) > 0 {
			in["urls"] = urls
		}
		ev.Target = toolmap.Target(AgentGemini, "", event.ToolWebFetch, in)
	}
}

func (gemini) tool(ev *event.Event, p obj) {
	args, _ := p.raw("tool_input")
	setTool(ev, AgentGemini, p.str("tool_name"), args, "")
	// mcp_context is present only for MCP tools and names the server and
	// the server's own tool name. It is authoritative: the mcp_<server>_<tool>
	// tool name cannot be split reliably when a server name contains "_".
	mc := p.sub("mcp_context")
	if len(mc) > 0 {
		forceKind(ev, event.ToolMCP)
		if s, _ := cleanID(mc.str("server_name"), maxName); s != "" {
			ev.Tool.MCPServer = s
		}
		if t, _ := cleanID(mc.str("tool_name"), maxName); t != "" {
			ev.Tool.MCPTool = t
		}
	}
	// A tail call replaces the tool the model asked for; keep the original.
	label(ev, "original_request", p.str("original_request_name"))
}

// geminiReply is Gemini's flat decision object.
type geminiReply struct {
	Decision      string `json:"decision"`
	Reason        string `json:"reason,omitempty"`
	SystemMessage string `json:"systemMessage,omitempty"`
}

func (gemini) respond(req *Request, d Decision) ([]byte, []byte, int) {
	if !req.Blocking {
		return proceed()
	}
	msg := reason(d)
	switch req.EventName {
	case "BeforeTool", "BeforeAgent":
		switch d.Action {
		case ActionDeny:
			// Exit 0 with decision "deny" is the documented preferred form
			// ("Preferred code for all logic, including intentional
			// blocks"); the reason goes to the agent as a tool error.
			return jsonLine(geminiReply{Decision: "deny", Reason: msg}), nil, 0
		case ActionAsk:
			// The hooks reference lists allow, deny and block only, so by
			// default an ask is a warning that lets the action go on. That
			// is hawkbell's choice, not a limit of the agent: Gemini CLI
			// 0.71.1 honours an undocumented decision "ask" on BeforeTool.
			// It then shows its own confirmation dialog, even under
			// --yolo, with systemMessage as the text. In a headless run
			// (-p) that dialog waits for an answer nobody can give, which
			// is why the caller has to opt in (Decision.Confirm) and must
			// not for an ask that only stands in for a missing verdict.
			// Such an ask names no rule, and without a rule the warning
			// is sent whatever Confirm says. A prompt has no such dialog.
			if d.Confirm && d.RuleID != "" && req.EventName == "BeforeTool" {
				return jsonLine(geminiReply{Decision: "ask", SystemMessage: msg}), nil, 0
			}
			return warn(msg)
		case ActionAllow:
			if req.EventName == "BeforeTool" {
				return jsonLine(geminiReply{Decision: "allow"}), nil, 0
			}
		}
	}
	return proceed()
}

func (gemini) events() []HookEvent {
	// Gemini runs hooks synchronously (no background option). The model
	// hooks (BeforeModel, AfterModel, BeforeToolSelection) are left out:
	// AfterModel fires per streamed chunk and all three carry whole LLM
	// requests, which is cost without detection value here. PreCompress is
	// left out too: the CLI runs it before every model request, compressing
	// or not (see build), so registering it costs one hook process per
	// request to learn nothing. A compression the user asks for with
	// /compress is therefore not reported from hooks.
	return []HookEvent{
		{Name: "SessionStart"},
		{Name: "BeforeAgent", Blocking: true},
		{Name: "BeforeTool", Blocking: true},
		{Name: "AfterTool"},
		{Name: "AfterAgent"},
		{Name: "Notification"},
		{Name: "SessionEnd"},
	}
}
