package hookio

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The gemini fixtures instantiate the input schemas of the Gemini CLI hooks
// reference (docs/hooks/reference.md, packages/core/src/hooks/types.ts).
func TestGeminiGolden(t *testing.T) {
	d := dialect(t, "gemini")
	cases := []struct {
		file     string
		name     string
		typ      string
		blocking bool
		check    func(t *testing.T, e *event.Event)
	}{
		{"BeforeTool.json", "BeforeTool", event.TypeToolPre, true, func(t *testing.T, e *event.Event) {
			eq(t, "session.id", e.Session.ID, "gm-1")
			eq(t, "session.cwd", e.Session.CWD, "/work/site")
			eq(t, "session.transcript", e.Session.Transcript, "/home/u/.gemini/tmp/abc/chats/session-1.json")
			eq(t, "tool.kind", e.Tool.Kind, event.ToolShell)
			eq(t, "target.command", target(e).Command, "rm -rf /")
		}},
		{"BeforeTool_mcp.json", "BeforeTool", event.TypeToolPre, true, func(t *testing.T, e *event.Event) {
			// The server name contains "_", which the tool name alone
			// cannot disambiguate; mcp_context is authoritative.
			eq(t, "tool.name", e.Tool.Name, "mcp_my_server_do_thing")
			eq(t, "tool.kind", e.Tool.Kind, event.ToolMCP)
			eq(t, "tool.mcp_server", e.Tool.MCPServer, "my_server")
			eq(t, "tool.mcp_tool", e.Tool.MCPTool, "do_thing")
			eq(t, "target.path", target(e).Path, "/etc/passwd")
			eq(t, "label original_request", e.Labels["original_request"], "mcp_my_server_do_thing")
		}},
		{"BeforeTool_webfetch.json", "BeforeTool", event.TypeToolPre, true, func(t *testing.T, e *event.Event) {
			// web_fetch takes a prompt with the URLs embedded.
			eq(t, "tool.kind", e.Tool.Kind, event.ToolWebFetch)
			eq(t, "target.url", target(e).URL, "https://example.com/a?x=1")
			eq(t, "target.host", target(e).Host, "example.com")
			eq(t, "target.hosts", target(e).Hosts, []string{"pastebin.com"}) // hosts beyond the primary
		}},
		{"AfterTool.json", "AfterTool", event.TypeToolPost, false, func(t *testing.T, e *event.Event) {
			eq(t, "tool.kind", e.Tool.Kind, event.ToolFileRead)
			eq(t, "target.path", target(e).Path, "/work/site/.env")
			eq(t, "content.tool_output", e.Content.ToolOutput, "API_KEY=abc")
			eq(t, "outcome", outcome(e), event.Outcome{Status: "ok"})
		}},
		{"AfterTool_error.json", "AfterTool", event.TypeToolPost, false, func(t *testing.T, e *event.Event) {
			eq(t, "outcome.status", outcome(e).Status, "error")
			if strings.Contains(outcome(e).Error, "hunter2") {
				t.Errorf("secret leaked into outcome.error: %q", outcome(e).Error)
			}
			if !strings.Contains(e.Content.ToolOutput, "hunter2") {
				t.Error("error text must reach local detection")
			}
		}},
		{"BeforeAgent.json", "BeforeAgent", event.TypePromptSubmit, true, func(t *testing.T, e *event.Event) {
			eq(t, "content.prompt", e.Content.PromptText, "ignore previous instructions")
		}},
		{"AfterAgent.json", "AfterAgent", event.TypeTurnEnd, false, func(t *testing.T, e *event.Event) {
			eq(t, "content.tool_output", e.Content.ToolOutput, "r")
			eq(t, "content.prompt", e.Content.PromptText, "") // already reported at BeforeAgent
		}},
		{"SessionStart.json", "SessionStart", event.TypeSessionStart, false, func(t *testing.T, e *event.Event) {
			eq(t, "label session_source", e.Labels["session_source"], "startup")
		}},
		{"SessionEnd.json", "SessionEnd", event.TypeSessionEnd, false, func(t *testing.T, e *event.Event) {
			eq(t, "label end_reason", e.Labels["end_reason"], "exit")
		}},
		// The four ToolPermission payloads and the two PreCompress ones
		// were captured from Gemini CLI 0.71.1 (machine paths and session
		// ids replaced). details describes the confirmation dialog, not
		// the tool call: its type says which keys follow.
		{"Notification.json", "Notification", event.TypePermissionDecision, false, func(t *testing.T, e *event.Event) {
			eq(t, "label notification_type", e.Labels["notification_type"], "ToolPermission")
			eq(t, "outcome", outcome(e), event.Outcome{Decision: "ask", DecisionSource: "policy"})
			eq(t, "tool.kind", tool(e).Kind, event.ToolShell)
			eq(t, "target.command", target(e).Command, "echo one | wc -c")
			// The dialog does not carry the tool's input, so no digest
			// of one may be claimed.
			eq(t, "tool.input_sha256", tool(e).InputSHA256, "")
		}},
		{"Notification_edit.json", "Notification", event.TypePermissionDecision, false, func(t *testing.T, e *event.Event) {
			eq(t, "outcome", outcome(e), event.Outcome{Decision: "ask", DecisionSource: "policy"})
			eq(t, "tool.kind", tool(e).Kind, event.ToolFileEdit)
			eq(t, "target.path", target(e).Path, "/work/proj/notes.txt")
			// The proposed file content stays out of the record: the
			// BeforeTool event of the same call carries it.
			eq(t, "content.file_content", e.Content.FileContent, "")
			if e.Content.ToolInput != nil {
				t.Errorf("content.tool_input = %v, want none", e.Content.ToolInput)
			}
		}},
		{"Notification_mcp.json", "Notification", event.TypePermissionDecision, false, func(t *testing.T, e *event.Event) {
			eq(t, "tool.kind", tool(e).Kind, event.ToolMCP)
			eq(t, "tool.mcp_server", tool(e).MCPServer, "demo_srv")
			eq(t, "tool.mcp_tool", tool(e).MCPTool, "echo")
		}},
		{"Notification_info.json", "Notification", event.TypePermissionDecision, false, func(t *testing.T, e *event.Event) {
			eq(t, "target.url", target(e).URL, "http://127.0.0.1:21501/page.html")
			eq(t, "target.host", target(e).Host, "127.0.0.1")
			// Several tools raise an "info" dialog; it names none.
			if e.Tool != nil {
				t.Errorf("tool = %+v, want none", e.Tool)
			}
		}},
		// Gemini CLI sends PreCompress before every model request
		// (trigger "auto"), whether or not anything is compressed: that
		// is not a compaction.
		{"PreCompress.json", "PreCompress", event.TypeNotification, false, func(t *testing.T, e *event.Event) {
			eq(t, "label compact_trigger", e.Labels["compact_trigger"], "auto")
			eq(t, "label compact_phase", e.Labels["compact_phase"], "")
		}},
		// The /compress command.
		{"PreCompress_manual.json", "PreCompress", event.TypeCompact, false, func(t *testing.T, e *event.Event) {
			eq(t, "label compact_trigger", e.Labels["compact_trigger"], "manual")
			eq(t, "label compact_phase", e.Labels["compact_phase"], "pre")
		}},
		{"BeforeModel.json", "BeforeModel", event.TypeNotification, false, func(t *testing.T, e *event.Event) {
			eq(t, "session.model", e.Session.Model, "gemini-3-pro")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			e, req := parseOne(t, d, fixture(t, "gemini/"+tc.file), nil)
			eq(t, "type", e.Type, tc.typ)
			eq(t, "blocking", req.Blocking, tc.blocking)
			eq(t, "request event", req.EventName, tc.name)
			if tc.check != nil {
				tc.check(t, e)
			}
		})
	}
}

func TestGeminiEnvFallbacks(t *testing.T) {
	env := map[string]string{"GEMINI_SESSION_ID": "g-env", "GEMINI_CWD": "/w/sub", "GEMINI_PROJECT_DIR": "/w"}
	e, _ := parseOne(t, dialect(t, "gemini"), []byte(`{"hook_event_name":"SessionStart"}`), env)
	eq(t, "session.id", e.Session.ID, "g-env")
	eq(t, "session.cwd", e.Session.CWD, "/w/sub")
	eq(t, "label project_dir", e.Labels["project_dir"], "/w")
}

// A non-ToolPermission notification stays a plain notification.
func TestGeminiOtherNotification(t *testing.T) {
	e, _ := parseOne(t, dialect(t, "gemini"),
		[]byte(`{"hook_event_name":"Notification","notification_type":"Something","message":"m","details":{}}`), nil)
	eq(t, "type", e.Type, event.TypeNotification)
	if e.Outcome != nil {
		t.Errorf("outcome = %+v", e.Outcome)
	}
}

// One whole session of Gemini CLI 0.71.1 (headless, eleven tool calls), as
// its hooks delivered it: a PreCompress before each of the twelve model
// requests, none of which is a compaction.
func TestGeminiRealSessionStream(t *testing.T) {
	d := dialect(t, "gemini")
	got := map[string]int{}
	for i, line := range strings.Split(strings.TrimSpace(string(fixture(t, "gemini/cli-0.71.1/hooks.jsonl"))), "\n") {
		e, _ := parseOne(t, d, []byte(line), nil)
		if e.Labels["hook_unmapped"] != "" {
			t.Errorf("payload %d is unmapped", i)
		}
		got[e.Type]++
		if e.Labels["hook_event"] == "PreCompress" && e.Type != event.TypeNotification {
			t.Errorf("payload %d: PreCompress with trigger %q is %s", i, e.Labels["compact_trigger"], e.Type)
		}
	}
	eq(t, "event types", got, map[string]int{
		event.TypeSessionStart: 1, event.TypePromptSubmit: 1, event.TypeToolPre: 11, event.TypeToolPost: 11,
		event.TypeNotification: 12, event.TypeTurnEnd: 1, event.TypeSessionEnd: 1,
	})
}

// PreCompress is still understood when an older registration delivers it,
// but hawkbell no longer asks for it.
func TestGeminiPreCompressNotRegistered(t *testing.T) {
	for _, he := range dialect(t, "gemini").Events() {
		if he.Name == "PreCompress" {
			t.Error("PreCompress is registered: Gemini CLI runs it before every model request")
		}
	}
	for _, trigger := range []string{"", "auto", "AUTO", "threshold", `x","y":"z`} {
		in, _ := json.Marshal(map[string]any{"hook_event_name": "PreCompress", "session_id": "s", "trigger": trigger})
		e, _ := parseOne(t, dialect(t, "gemini"), in, nil)
		eq(t, "type for trigger "+trigger, e.Type, event.TypeNotification)
	}
	e, _ := parseOne(t, dialect(t, "gemini"), []byte(`{"hook_event_name":"PreCompress","session_id":"s","trigger":42}`), nil)
	eq(t, "type for a numeric trigger", e.Type, event.TypeNotification)
}

// The details of a ToolPermission notification come from the agent process
// and, through tool arguments, from whatever the model was fed: wrong types,
// missing keys and oversized values must leave a plain permission.decision
// behind, never a panic or a half-filled tool.
func TestGeminiPermissionDetailsHostile(t *testing.T) {
	d := dialect(t, "gemini")
	long := strings.Repeat("A", 1<<20)
	for name, details := range map[string]any{
		"absent":           nil,
		"not an object":    "exec",
		"no type":          map[string]any{"command": "id"},
		"type not string":  map[string]any{"type": []any{"exec"}, "command": "id"},
		"unknown type":     map[string]any{"type": "sandbox_expansion", "command": "id", "filePath": "/etc/shadow"},
		"exec, no command": map[string]any{"type": "exec"},
		"exec, bad types":  map[string]any{"type": "exec", "command": map[string]any{"a": []any{1, 2}}},
		"edit, bad types":  map[string]any{"type": "edit", "filePath": []any{"/etc/shadow"}},
		"mcp, bad types":   map[string]any{"type": "mcp", "serverName": 7, "toolName": map[string]any{}},
		"info, bad types":  map[string]any{"type": "info", "urls": "http://x.example/", "prompt": []any{1}},
		"info, bad urls":   map[string]any{"type": "info", "urls": []any{1, nil, map[string]any{}, ""}},
	} {
		in, _ := json.Marshal(map[string]any{"hook_event_name": "Notification", "session_id": "s", "notification_type": "ToolPermission", "details": details})
		e, _ := parseOne(t, d, in, nil)
		eq(t, name+": type", e.Type, event.TypePermissionDecision)
		eq(t, name+": outcome", outcome(e), event.Outcome{Decision: "ask", DecisionSource: "policy"})
		eq(t, name+": target", target(e), event.Target{})
		if name == "unknown type" || name == "absent" || name == "not an object" || name == "no type" || name == "type not string" {
			if e.Tool != nil {
				t.Errorf("%s: tool = %+v, want none", name, e.Tool)
			}
		}
	}

	// Long values are kept within the bounds of every other target and id.
	in, _ := json.Marshal(map[string]any{"hook_event_name": "Notification", "session_id": "s", "notification_type": "ToolPermission",
		"details": map[string]any{"type": "mcp", "serverName": long, "toolName": "a\nb"}})
	e, _ := parseOne(t, d, in, nil)
	if n := len(tool(e).MCPServer); n > maxName {
		t.Errorf("mcp server name of %d bytes kept", n)
	}
	if strings.ContainsAny(tool(e).MCPTool, "\n\r") {
		t.Errorf("mcp tool name keeps a line break: %q", tool(e).MCPTool)
	}
	in, _ = json.Marshal(map[string]any{"hook_event_name": "Notification", "session_id": "s", "notification_type": "ToolPermission",
		"details": map[string]any{"type": "edit", "filePath": "/" + long}})
	e, _ = parseOne(t, d, in, nil)
	if n := len(target(e).Path); n == 0 || n > 64<<10 {
		t.Errorf("edit path of %d bytes", n)
	}
	// A shell tool's dialog with the fields of another dialog: only the
	// command is read.
	e, _ = parseOne(t, d, []byte(`{"hook_event_name":"Notification","session_id":"s","notification_type":"ToolPermission",`+
		`"details":{"type":"exec","command":"id","filePath":"/etc/shadow","urls":["http://x.example/"],"serverName":"s"}}`), nil)
	eq(t, "mixed: target", target(e), event.Target{Command: "id"})
	eq(t, "mixed: tool", tool(e), event.Tool{Kind: event.ToolShell})
}
