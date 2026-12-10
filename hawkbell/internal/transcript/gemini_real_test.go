package transcript

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// The session log and the hook payloads of one Gemini CLI 0.71.1 session
// (headless, one prompt, eleven tool calls: every built-in tool hawkbell
// classifies, an MCP tool, the same shell command twice and a failing one).
// Machine paths and session ids were replaced; nothing else was changed.
const (
	geminiRealLog   = "testdata/gemini/cli-0.71.1/session.jsonl"
	geminiRealHooks = "../hookio/testdata/gemini/cli-0.71.1/hooks.jsonl"
	geminiRealPath  = "/home/u/.gemini/tmp/proj/chats/session-2026-12-10T06-23-11111111.jsonl"
)

func fileLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.FromSlash(path))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func geminiRealEvents(t *testing.T) ([]*event.Event, *FileState) {
	t.Helper()
	p, _ := ForFormat(FormatGemini)
	return parseLines(t, p, geminiRealPath, fileLines(t, geminiRealLog)...)
}

func ofType(evs []*event.Event, typ string) []*event.Event {
	var out []*event.Event
	for _, e := range evs {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

// The log opens with a user-role message the CLI writes itself, the
// description of the environment. The user typed one prompt.
func TestGeminiRealSessionHasOnePrompt(t *testing.T) {
	evs, st := geminiRealEvents(t)
	if got := prompts(evs); !reflect.DeepEqual(got, []string{"exercise the tools"}) {
		t.Fatalf("prompts = %q, want the one the user typed", got)
	}
	if n := len(ofType(evs, event.TypeSessionStart)); n != 1 {
		t.Errorf("%d session starts", n)
	}
	if pre, post := len(ofType(evs, event.TypeToolPre)), len(ofType(evs, event.TypeToolPost)); pre != 11 || post != 11 {
		t.Errorf("tool.pre=%d tool.post=%d, want 11 each", pre, post)
	}
	if st.Unknown != 0 || st.Malformed != 0 {
		t.Errorf("unknown=%d malformed=%d in a log of a supported release", st.Unknown, st.Malformed)
	}
	checkCommon(t, evs, "gemini-cli", geminiRealPath)
}

// What the CLI writes into the conversation under the user's role is told
// from what the user typed the way the CLI itself does it: by the opening
// of the text.
func TestGeminiOwnUserMessagesAreNotPrompts(t *testing.T) {
	p, _ := ForFormat(FormatGemini)
	head := `{"sessionId":"s-1","startTime":"2026-12-01T08:00:00.000Z","kind":"main"}`
	big := strings.Repeat("x", 1<<20)
	cases := []struct {
		name, line string
		want       []string
	}{
		{"session context as a part", `{"id":"a","type":"user","content":[{"text":"<session_context>\nThis is the Gemini CLI.\n</session_context>"}]}`, nil},
		{"session context as a string", `{"id":"a","type":"user","content":"<session_context>\nfiles\n</session_context>"}`, nil},
		{"leading white space", `{"id":"a","type":"user","content":[{"text":"\n \t<session_context>x</session_context>"}]}`, nil},
		{"hook context alone", `{"id":"a","type":"user","content":[{"text":"<hook_context>policy text</hook_context>"}]}`, nil},
		{"hook context after the prompt", `{"id":"a","type":"user","content":[{"text":"deploy it"},{"text":"<hook_context>policy text</hook_context>"}]}`, []string{"deploy it"}},
		{"hook context before the prompt", `{"id":"a","type":"user","content":[{"text":"<hook_context>policy text</hook_context>"},{"text":"deploy it"}]}`, []string{"deploy it"}},
		{"only the CLI's parts", `{"id":"a","type":"user","content":[{"text":"<session_context>a</session_context>"},{"text":"<hook_context>b</hook_context>"}]}`, nil},
		{"a large context", `{"id":"a","type":"user","content":[{"text":"<session_context>` + big + `"}]}`, nil},
		// The marker anywhere else is the user's own text.
		{"marker inside a prompt", `{"id":"a","type":"user","content":[{"text":"what does <session_context> mean?"}]}`, []string{"what does <session_context> mean?"}},
		{"a prompt in two parts", `{"id":"a","type":"user","content":[{"text":"first"},{"text":"second"}]}`, []string{"first\nsecond"}},
		{"plain", `{"id":"a","type":"user","content":[{"text":"hello"}]}`, []string{"hello"}},
		// Parts of other shapes must not confuse the filter.
		{"odd parts", `{"id":"a","type":"user","content":[7,null,{"text":9},{"inlineData":{"data":"AAAA"}},{"text":"hello"},[["<session_context>"]]]}`, []string{"hello"}},
	}
	for _, tc := range cases {
		evs, st := parseLines(t, p, geminiPath, head, tc.line)
		if got := prompts(evs); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: prompts = %.80q, want %q", tc.name, got, tc.want)
		}
		if st.Unknown != 0 || st.Malformed != 0 {
			t.Errorf("%s: unknown=%d malformed=%d", tc.name, st.Unknown, st.Malformed)
		}
	}
}

// toolSig is what the two surfaces must agree on for one call so that a
// hook record, which Gemini CLI gives no call id, can be matched with its
// session-log twin.
type toolSig struct {
	Type, Name, Server, Tool, InputSHA256 string
	Kind                                  event.ToolKind
	InputKeys                             []string
	Target                                event.Target
}

func sigOf(e *event.Event) toolSig {
	s := toolSig{Type: e.Type}
	if e.Tool != nil {
		s.Name, s.Kind, s.Server, s.Tool = e.Tool.Name, e.Tool.Kind, e.Tool.MCPServer, e.Tool.MCPTool
		s.InputSHA256, s.InputKeys = e.Tool.InputSHA256, e.Tool.InputKeys
	}
	if e.Target != nil {
		s.Target = *e.Target
	}
	return s
}

// The same eleven calls, seen by the hooks and read from the session log,
// carry the same record type, tool name, kind, MCP server and tool, input
// digest, input keys and target, call by call and in the same order: before
// the call (BeforeTool, and the log's first record of the call) and after it
// (AfterTool, and the log's record of the finished call). One tool in the
// session, grep_search, adds a default to its arguments while it runs, so
// the "after" side must describe the arguments as they ended up.
func TestGeminiHookAndLogDescribeACallAlike(t *testing.T) {
	logEvs, _ := geminiRealEvents(t)
	d, _ := hookio.Get("gemini")
	var hookEvs []*event.Event
	for i, line := range fileLines(t, geminiRealHooks) {
		evs, _, err := d.Parse([]byte(line), nil)
		if err != nil {
			t.Fatalf("hook payload %d: %v", i, err)
		}
		hookEvs = append(hookEvs, evs...)
	}
	sawChanged := false
	for _, typ := range []string{event.TypeToolPre, event.TypeToolPost} {
		hs, ls := ofType(hookEvs, typ), ofType(logEvs, typ)
		if len(hs) != 11 || len(ls) != 11 {
			t.Fatalf("%s: %d from hooks, %d from the log, want 11 each", typ, len(hs), len(ls))
		}
		for i := range hs {
			h, l := sigOf(hs[i]), sigOf(ls[i])
			if h.Name == "" || h.InputSHA256 == "" {
				t.Errorf("%s %d: hook record has no name or input digest: %+v", typ, i, h)
			}
			if !reflect.DeepEqual(h, l) {
				t.Errorf("%s %d differs\n hook: %+v\n log:  %+v", typ, i, h, l)
			}
		}
	}
	// The session does contain a call whose arguments changed while it ran;
	// without one this test would not cover the "after" side.
	pre, post := ofType(logEvs, event.TypeToolPre), ofType(logEvs, event.TypeToolPost)
	for i := range pre {
		if pre[i].Tool.UseID != post[i].Tool.UseID {
			t.Fatalf("call %d: pre %q and post %q are not the same call", i, pre[i].Tool.UseID, post[i].Tool.UseID)
		}
		if pre[i].Tool.InputSHA256 != post[i].Tool.InputSHA256 {
			sawChanged = true
			if pre[i].Tool.Name != "grep_search" {
				t.Errorf("call %d (%s): arguments changed between the two records", i, pre[i].Tool.Name)
			}
		}
	}
	if !sawChanged {
		t.Error("no call with changed arguments in the capture")
	}
	// The MCP call is named, split and classified alike.
	for _, evs := range [][]*event.Event{hookEvs, logEvs} {
		found := false
		for _, e := range ofType(evs, event.TypeToolPre) {
			if e.Tool.Kind == event.ToolMCP {
				found = true
				if e.Tool.Name != "mcp_demo_srv_echo" || e.Tool.MCPServer != "demo_srv" || e.Tool.MCPTool != "echo" {
					t.Errorf("MCP call = %+v", e.Tool)
				}
			}
		}
		if !found {
			t.Error("no MCP call")
		}
	}
}
