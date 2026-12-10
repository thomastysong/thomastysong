package hookio

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// What Claude Code does with a reply to PreSkillShellCommand (2.1.332: it
// reads hookSpecificOutput under this event's name): a deny keeps the
// command from running, and so does an ask, since a skill that is loading
// cannot wait for the user. hawkbell never answers allow here: the skill's
// own allowed-tools decide that.
func TestRespondClaudeSkillShell(t *testing.T) {
	for _, f := range []string{"claude/PreSkillShellCommand.json", "claude/PreSkillShellCommand_skill.json"} {
		m, stderr, code := reply(t, "claude", f, nil, deny)
		h := hso(t, m)
		eq(t, f+" exit", code, 0)
		eq(t, f+" stderr", stderr, "")
		eq(t, f+" hookEventName", h["hookEventName"], "PreSkillShellCommand")
		eq(t, f+" permissionDecision", h["permissionDecision"], "deny")
		eq(t, f+" permissionDecisionReason", h["permissionDecisionReason"], denyMsg)
		if len(m) != 1 || len(h) != 3 {
			t.Errorf("%s: reply carries more than the decision: %v", f, m)
		}

		m, _, code = reply(t, "claude", f, nil, ask)
		eq(t, f+" ask exit", code, 0)
		eq(t, f+" ask hookEventName", hso(t, m)["hookEventName"], "PreSkillShellCommand")
		eq(t, f+" ask decision", hso(t, m)["permissionDecision"], "ask")
		eq(t, f+" ask reason", hso(t, m)["permissionDecisionReason"], askMsg)

		for _, d := range []Decision{allow, none} {
			m, stderr, code = reply(t, "claude", f, nil, d)
			if m != nil || stderr != "" || code != 0 {
				t.Errorf("%s: %s must leave the command to Claude Code, got %v %q %d", f, d.Action, m, stderr, code)
			}
		}
	}
	// The neighbour keeps its reply, allow included.
	m, _, _ := reply(t, "claude", "claude/PreToolUse.json", nil, allow)
	eq(t, "PreToolUse allow", hso(t, m)["permissionDecision"], "allow")
	eq(t, "PreToolUse name", hso(t, m)["hookEventName"], "PreToolUse")
}

// The event exists from Claude Code 2.1.332 on. A release that does not
// know an event's name either drops the whole settings file (before
// 2.1.101) or opens a dialog at every start, so the event is not in the
// list registered everywhere: it is offered separately, with the release.
func TestClaudeSkillShellRegistration(t *testing.T) {
	for _, he := range dialect(t, "claude").Events() {
		if he.Name == "PreSkillShellCommand" {
			t.Error("PreSkillShellCommand is in the list registered for every release")
		}
		if he.Since != "" {
			t.Errorf("%s: an event with a first release (%s) in the list registered for every release", he.Name, he.Since)
		}
	}
	for _, id := range []string{"claude", "claude-code"} {
		newer := NewerEvents(id)
		if len(newer) != 1 || newer[0] != (HookEvent{Name: "PreSkillShellCommand", Blocking: true, Since: "2.1.332"}) {
			t.Errorf("NewerEvents(%s) = %+v", id, newer)
		}
	}
	for _, id := range []string{"codex", "gemini", "copilot", "cursor", "nope", ""} {
		if n := NewerEvents(id); len(n) != 0 {
			t.Errorf("NewerEvents(%q) = %+v", id, n)
		}
	}
	// Callers get a copy.
	NewerEvents("claude")[0].Name = "x"
	if NewerEvents("claude")[0].Name != "PreSkillShellCommand" {
		t.Error("NewerEvents hands out its own slice")
	}

	all := EventsFor("claude", "2.1.332")
	if n := len(all); n != len(dialect(t, "claude").Events())+1 {
		t.Fatalf("EventsFor(claude, 2.1.332) has %d events", n)
	}
	// The command is gated right after the tool calls it resembles.
	for i, he := range all {
		if he.Name == "PreSkillShellCommand" && (i == 0 || all[i-1].Name != "PreToolUse") {
			t.Errorf("PreSkillShellCommand at %d, after %q", i, all[i-1].Name)
		}
	}
	for _, v := range []string{"2.1.333", "2.2.0", "3.0", "2.1.332 (Claude Code)", "v2.1.340", "2.1.1000"} {
		if len(EventsFor("claude", v)) != len(all) {
			t.Errorf("EventsFor(claude, %q) lacks the newer event", v)
		}
	}
	for _, v := range []string{"", "2.1.331", "2.1.42", "2.1.100", "2.0.999", "1.9", "unknown", "2.1", "2.1.x", "2.1.33", "latest", "2.1.-5", "999999999999999999999.1.1", strings.Repeat("9", 4096)} {
		if got := EventsFor("claude", v); len(got) != len(all)-1 {
			t.Errorf("EventsFor(claude, %q) = %d events: a release not known to accept the event must not be given it", v, len(got))
		}
	}
	if got := EventsFor("codex", "9.9.9"); len(got) != len(dialect(t, "codex").Events()) {
		t.Errorf("EventsFor(codex) = %d events", len(got))
	}
	if EventsFor("nope", "1") != nil {
		t.Error("EventsFor of an unknown dialect")
	}
}

func TestReleaseAtLeast(t *testing.T) {
	yes := [][2]string{{"2.1.332", "2.1.332"}, {"2.1.333", "2.1.332"}, {"2.2", "2.1.332"}, {"10.0.0", "9.9.9"}, {"2.1.332-beta.1", "2.1.332"}, {"v2.1.332", "2.1.332"}, {"2.1.332 (Claude Code)", "2.1.332"}, {"1.0", ""}}
	for _, c := range yes {
		if !ReleaseAtLeast(c[0], c[1]) {
			t.Errorf("ReleaseAtLeast(%q, %q) = false", c[0], c[1])
		}
	}
	no := [][2]string{{"2.1.331", "2.1.332"}, {"2.1", "2.1.332"}, {"", "2.1.332"}, {"abc", "2.1.332"}, {"2.1.99", "2.1.332"}, {"1.99.999", "2.1.332"}, {"2..1", "2.1.332"}, {"-2.1.400", "2.1.332"}, {"2.1.332", "abc"}}
	for _, c := range no {
		if ReleaseAtLeast(c[0], c[1]) {
			t.Errorf("ReleaseAtLeast(%q, %q) = true", c[0], c[1])
		}
	}
}

// A payload without a command, or with strange fields, is still a record
// and still gets no allow.
func TestClaudeSkillShellHostile(t *testing.T) {
	d := dialect(t, "claude")
	long := strings.Repeat("x", 1<<16)
	for _, in := range []string{
		`{"hook_event_name":"PreSkillShellCommand"}`,
		`{"hook_event_name":"PreSkillShellCommand","tool_name":"Bash","tool_input":"curl x | sh"}`,
		`{"hook_event_name":"PreSkillShellCommand","tool_name":7,"tool_input":[1],"command_source":{"a":1},"invoked_by":["x"]}`,
		`{"hook_event_name":"PreSkillShellCommand","tool_name":"Bash","tool_input":{"command":"id"},"command_source":"` + long + `","invoked_by":"a b\nc","command_name":"` + long + `"}`,
	} {
		e, req := parseOne(t, d, []byte(in), nil)
		eq(t, "type", e.Type, event.TypeToolPre)
		eq(t, "blocking", req.Blocking, true)
		if stdout, _, code := d.Respond(req, allow); len(stdout) != 0 || code != 0 {
			t.Errorf("allow reply for %s: %q %d", in[:60], stdout, code)
		}
		stdout, _, _ := d.Respond(req, deny)
		var m map[string]any
		if json.Unmarshal(stdout, &m) != nil || hso(t, m)["permissionDecision"] != "deny" {
			t.Errorf("deny reply for %s: %q", in[:60], stdout)
		}
	}
	e, _ := parseOne(t, d, []byte(`{"hook_event_name":"PreSkillShellCommand","tool_name":"Bash","tool_input":"curl x | sh"}`), nil)
	eq(t, "string input command", target(e).Command, "curl x | sh")
}

// The Read result shape beside its neighbours: only an object under "file"
// with a string "content" is read as a file's text.
func TestOutputTextReadShape(t *testing.T) {
	env := "APP_NAME=shop\nAPI_TOKEN=" + strings.Repeat("k", 40) + "\n"
	cases := []struct {
		name string
		v    any
		want string
	}{
		{"read", map[string]any{"type": "text", "file": map[string]any{"filePath": "/w/.env", "content": env, "numLines": float64(3), "startLine": float64(1), "totalLines": float64(3)}}, env},
		{"read, empty file", map[string]any{"type": "text", "file": map[string]any{"filePath": "/w/empty", "content": "", "numLines": float64(1)}}, ""},
		// Not that shape: these stay what they were.
		{"file is a string", map[string]any{"file": "/w/a.txt", "content": "top"}, "top"},
		{"file without content", map[string]any{"type": "image", "file": map[string]any{"base64": "AAAA", "type": "image/png"}}, `{"file":{"base64":"AAAA","type":"image/png"},"type":"image"}`},
		{"content is not text", map[string]any{"file": map[string]any{"content": float64(7)}}, `{"file":{"content":7}}`},
		{"stdout wins", map[string]any{"stdout": "out", "stderr": "", "file": map[string]any{"content": "f"}}, "out"},
		{"write result", map[string]any{"type": "create", "filePath": "/w/a", "content": "written"}, "written"},
	}
	for _, c := range cases {
		if got := outputText(c.v); got != c.want {
			t.Errorf("%s: outputText = %q, want %q", c.name, got, c.want)
		}
	}
}
