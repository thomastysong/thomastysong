package hookcmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
)

// A shell command a Claude Code skill runs while it loads passes
// PreSkillShellCommand and nothing else. When its payload cannot be parsed
// the fallback has only the event name to go by, so the name has to be
// known as a gated one even though it is not in the dialect's Events.
func TestFallbackRequestKnowsNewerEvents(t *testing.T) {
	claude, _ := hookio.Get("claude")
	r := fallbackRequest(claude, "PreSkillShellCommand")
	if r == nil || !r.Blocking || r.AgentID != "claude-code" || r.EventName != "PreSkillShellCommand" {
		t.Fatalf("PreSkillShellCommand must be gated in the fallback: %+v", r)
	}
	reply, ok := render(claude, r, hookio.Decision{Action: hookio.ActionAsk, Reason: "r"})
	if !ok || !replyCarries(reply, hookio.ActionAsk) {
		t.Fatalf("fallback ask for PreSkillShellCommand does not render: ok=%v %q", ok, reply)
	}
	// What no release gates stays ungated, whatever its name looks like.
	for _, name := range []string{"PostToolUse", "SessionStart", "PreSkillShellCommandX", "SkillShellCommand"} {
		if r := fallbackRequest(claude, name); r == nil || r.Blocking {
			t.Errorf("%s must not be gated: %+v", name, r)
		}
	}
	// The event belongs to Claude Code only: no other dialect gates the
	// name, and a dialect without newer events behaves as before.
	for _, id := range []string{"codex", "copilot", "gemini", "cursor"} {
		d, ok := hookio.Get(id)
		if !ok {
			t.Fatalf("dialect %s", id)
		}
		if r := fallbackRequest(d, "PreSkillShellCommand"); r == nil || r.Blocking {
			t.Errorf("%s: PreSkillShellCommand must not be gated: %+v", id, r)
		}
	}
}

// The whole hook in guard mode: a skill's shell command whose payload is
// over the operator's cap is not decoded, and the answer is the "ask" every
// other gated event gets (which Claude Code turns into a refusal for this
// event), not silence. The same when the worker dies before it answers.
func TestGuardAnswersUndecodedSkillCommand(t *testing.T) {
	big := []byte(`{"hook_event_name":"PreSkillShellCommand","session_id":"s-skill","cwd":"/w","permission_mode":"default",` +
		`"tool_name":"Bash","tool_use_id":"t","tool_input":{"command":"echo ` + strings.Repeat("A", 70000) + `"}}`)
	check := func(t *testing.T, r hookResult) {
		t.Helper()
		if r.code != 0 || len(r.stderr) != 0 {
			t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
		}
		var reply struct {
			HookSpecificOutput struct {
				HookEventName      string `json:"hookEventName"`
				PermissionDecision string `json:"permissionDecision"`
			} `json:"hookSpecificOutput"`
		}
		if err := json.Unmarshal(bytes.TrimSpace(r.stdout), &reply); err != nil {
			t.Fatalf("no reply for an undecoded skill command: %q (%v)", r.stdout, err)
		}
		if reply.HookSpecificOutput.HookEventName != "PreSkillShellCommand" || reply.HookSpecificOutput.PermissionDecision != "ask" {
			t.Fatalf("reply = %s", r.stdout)
		}
	}
	t.Run("over the input cap", func(t *testing.T) {
		s := newSandbox(t, cfgGuard+"limits:\n  max_hook_input_bytes: 65536\n")
		check(t, s.worker(t, exclEnv(nil), "claude-code", big))
	})
	t.Run("worker died", func(t *testing.T) {
		s := newSandbox(t, cfgGuardCrash)
		small := []byte(`{"hook_event_name":"PreSkillShellCommand","session_id":"s-skill","cwd":"/w","permission_mode":"default",` +
			`"tool_name":"Bash","tool_use_id":"t","tool_input":{"command":"ls"}}`)
		check(t, s.supervised(t, "claude-code", small, "exit2@parsed"))
	})
	// A neighbour that no release gates gets no reply in the same states.
	t.Run("ungated neighbour", func(t *testing.T) {
		s := newSandbox(t, cfgGuard+"limits:\n  max_hook_input_bytes: 65536\n")
		post := bytes.Replace(big, []byte("PreSkillShellCommand"), []byte("PostToolUse"), 1)
		if r := s.worker(t, exclEnv(nil), "claude-code", post); r.code != 0 || len(bytes.TrimSpace(r.stdout)) != 0 {
			t.Fatalf("PostToolUse got a reply: exit %d %q", r.code, r.stdout)
		}
	})
}
