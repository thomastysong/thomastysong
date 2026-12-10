package hookcmd

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/hookio"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

const (
	cfgGuardConfirm      = "guard:\n  mode: advisory\n  max_response: block\n  deadline: 5s\n  gemini_confirm: true\nrules:\n  dirs: [$RULES]\n"
	cfgGuardConfirmAsk   = "guard:\n  mode: advisory\n  max_response: ask\n  deadline: 5s\n  gemini_confirm: true\nrules:\n  dirs: [$RULES]\n"
	cfgGuardConfirmCrash = "guard:\n  mode: advisory\n  max_response: block\n  deadline: 1s\n  gemini_confirm: true\nrules:\n  dirs: [$RULES]\n"
)

func dialectOf(t *testing.T, agent string) dialectCase {
	t.Helper()
	for _, d := range dialects {
		if d.agent == agent {
			return d
		}
	}
	t.Fatalf("no dialect case for %s", agent)
	return dialectCase{}
}

// geminiDecision reads Gemini's flat reply.
func geminiDecision(t *testing.T, reply []byte) (decision, systemMessage string) {
	t.Helper()
	var m struct {
		Decision      string `json:"decision"`
		SystemMessage string `json:"systemMessage"`
	}
	if err := json.Unmarshal(reply, &m); err != nil {
		t.Fatalf("reply is not JSON: %q", reply)
	}
	return m.Decision, m.SystemMessage
}

// With guard.gemini_confirm a rule's "ask" on a Gemini tool call is sent
// as the decision that makes Gemini CLI show its confirmation dialog, and
// the record says an ask was delivered. Without the setting the same match
// stays the warning it always was.
func TestGeminiConfirmOptIn(t *testing.T) {
	g := dialectOf(t, "gemini-cli")

	t.Run("off by default", func(t *testing.T) {
		s := newSandbox(t, cfgGuard)
		r := s.supervised(t, g.agent, g.payload("hawkbell-test-ask now"), "")
		dec, msg := geminiDecision(t, r.stdout)
		if r.code != 0 || dec == "ask" || !strings.Contains(msg, "HB-TEST-002") {
			t.Fatalf("exit %d reply %s", r.code, r.stdout)
		}
		if a := lastActivity(t, s); a.Labels["guard_reply"] != "warn" || a.Outcome != nil {
			t.Fatalf("labels %v outcome %+v", a.Labels, a.Outcome)
		}
	})

	t.Run("on ask rule", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirm)
		r := s.supervised(t, g.agent, g.payload("hawkbell-test-ask now"), "")
		dec, msg := geminiDecision(t, r.stdout)
		if r.code != 0 || len(r.stderr) != 0 || dec != "ask" || !strings.Contains(msg, "HB-TEST-002") {
			t.Fatalf("exit %d stderr %q reply %s", r.code, r.stderr, r.stdout)
		}
		a := lastActivity(t, s)
		if a.Labels["guard_reply"] != "ask" || a.Labels["guard_rule"] != "HB-TEST-002" ||
			a.Outcome == nil || a.Outcome.Decision != "ask" || a.Outcome.DecisionSource != "hawkbell" {
			t.Fatalf("labels %v outcome %+v", a.Labels, a.Outcome)
		}
	})

	t.Run("on block rule capped to ask", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirmAsk)
		r := s.supervised(t, g.agent, g.payload("hawkbell-test-block now"), "")
		if dec, msg := geminiDecision(t, r.stdout); dec != "ask" || !strings.Contains(msg, "HB-TEST-001") {
			t.Fatalf("reply %s", r.stdout)
		}
	})

	t.Run("on block rule still denies", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirm)
		r := s.supervised(t, g.agent, g.payload("hawkbell-test-block now"), "")
		if dec, _ := geminiDecision(t, r.stdout); dec != "deny" {
			t.Fatalf("reply %s", r.stdout)
		}
	})

	t.Run("on benign call", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirm)
		if r := s.supervised(t, g.agent, g.payload("ls -la"), ""); r.code != 0 || len(r.stdout) != 0 {
			t.Fatalf("exit %d reply %s", r.code, r.stdout)
		}
	})

	t.Run("on other agents unchanged", func(t *testing.T) {
		for _, d := range dialects {
			if d.agent == g.agent {
				continue
			}
			off := newSandbox(t, cfgGuard).supervised(t, d.agent, d.payload("hawkbell-test-ask now"), "")
			on := newSandbox(t, cfgGuardConfirm).supervised(t, d.agent, d.payload("hawkbell-test-ask now"), "")
			if len(on.stdout) == 0 || !bytes.Equal(on.stdout, off.stdout) {
				t.Fatalf("%s: reply changed with gemini_confirm\n off %s\n on  %s", d.agent, off.stdout, on.stdout)
			}
		}
	})
}

// An "ask" that only stands in for a verdict hawkbell does not have must
// never become the dialog: nobody may be there to answer it, and the hook
// has nothing to say about the call. Each of these stays a warning with the
// setting on.
func TestGeminiConfirmNeverForStandInAsks(t *testing.T) {
	g := dialectOf(t, "gemini-cli")
	warning := func(t *testing.T, reply []byte) {
		t.Helper()
		dec, msg := geminiDecision(t, reply)
		if dec == "ask" || dec == "deny" || msg == "" {
			t.Fatalf("want a warning that lets the call proceed, got %s", reply)
		}
	}

	t.Run("worker that never answers", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirmCrash)
		warning(t, s.supervised(t, g.agent, g.payload("hawkbell-test-ask now"), "first:hang@reply").stdout)
	})
	t.Run("worker that crashes", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirmCrash)
		warning(t, s.supervised(t, g.agent, g.payload("hawkbell-test-ask now"), "first:kill@parsed").stdout)
	})
	t.Run("rules that cannot be loaded", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirm)
		saved := loadRuleSet
		loadRuleSet = func(*configT, bool) (*rulesSet, bool, error) { return nil, false, errTest }
		defer func() { loadRuleSet = saved }()
		r := s.worker(t, OSEnv(), g.agent, g.payload("hawkbell-test-ask now"))
		warning(t, r.stdout)
	})
	t.Run("payload too large to inspect", func(t *testing.T) {
		s := newSandbox(t, cfgGuardConfirm+"limits:\n  max_hook_input_bytes: 65536\n")
		r := s.worker(t, OSEnv(), g.agent, g.payload("hawkbell-test-ask "+strings.Repeat("x", 80<<10)))
		warning(t, r.stdout)
	})

	// The engine answers "ask" by itself when its time runs out with a
	// guard rule still pending, and names that rule. That is a stand-in
	// too, although it carries a rule id.
	cfg, _ := loadConfig(newSandbox(t, cfgGuardConfirm).cfg)
	w := &work{cfg: cfg, m: modeOf(cfg)}
	req := &hookio.Request{AgentID: "gemini-cli", EventName: "BeforeTool", Blocking: true}
	for _, c := range []struct {
		name string
		r    evalResult
		want bool
	}{
		{"rule match", evalResult{response: rules.ResponseAsk, rule: "HB-TEST-002", reason: "r"}, true},
		{"block capped to ask", evalResult{response: rules.ResponseBlock, rule: "HB-TEST-001", reason: "r"}, false}, // max_response is block here: a deny
		{"evaluation ran out of time", evalResult{response: rules.ResponseAsk, rule: "HB-TEST-002", reason: "r", timeout: true}, false},
		{"no match", evalResult{response: rules.ResponseNone}, false},
		{"no rules", evalResult{response: rules.ResponseNone, noRules: true}, false},
	} {
		if d := w.decision(c.r, req, ""); d.Confirm != c.want {
			t.Errorf("%s: Confirm = %v, want %v (decision %+v)", c.name, d.Confirm, c.want, d)
		}
	}
	if d := w.decision(evalResult{response: rules.ResponseNone}, req, anomalyTooDeep); d.Confirm || d.Action != hookio.ActionAsk {
		t.Errorf("uninspectable payload: %+v", d)
	}
	// With the setting off nothing asks for the dialog.
	cfgOff, _ := loadConfig(newSandbox(t, cfgGuard).cfg)
	wOff := &work{cfg: cfgOff, m: modeOf(cfgOff)}
	if d := wOff.decision(evalResult{response: rules.ResponseAsk, rule: "HB-TEST-002"}, req, ""); d.Confirm {
		t.Errorf("setting off: %+v", d)
	}
}
