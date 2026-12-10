package hookcmd

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// bare runs the no-argument path against the sandbox's configuration.
func (s *sandbox) bare(t *testing.T, stdin io.Reader) (bool, time.Duration) {
	t.Helper()
	start := time.Now()
	ok := runWithoutArguments(stdin, opts{config: s.cfg}, OSEnv())
	d := time.Since(start)
	healthPending.Wait()
	return ok, d
}

// An agent release that drops the arguments of its hook registration starts
// `hawkbell` bare with the hook payload on stdin. That must be a quiet exit
// 0 with one health record, never the usage with exit 2 (a block).
func TestBareHookPayload(t *testing.T) {
	for _, d := range dialects {
		t.Run(d.agent, func(t *testing.T) {
			s := newSandbox(t, cfgGuard) // guard on: still nothing is decided
			ok, took := s.bare(t, bytes.NewReader(d.payload("hawkbell-test-block now")))
			if !ok {
				t.Fatal("a hook payload was not recognised")
			}
			if limit := 300 * time.Millisecond * raceSlowdown; took > limit {
				t.Fatalf("took %v, want under %v (it is on the agent's path)", took, limit)
			}
			lines := s.lines(t)
			if len(lines) != 1 || lines[0].ev.Kind != event.KindHealth || lines[0].ev.Health.Reason != ReasonNoArguments {
				t.Fatalf("spool %+v, want one %s health record", lines, ReasonNoArguments)
			}
			h := lines[0].ev
			if h.Labels["hook_event"] == "" || h.Agent != nil {
				t.Fatalf("labels %v agent %+v: want the event name and no guessed agent", h.Labels, h.Agent)
			}
			// The detail is fixed text: nothing from the payload.
			if strings.Contains(h.Health.Detail, "hawkbell-test") {
				t.Fatalf("detail carries payload content: %q", h.Health.Detail)
			}
		})
	}
}

// What is not a hook payload keeps the usage and its exit code; nothing is
// written for it.
func TestBareNotAHookPayload(t *testing.T) {
	for _, c := range []struct{ name, in string }{
		{"empty", ""},
		{"text", "hello\n"},
		{"a person's typo piped in", "hook --agent claude-code\n"},
		{"JSON without an event", `{"session_id":"s","tool_name":"Bash"}`},
		{"unknown event", `{"hook_event_name":"NotAnEvent","tool_name":"Bash"}`},
		{"event name not a string", `{"hook_event_name":["PreToolUse"]}`},
		{"event only in a nested object", `{"x":{"hook_event_name":"PreToolUse"}}`},
		{"event only in a string", `{"note":"\"hook_event_name\":\"PreToolUse\""}`},
		{"array", `[{"hook_event_name":"PreToolUse"}]`},
		{"over-long event name", `{"hook_event_name":"` + strings.Repeat("PreToolUse", 20) + `"}`},
		{"truncated before the event", `{"tool_input":{"command":"ls"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newSandbox(t, cfgObserve)
			if ok, _ := s.bare(t, strings.NewReader(c.in)); ok {
				t.Fatal("recognised as a hook payload")
			}
			if l := s.lines(t); len(l) != 0 {
				t.Fatalf("%d spool lines", len(l))
			}
		})
	}
}

// The neighbours of a recognised payload: the event in another case, the
// camelCase field of Copilot, a long tool input after the event, and the
// switches that silence the hook.
func TestBareHookNeighbours(t *testing.T) {
	t.Run("lower-case event", func(t *testing.T) {
		s := newSandbox(t, cfgObserve)
		if ok, _ := s.bare(t, strings.NewReader(`{"hook_event_name":"pretooluse"}`)); !ok {
			t.Fatal("not recognised")
		}
	})
	t.Run("camelCase field", func(t *testing.T) {
		s := newSandbox(t, cfgObserve)
		if ok, _ := s.bare(t, strings.NewReader(`{"hookEventName":"preToolUse","toolName":"bash"}`)); !ok {
			t.Fatal("not recognised")
		}
	})
	t.Run("event before a payload over the input cap", func(t *testing.T) {
		s := newSandbox(t, cfgObserve+"limits:\n  max_hook_input_bytes: 65536\n")
		p := `{"hook_event_name":"PreToolUse","tool_input":{"content":"` + strings.Repeat("x", 200<<10) + `"}}`
		if ok, _ := s.bare(t, strings.NewReader(p)); !ok {
			t.Fatal("not recognised")
		}
	})
	t.Run("kill switch", func(t *testing.T) {
		s := newSandbox(t, cfgObserve)
		if err := os.WriteFile(filepath.Join(s.dir, platform.KillSwitchName), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if ok, _ := s.bare(t, bytes.NewReader(dialects[0].payload("ls"))); !ok {
			t.Fatal("not recognised")
		}
		if l := s.lines(t); len(l) != 0 {
			t.Fatalf("%d spool lines with the kill switch on", len(l))
		}
	})
	t.Run("hooks switched off", func(t *testing.T) {
		s := newSandbox(t, "sources:\n  hooks:\n    enabled: false\n")
		if ok, _ := s.bare(t, bytes.NewReader(dialects[0].payload("ls"))); !ok {
			t.Fatal("not recognised")
		}
		if l := s.lines(t); len(l) != 0 {
			t.Fatalf("%d spool lines with the hook source off", len(l))
		}
	})
	t.Run("stdin never closed", func(t *testing.T) {
		s := newSandbox(t, cfgObserve)
		r := blockingReader{ch: make(chan struct{})}
		defer close(r.ch)
		ok, took := s.bare(t, r)
		if ok {
			t.Fatal("an open, silent stdin was taken for a hook payload")
		}
		if limit := observeDeadline/2 + 200*time.Millisecond*raceSlowdown; took > limit {
			t.Fatalf("took %v, want under %v", took, limit)
		}
	})
}
