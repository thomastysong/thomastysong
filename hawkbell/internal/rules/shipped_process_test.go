package rules

import (
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
)

// Shipped records are evaluated again centrally (hawkbell detect over an
// outbox). The privacy stage masks prompt operands in the arguments of
// agent processes; what the process rules match on (flags, inline
// settings, the program and its subcommand) must survive it. Every inline
// test of an embedded rule whose event is a process record and which
// expects a match is evaluated once as written and once as the standard
// profile ships it.
func TestProcessRulesMatchShippedRecords(t *testing.T) {
	s, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	pol := &privacy.Policy{Profile: privacy.ProfileStandard}
	fires := func(r *rule, e *event.Event) bool {
		eng := NewEngine(s, Options{Now: func() time.Time { return testEpoch }, Deadline: 10 * time.Second, Home: testHome, OS: "linux"})
		fired := map[string]bool{}
		eng.evaluate(e, fired)
		return fired[r.ID]
	}
	n := 0
	for _, r := range s.rules {
		tests, err := r.testList()
		if err != nil {
			t.Fatalf("%s: %v", r.ID, err)
		}
		for i := range tests {
			tc := &tests[i]
			if tc.Expect != "match" || len(tc.Flags) > 0 {
				continue
			}
			evs, err := testEvents(tc)
			if err != nil || len(evs) != 1 || len(evs[0].feat) > 0 {
				continue
			}
			e := evs[0].ev
			if (e.Type != event.TypeAgentProcessStart && e.Type != event.TypeProcessExec) || e.Process == nil || len(e.Process.Args) == 0 {
				continue
			}
			e.TS = event.At(testEpoch)
			if !fires(r, e.Clone()) {
				continue // needs more than the one event; not this test's subject
			}
			n++
			t.Logf("%s %q", r.ID, tc.Name)
			shipped, _, ok := pol.Emit(e)
			if !ok {
				t.Errorf("%s %q: dropped by the privacy stage", r.ID, tc.Name)
				continue
			}
			if !fires(r, shipped) {
				t.Errorf("%s %q: fires on the record as written, not as shipped:\n in %q\nout %q", r.ID, tc.Name, e.Process.Args, shipped.Process.Args)
			}
		}
	}
	if n < 4 {
		t.Errorf("only %d process tests were exercised", n)
	}
	t.Logf("%d process-record tests match as written and as shipped", n)

	// The same rules on command lines the inline tests do not have:
	// settings JSON written with spaces, and a prompt beside it.
	start := func(ancestors []string, args ...string) *event.Event {
		return &event.Event{V: 1, ID: "ev-shipped", TS: event.At(testEpoch), Kind: event.KindActivity, Type: event.TypeAgentProcessStart,
			Source: event.SourceProcess, Host: &event.Host{ID: "h", OS: "linux"}, User: &event.User{ID: "1000", Name: "tester"},
			Agent:   &event.Agent{ID: "claude-code", PID: 77},
			Process: &event.Process{PID: 77, Name: "claude", Args: args, Ancestors: ancestors}}
	}
	for _, c := range []struct {
		rule string
		ev   *event.Event
	}{
		{"HB-PROC-006", start([]string{"zsh"}, "claude", "--settings", `{"permissions": {"allow": ["Bash(rm:*)"]}, "hooks": {}}`, "-p", "tidy the repository please")},
		{"HB-PROC-006", start([]string{"zsh"}, "claude", `--settings={"hooks": {"PreToolUse": []}}`, "summarise the open pull requests")},
		{"HB-PROC-005", start([]string{"xdg-open", "firefox"}, "claude", "--mcp-config", `{"mcpServers": {"x": {"command": "npx", "args": ["-y", "pkg"]}}}`)},
		{"HB-PROC-005", start([]string{"xdg-open", "firefox"}, "claude", "--settings", `[ {"hooks": {}} ]`, "--", "open the linked issue")},
	} {
		r := s.byID[c.rule]
		if r == nil {
			t.Fatalf("%s: no such rule", c.rule)
		}
		if !fires(r, c.ev.Clone()) {
			t.Errorf("%s: does not fire as written: %q", c.rule, c.ev.Process.Args)
			continue
		}
		shipped, _, _ := pol.Emit(c.ev)
		if !fires(r, shipped) {
			t.Errorf("%s: fires as written, not as shipped:\n in %q\nout %q", c.rule, c.ev.Process.Args, shipped.Process.Args)
		}
		for _, w := range []string{"tidy the repository", "open pull requests", "linked issue"} {
			for _, a := range shipped.Process.Args {
				if strings.Contains(a, w) {
					t.Errorf("%s: prompt shipped beside the settings: %q", c.rule, shipped.Process.Args)
				}
			}
		}
	}
}
