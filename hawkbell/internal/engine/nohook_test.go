package engine

import (
	"slices"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
	tlog "github.com/thomastysong/thomastysong/hawkbell/internal/transcript"
)

// Session-log records of tools the agent runs no hook for (Codex's
// code-mode wrapper and write_stdin). The fixtures are the session logs of
// real Codex CLI 0.172.0 runs against a local stand-in API.

const (
	codexCodeLog  = "../transcript/testdata/codex/rollout-0.172.0-code.jsonl"
	codexStdinLog = "../transcript/testdata/codex/rollout-0.172.0-direct-stdin.jsonl"
	codexLogPath  = "/home/u/.codex/sessions/2026/11/27/rollout-2026-11-27T17-44-40-00000000-0000-7000-8000-000000000001.jsonl"
)

func codexLogRecords(t testing.TB, file string) []*event.Event {
	return parseLog(t, tlog.FormatCodex, codexLogPath, testLines(t, file))
}

// codexHookTwins turns the records of a session log into the hook records
// Codex delivers for the same session: one per tool record, with the same
// call id, except for the tools it runs no hook for.
func codexHookTwins(logs []*event.Event) []*event.Event {
	var out []*event.Event
	for _, e := range logs {
		if e.Type != event.TypeToolPre && e.Type != event.TypeToolPost {
			continue
		}
		if e.Labels[toolmap.LabelNoHook] == "true" {
			continue
		}
		e.Source, e.Labels, e.ID, e.Dedupe = event.SourceHook, nil, "", ""
		if e.Tool.Name == "exec_command" {
			e.Tool.Name = "Bash" // the name Codex's hook payload uses
		}
		out = append(out, e)
	}
	return asCollected(out, userDev, time.Date(2026, 11, 27, 17, 44, 41, 0, time.UTC))
}

func codexProc(pid int, logs []*event.Event) *event.Event {
	ps := procStart(pid, userDev, nil)
	ps.Agent = &event.Agent{ID: logs[0].Agent.ID}
	return ps
}

func bypassIDs(h *harness) []string {
	var out []string
	for _, id := range ruleIDs(h.out.all()) {
		if id == RuleHookBypass || id == RuleHookBypassSignal {
			out = append(out, id)
		}
	}
	return out
}

func unmatchedOf(h *harness, ev *event.Event) []string {
	el := h.p.sessions[sessionKeyOf(ev)]
	if el == nil {
		return nil
	}
	var out []string
	for use := range el.Value.(*session).unmatched {
		out = append(out, use)
	}
	slices.Sort(out)
	return out
}

func TestToolsWithoutAHookAreNotABypass(t *testing.T) {
	t.Run("code mode with working hooks", func(t *testing.T) {
		for _, hookFirst := range []bool{true, false} {
			h := newHarness(t, observed)
			logs := codexLogRecords(t, codexCodeLog)
			hooks := codexHookTwins(codexLogRecords(t, codexCodeLog))
			if len(hooks) != 12 {
				// Five commands and one patch, a pre and a post each.
				t.Fatalf("%d hook records, want 12", len(hooks))
			}
			h.ingest(codexProc(910, logs))
			if hookFirst {
				h.ingest(hooks...)
				h.tick()
				h.advance(2 * time.Second)
				h.ingest(logs...)
			} else {
				h.ingest(logs...)
				h.tick()
				h.advance(2 * time.Second)
				h.ingest(hooks...)
			}
			h.tick()
			h.advance(HoldFor + time.Second)
			h.tick()
			if ids := bypassIDs(h); len(ids) != 0 {
				t.Errorf("hookFirst=%v: %v raised against hooks that reported every call they can report", hookFirst, ids)
			}
			if u := unmatchedOf(h, logs[0]); len(u) != 0 {
				t.Errorf("hookFirst=%v: unmatched calls %v", hookFirst, u)
			}
			// The three wrapper calls are still recorded and counted: the
			// session log is the only surface that has them.
			var wrappers int
			for _, e := range h.local.ofType(event.TypeToolPre) {
				if e.Tool.Name == "exec" && e.Source == event.SourceTranscript {
					wrappers++
				}
			}
			if wrappers != 3 || len(h.local.ofType(event.TypeToolPre)) != 9 {
				t.Errorf("hookFirst=%v: %d wrapper records among %d tool.pre, want 3 among 9\n%s", hookFirst, wrappers,
					len(h.local.ofType(event.TypeToolPre)), dump(h.local.ofType(event.TypeToolPre)))
			}
			if st := h.stats(); st["coverage.bypass_findings"] != 0 || st["coverage.bypass_signals"] != 0 {
				t.Errorf("hookFirst=%v: bypass counters %d/%d", hookFirst, st["coverage.bypass_findings"], st["coverage.bypass_signals"])
			}
		}
	})

	t.Run("text typed into a running shell", func(t *testing.T) {
		h := newHarness(t, observed)
		logs := codexLogRecords(t, codexStdinLog)
		hooks := codexHookTwins(codexLogRecords(t, codexStdinLog))
		if len(hooks) != 2 {
			t.Fatalf("%d hook records, want the pre and post of the one command", len(hooks))
		}
		// A third write_stdin call: with the two in the log that is as many
		// unreported calls as the finding needs.
		var third []*event.Event
		for _, e := range codexLogRecords(t, codexStdinLog) {
			if e.Tool != nil && e.Tool.UseID == "call_stub_2_0" {
				e.Tool.UseID = "call_stub_3_0"
				third = append(third, e)
			}
		}
		if len(third) != 2 {
			t.Fatalf("fixture changed: %d records for call_stub_2_0", len(third))
		}
		h.ingest(codexProc(911, logs))
		h.ingest(hooks...)
		h.ingest(logs...)
		h.ingest(third...)
		h.advance(HoldFor + time.Second)
		h.tick()
		if ids := bypassIDs(h); len(ids) != 0 {
			t.Errorf("%v raised for write_stdin calls, which have no hook event", ids)
		}
		if u := unmatchedOf(h, logs[0]); len(u) != 0 {
			t.Errorf("unmatched calls %v", u)
		}
		var typed int
		for _, e := range h.local.ofType(event.TypeToolPre) {
			if e.Tool.Name == "write_stdin" {
				typed++
			}
		}
		if typed != 3 {
			t.Errorf("%d write_stdin records, want 3: they must still be written", typed)
		}
	})

	t.Run("nested commands without hook records", func(t *testing.T) {
		// The same session with hooks that report nothing: the commands the
		// wrapper ran do have a hook event, so their silence counts.
		h := newHarness(t, observed)
		logs := codexLogRecords(t, codexCodeLog)
		h.ingest(codexProc(912, logs))
		h.ingest(logs...)
		h.advance(HoldFor + time.Second)
		h.tick()
		f := h.out.rule(RuleHookBypass)
		if len(f) != 1 {
			t.Fatalf("want one hook-bypass finding, got %v", ruleIDs(h.out.all()))
		}
		// Five commands and one patch; the three wrapper calls do not count.
		if f[0].Labels[LabelUnmatchedCalls] != "6" {
			t.Errorf("unmatched_calls %q, want 6", f[0].Labels[LabelUnmatchedCalls])
		}
		for _, u := range unmatchedOf(h, logs[0]) {
			if len(u) >= 9 && u[:9] == "call_stub" {
				t.Errorf("wrapper call %s counted as unreported", u)
			}
		}
	})
}

// The exemption is the session-log parser's statement about a tool, or the
// tool table's. A record from another surface cannot claim it.
func TestNoHookExemptionIsNotForOtherRecords(t *testing.T) {
	cases := []struct {
		name string
		mk   func(i int) *event.Event
		want bool // counted as unreported
	}{
		{"session log, ordinary tool", func(i int) *event.Event {
			return transcript(event.TypeToolPre, "nh", shell("c"+string(rune('0'+i)), "ls"))
		}, true},
		{"session log, labelled by the parser", func(i int) *event.Event {
			e := transcript(event.TypeToolPre, "nh", shell("c"+string(rune('0'+i)), "ls"))
			e.Labels = map[string]string{toolmap.LabelNoHook: "true"}
			return e
		}, false},
		{"telemetry record carrying the label", func(i int) *event.Event {
			e := base(event.SourceOTel, event.TypeToolPre, "nh", shell("c"+string(rune('0'+i)), "ls"))
			e.Labels = map[string]string{toolmap.LabelNoHook: "true"}
			return e
		}, true},
		{"label with another value", func(i int) *event.Event {
			e := transcript(event.TypeToolPre, "nh", shell("c"+string(rune('0'+i)), "ls"))
			e.Labels = map[string]string{toolmap.LabelNoHook: "false"}
			return e
		}, true},
		{"codex wrapper by name, no label", func(i int) *event.Event {
			e := transcript(event.TypeToolPre, "nh", agent("codex"), shell("c"+string(rune('0'+i)), ""))
			e.Tool.Name, e.Tool.Kind = "exec", event.ToolOther
			return e
		}, false},
		{"another agent's tool of the same name", func(i int) *event.Event {
			e := transcript(event.TypeToolPre, "nh", shell("c"+string(rune('0'+i)), ""))
			e.Tool.Name, e.Tool.Kind = "exec", event.ToolOther
			return e
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, observed)
			var first *event.Event
			for i := 0; i < 3; i++ {
				e := tc.mk(i)
				if first == nil {
					first = e
				}
				h.ingest(e)
			}
			h.advance(HoldFor + time.Second)
			h.tick()
			got := len(unmatchedOf(h, first)) == 3
			if got != tc.want {
				t.Errorf("counted as unreported: %v, want %v (unmatched %v, rules %v)", got, tc.want, unmatchedOf(h, first), ruleIDs(h.out.all()))
			}
			if raised := len(bypassIDs(h)) != 0; raised != tc.want {
				t.Errorf("bypass raised: %v, want %v", raised, tc.want)
			}
			if n := len(h.local.ofType(event.TypeToolPre)); n != 3 {
				t.Errorf("%d records written, want 3 either way", n)
			}
		})
	}
}

// A command the code-mode wrapper ran is evaluated from the session log
// alone, with the shipped rules.
func TestCodeModeCommandsAreEvaluatedFromTheLog(t *testing.T) {
	h := newHarness(t, func(c *config.Config, o *Options) { o.Rules = nil })
	h.ingest(codexLogRecords(t, codexCodeLog)...)
	h.advance(HoldFor + time.Second)
	h.tick()
	if f := h.out.rule("HB-EXEC-001"); len(f) == 0 {
		t.Fatalf("no HB-EXEC-001 for a download piped into a shell inside code mode: %v", ruleIDs(h.out.all()))
	}
}
