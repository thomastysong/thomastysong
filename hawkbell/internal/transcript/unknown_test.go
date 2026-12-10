package transcript

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

func unknownNotes(ps []Problem) []string {
	var out []string
	for _, p := range ps {
		if p.Kind == ProblemUnknownRecord {
			out = append(out, p.Detail)
		}
	}
	return out
}

// The record types Claude Code 2.1.332 writes beside the conversation are
// bookkeeping, not drift.
func TestClaudeBookkeepingTypes2_1_332(t *testing.T) {
	p, _ := ForFormat(FormatClaude)
	evs, st := parseLines(t, p, claudeMainPath,
		// Seen in session logs of 2.1.332.
		`{"type":"mode","mode":"normal","sessionId":"s1"}`,
		`{"type":"cost-state","sessionId":"s1","totalCostUSD":0.25,"totalAPIDuration":10,"modelUsage":{},"hasUnknownModelCost":false}`,
		`{"type":"frame-link","artifactCount":1,"sessionId":"s1","timestamp":"2026-11-27T10:00:00.000Z"}`,
		`{"type":"api-request","sessionId":"s1","id":"r1","timestamp":"2026-11-27T10:00:00.000Z","version":"2.1.332","querySource":"sdk","shapeHash":"h","params":{}}`,
		`{"type":"api-request-shape","sessionId":"s1","shapeHash":"h","timestamp":"2026-11-27T10:00:00.000Z","version":"2.1.332","shape":{}}`,
		`{"type":"api-request-blob","sessionId":"s1","hash":"b","message":{"role":"user","content":"must not become a prompt"}}`,
		// Written by the same session-metadata writer of the 2.1.332 binary.
		`{"type":"permission-mode","permissionMode":"plan","sessionId":"s1"}`,
		`{"type":"repl-mode","replMode":true,"sessionId":"s1"}`,
		`{"type":"agent-setting","agentSetting":"x","sessionId":"s1"}`,
		`{"type":"relocated","relocatedCwd":"/w2","sessionId":"s1"}`,
		`{"type":"memory-mode","mode":"on","sessionId":"s1"}`,
		`{"type":"session-owner","sessionId":"s1"}`,
		`{"type":"worktree-state","worktreeSession":{},"sessionId":"s1"}`,
		`{"type":"derived-from","v":1,"sessionId":"s1","sessions":[]}`,
		`{"type":"data-flow-records","v":1,"sessionId":"s1","records":[]}`,
		`{"type":"history-suppression","sessionId":"s1","cause":"migration"}`,
		`{"type":"bridge-session","sessionId":"s1","bridgeSessionId":"b"}`,
		`{"type":"hybrid-organization","organizationUuid":"o","sessionId":"s1"}`,
		`{"type":"isolation-latch","side":"a","sessionId":"s1"}`,
		`{"type":"dev-mods","folder":"/m","sessionId":"s1"}`,
		// Still unknown.
		`{"type":"hologram","sessionId":"s1"}`,
	)
	if len(evs) != 0 {
		t.Errorf("bookkeeping records produced events: %v", briefs(evs))
	}
	if st.Unknown != 1 || st.Malformed != 0 {
		t.Errorf("unknown=%d malformed=%d, want only the made-up type counted", st.Unknown, st.Malformed)
	}
	// "mode" is the session's mode (normal or coordinator) and is written
	// beside "permission-mode", not in its place: the permission mode is
	// still read from the latter.
	if st.PermissionMode != "plan" {
		t.Errorf("permission mode = %q", st.PermissionMode)
	}
}

// One record of an unknown type: counted for its format, named once, and
// far from the share that means the format itself has changed.
func TestTailUnknownRecordsCountedAndNamed(t *testing.T) {
	e := newEnv(t)
	path := e.claude("s1")
	var ls []string
	for i := 0; i < 30; i++ {
		ls = append(ls, claudePrompt("s1", i, "p"))
	}
	ls = append(ls, `{"type":"hologram","sessionId":"s1"}`, "not json at all", `{"type":"mode","mode":"normal","sessionId":"s1"}`)
	writeFile(t, path, lines(ls...))
	tl := e.tailer()
	evs, probs := mustPoll(t, tl)
	if len(evs) != 30 {
		t.Fatalf("events = %d", len(evs))
	}
	if hasProblem(probs, ProblemSchemaDrift, "") {
		t.Errorf("one unknown record tripped schema drift: %+v", probs)
	}
	notes := unknownNotes(probs)
	if len(notes) != 1 || !strings.Contains(notes[0], `"hologram"`) || !strings.Contains(notes[0], FormatClaude) {
		t.Fatalf("first-seen notes = %q (problems %+v)", notes, probs)
	}
	if len(probs) != 1 || probs[0].Path != path || probs[0].SessionID != "s1" {
		t.Errorf("problems = %+v", probs)
	}
	stats := tl.TakeStats()
	if got, want := stats[FormatClaude], (FormatStats{Lines: 33, Unknown: 1, Malformed: 1}); got != want || len(stats) != 1 {
		t.Errorf("stats = %+v, want %s: %+v", stats, FormatClaude, want)
	}
	// Taken means taken.
	if again := tl.TakeStats(); len(again) != 0 {
		t.Errorf("second TakeStats = %+v", again)
	}

	// More of the same type: counted, not announced again. A second type
	// is announced. Nothing already read is counted twice.
	appendFile(t, path, lines(`{"type":"hologram","sessionId":"s1"}`, `{"type":"hologram","sessionId":"s1"}`, `{"type":"tachyon-state","sessionId":"s1"}`))
	_, probs = mustPoll(t, tl)
	if notes := unknownNotes(probs); len(notes) != 1 || !strings.Contains(notes[0], `"tachyon-state"`) {
		t.Errorf("notes after the append = %q", notes)
	}
	if got, want := tl.TakeStats()[FormatClaude], (FormatStats{Lines: 3, Unknown: 3}); got != want {
		t.Errorf("stats after the append = %+v, want %+v", got, want)
	}
	if _, probs = mustPoll(t, tl); len(probs) != 0 || len(tl.TakeStats()) != 0 {
		t.Errorf("an idle poll reported %+v", probs)
	}

	// A restarted sensor does not count what the old one read.
	tl2 := e.tailer()
	if evs, probs := mustPoll(t, tl2); len(evs) != 0 || len(probs) != 0 || len(tl2.TakeStats()) != 0 {
		t.Errorf("after a restart: events=%d problems=%+v", len(evs), probs)
	}
}

// A file adopted at its end is primed from its head; what priming parses
// is not read, so it is neither counted nor announced.
func TestTailUnknownRecordsNotCountedWhilePriming(t *testing.T) {
	e := newEnv(t)
	e.opts.FromStart = false
	path := e.claude("s1")
	writeFile(t, path, lines(claudePrompt("s1", 0, "old"), `{"type":"hologram","sessionId":"s1"}`, "garbage"))
	tl := e.tailer()
	if evs, probs := mustPoll(t, tl); len(evs) != 0 || len(probs) != 0 || len(tl.TakeStats()) != 0 {
		t.Fatalf("priming: events=%d problems=%+v", len(evs), probs)
	}
	appendFile(t, path, lines(`{"type":"hologram","sessionId":"s1"}`))
	_, probs := mustPoll(t, tl)
	if notes := unknownNotes(probs); len(notes) != 1 {
		t.Errorf("notes = %q", notes)
	}
	if got, want := tl.TakeStats()[FormatClaude], (FormatStats{Lines: 1, Unknown: 1}); got != want {
		t.Errorf("stats = %+v, want %+v", got, want)
	}
}

// Type names come from the log. A hostile one is not repeated in a note,
// and many of them cannot grow the tailer's memory or flood the reports.
func TestTailUnknownRecordNamesHostile(t *testing.T) {
	e := newEnv(t)
	path := e.claude("s1")
	ls := []string{
		`{"type":"has space and \"quotes\"\n","sessionId":"s1"}`,
		`{"type":"` + strings.Repeat("x", 4096) + `","sessionId":"s1"}`,
		`{"type":"<script>alert(1)</script>","sessionId":"s1"}`,
		`{"sessionId":"s1"}`,
		`{"type":7,"sessionId":"s1"}`,
	}
	for i := 0; i < 2000; i++ {
		ls = append(ls, fmt.Sprintf(`{"type":"gen-%d","sessionId":"s1"}`, i))
	}
	writeFile(t, path, lines(ls...))
	tl := e.tailer()
	_, probs := mustPoll(t, tl)
	notes := unknownNotes(probs)
	// One read of one file names at most maxUnknownKinds types.
	if len(notes) == 0 || len(notes) > maxUnknownKinds {
		t.Fatalf("%d first-seen notes from one read, want at most %d", len(notes), maxUnknownKinds)
	}
	if got := tl.TakeStats()[FormatClaude]; got.Unknown != 2005 || got.Lines != 2005 {
		t.Errorf("stats = %+v", got)
	}
	// And one tailer at most maxUnknownNotes, however many keep coming.
	for round := 0; round < 5; round++ {
		var more []string
		for i := 0; i < 100; i++ {
			more = append(more, fmt.Sprintf(`{"type":"round%d-%d","sessionId":"s1"}`, round, i))
		}
		appendFile(t, path, lines(more...))
		_, probs := mustPoll(t, tl)
		notes = append(notes, unknownNotes(probs)...)
	}
	if len(notes) != maxUnknownNotes {
		t.Errorf("%d first-seen notes in all, want the cap of %d", len(notes), maxUnknownNotes)
	}
	for _, n := range notes {
		if len(n) > 256 || strings.ContainsAny(n, "<>\n") || strings.Contains(n, "has space") || strings.Contains(n, "xxxx") {
			t.Errorf("note repeats a hostile type name: %q", n)
		}
	}
	appendFile(t, path, lines(`{"type":"one-more-new-type","sessionId":"s1"}`))
	if _, probs := mustPoll(t, tl); len(probs) != 0 {
		t.Errorf("a note past the cap: %+v", probs)
	}
	if got := tl.TakeStats()[FormatClaude]; got.Unknown != 501 {
		t.Errorf("records past the cap are still counted: %+v", got)
	}
}

// Every format names what it does not know.
func TestUnknownRecordsNamedPerFormat(t *testing.T) {
	e := newEnv(t)
	files := map[string][]string{
		filepath.Join(e.home, ".codex", "sessions", "2026", "11", "01", "rollout-2026-11-01T10-00-00-abc.jsonl"): {
			`{"timestamp":"2026-11-01T10:00:00.000Z","type":"session_meta","payload":{"id":"c1","cwd":"/w"}}`,
			`{"timestamp":"2026-11-01T10:00:15.000Z","type":"brand_new_item","payload":{}}`,
			`{"timestamp":"2026-11-01T10:00:16.000Z","type":"response_item","payload":{"type":"hologram_call","call_id":"call_7"}}`,
			`{"timestamp":"2026-11-01T10:00:17.000Z","type":"event_msg","payload":{"type":"never_seen_before"}}`,
			`{"timestamp":"2026-11-01T10:00:18.000Z","type":"event_msg","payload":{"type":"item_completed","item":{"type":"HologramCall","id":"h1"}}}`,
		},
		filepath.Join(e.home, ".copilot", "session-state", "8f14e45f-ceea-4672-a1b2-0123456789ab", "events.jsonl"): {
			`{"type":"quantum.event","id":"e1","timestamp":"2026-11-01T10:00:00.000Z","data":{}}`,
		},
	}
	for path, ls := range files {
		writeFile(t, path, lines(ls...))
	}
	tl := e.tailer()
	_, probs := mustPoll(t, tl)
	got := strings.Join(unknownNotes(probs), "\n")
	for _, want := range []string{`"brand_new_item"`, `"response_item:hologram_call"`, `"event_msg:never_seen_before"`, `"item:HologramCall"`, `"quantum.event"`} {
		if !strings.Contains(got, want) {
			t.Errorf("no note names %s:\n%s", want, got)
		}
	}
	stats := tl.TakeStats()
	if stats[FormatCodex].Unknown != 4 || stats[FormatCopilot].Unknown != 1 {
		t.Errorf("stats = %+v", stats)
	}
}
