package spool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A user spool is written by the hook only, so every line read from one is
// a hook record, whatever source it states: an account must not be able to
// pass a line off as a session-log record (which waits for a hook twin and
// counts as a second surface), as telemetry or as something root observed.
// The line is still read, as a hook record, and the claim is counted.
func TestSpoolLineSourceIsTheHook(t *testing.T) {
	cases := []struct {
		stated  string
		problem bool
	}{
		{"", false},
		{"hook", false},
		{"transcript", true},
		{"otel", true},
		{"process", true},
		{"scan", true},
		{"osquery", true},
		{"adapter", true},
		{"sensor", true},
		{"Transcript", true},
		{"made-up", true},
	}
	dir := privateDir(t)
	file := filepath.Join(dir, "activity-20261111.ndjson")
	var data []byte
	for _, c := range cases {
		e := activity("echo " + c.stated)
		e.Source = event.Source(c.stated)
		b, err := json.Marshal(record{V: 1, Event: e})
		if err != nil {
			t.Fatal(err)
		}
		data = append(append(data, b...), '\n')
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }})
	evs, probs, err := r.Poll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != len(cases) {
		t.Fatalf("read %d of %d lines (problems %+v)", len(evs), len(cases), probs)
	}
	want := 0
	for i, c := range cases {
		if evs[i].Source != event.SourceHook {
			t.Errorf("line stating source %q read as %q", c.stated, evs[i].Source)
		}
		if evs[i].Target == nil || evs[i].Target.Command != "echo "+c.stated {
			t.Errorf("line %d out of order or changed: %+v", i, evs[i].Target)
		}
		if c.problem {
			want++
		}
	}
	got := 0
	for _, p := range probs {
		if p.Kind == "forged_source" {
			got++
			if p.Path != file || len(p.Detail) > 80 {
				t.Errorf("problem %+v", p)
			}
		} else {
			t.Errorf("unexpected problem %+v", p)
		}
	}
	if got != want {
		t.Errorf("%d forged_source problems, want %d: %+v", got, want, probs)
	}
}

// The hook's own records, as the writer appends them, raise nothing.
func TestHookWrittenLinesStateNoOtherSource(t *testing.T) {
	dir := privateDir(t)
	w, err := OpenWriter(dir)
	if err != nil {
		t.Fatal(err)
	}
	e := activity("ls")
	e.Type = event.TypePayloadAnomaly
	for _, x := range []*event.Event{activity("echo 1"), e} {
		if err := w.Append(x); err != nil {
			t.Fatal(err)
		}
	}
	r := NewReader(ReaderOptions{Roots: func() []Root { return []Root{myRoot(dir)} }})
	evs, probs, err := r.Poll(context.Background())
	if err != nil || len(probs) != 0 || len(evs) != 2 {
		t.Fatalf("poll: %d events, problems %+v, %v", len(evs), probs, err)
	}
	for _, e := range evs {
		if e.Source != event.SourceHook {
			t.Errorf("source %q", e.Source)
		}
	}
}
