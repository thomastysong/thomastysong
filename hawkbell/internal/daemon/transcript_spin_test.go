package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The runner polls again at once only while a poll's budget kept content
// from being read. A session document that its owner keeps touching is read
// again on every change, but at the poll interval: no back-to-back polls
// that read the same bytes again (each also runs discovery over every home
// and commits the checkpoints).
func TestTranscriptRunnerDoesNotSpinOnTouchedDocument(t *testing.T) {
	defer func(b int64) { transcriptPollBytes = b }(transcriptPollBytes)
	transcriptPollBytes = 64 << 10
	f := newFixture(t)
	d := f.queueDaemon(1<<14, &captureSink{})
	r := newTranscriptRunner(d)
	ctx := context.Background()
	r.step(ctx) // primes the roots

	var b strings.Builder
	b.WriteString(`{"sessionId":"s-doc","projectHash":"0","startTime":"2026-11-01T08:00:00.000Z","lastUpdated":"2026-11-01T08:00:00.000Z","messages":[`)
	for i := 0; b.Len() < 4*int(transcriptPollBytes); i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":"m%d","timestamp":"2026-11-01T08:00:00.000Z","type":"gemini","content":"%s"}`, i, strings.Repeat("x", 2000))
	}
	b.WriteString("]}")
	doc := filepath.Join(f.user.Home, ".gemini", "tmp", "proj", "chats", "session-2026-11-01T08-00-7b1c2d3e.json")
	mustWrite(t, doc, b.String(), 0o600)
	when := time.Now()
	for i := 0; i < 10; i++ {
		when = when.Add(time.Second)
		if err := os.Chtimes(doc, when, when); err != nil {
			t.Fatal(err)
		}
		r.step(ctx)
		if r.more {
			t.Fatalf("step %d: the runner asks for another poll at once for a document that only changed its time", i)
		}
	}
}
