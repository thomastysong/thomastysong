package daemon

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/sink"
	"github.com/thomastysong/thomastysong/hawkbell/internal/transcript"
)

// TranscriptStatus is what the daemon's last heartbeat in the outbox says
// about the session-log reader: whether the logs it reads have changed
// shape (a new release of an agent) and what it could not read. The state
// database has no room for these counters; the heartbeat carries them.
type TranscriptStatus struct {
	// Found is false when no daemon heartbeat could be read from the
	// outbox (the daemon has not run, the outbox is in OCSF, or it cannot
	// be read: Error).
	Found     bool      `json:"found"`
	Heartbeat time.Time `json:"heartbeat,omitzero"`
	Error     string    `json:"error,omitempty"`
	// The transcripts surface of that heartbeat.
	Status      string `json:"status,omitempty"`
	Reason      string `json:"reason,omitempty"`
	Errors      uint64 `json:"errors,omitempty"`
	SchemaDrift bool   `json:"schema_drift,omitempty"`
	// UnknownRecord counts record types the parsers do not know, each once
	// (transcript.unknown_record); ArchiveAbandoned compressed logs not read
	// to their end (transcript.archive_abandoned). Both count since the
	// daemon started.
	UnknownRecord    uint64 `json:"unknown_record,omitempty"`
	ArchiveAbandoned uint64 `json:"archive_abandoned,omitempty"`
	// Formats holds the per-format counts (transcript.<name>.<format>).
	Formats map[string]TranscriptFormat `json:"formats,omitempty"`
}

// TranscriptFormat is what the reader read of one log format.
type TranscriptFormat struct {
	Lines     uint64 `json:"lines,omitempty"`
	Unknown   uint64 `json:"unknown_records,omitempty"`
	Malformed uint64 `json:"malformed_records,omitempty"`
	Oversize  uint64 `json:"oversize_lines,omitempty"`
}

const (
	// heartbeatTail is how much of the end of a health segment is read
	// looking for the last heartbeat, and heartbeatSegments how many of
	// the newest segments are tried.
	heartbeatTail     = 1 << 20
	heartbeatSegments = 3
	// maxFormats bounds the per-format map: the format names come from the
	// heartbeat, which the daemon writes from a closed list, but the file
	// is read without trusting that.
	maxFormats = 32
)

// transcriptStatus reads the last daemon heartbeat of the outbox in dir,
// written in format (output.format).
func transcriptStatus(dir, format string) TranscriptStatus {
	return transcriptStatusOf(daemonHeartbeat(dir, format))
}

// daemonHeartbeat is the last daemon heartbeat of the outbox in dir,
// written in format (output.format); nil with the reason when it cannot be
// read, nil without one when there is none.
func daemonHeartbeat(dir, format string) (*event.Event, string) {
	if format != "" && format != "native" {
		return nil, "the outbox is written in " + clipText(format, 16) + ": heartbeats are not read back"
	}
	hb, err := lastHeartbeat(dir)
	if err != nil {
		return nil, err.Error()
	}
	return hb, ""
}

// transcriptStatusOf is what heartbeat hb says about the session-log
// reader; why is daemonHeartbeat's reason when hb is nil.
func transcriptStatusOf(hb *event.Event, why string) TranscriptStatus {
	var ts TranscriptStatus
	if hb == nil {
		ts.Error = why
		return ts
	}
	ts.Found, ts.Heartbeat = true, hb.TS.Time.UTC()
	for _, s := range hb.Health.Surfaces {
		if s.Name == "transcripts" {
			ts.Status, ts.Reason, ts.Errors, ts.SchemaDrift = s.Status, s.Reason, s.Errors, s.SchemaDrift
		}
	}
	c := hb.Health.Counters
	ts.UnknownRecord = c["transcript.unknown_record"]
	ts.ArchiveAbandoned = c["transcript."+transcript.ProblemArchiveAbandoned]
	for k, v := range c {
		rest, ok := strings.CutPrefix(k, "transcript.")
		if !ok || v == 0 {
			continue
		}
		name, format, ok := strings.Cut(rest, ".")
		if !ok || format == "" || strings.Contains(format, ".") {
			continue
		}
		f, known := ts.Formats[format]
		if !known && len(ts.Formats) >= maxFormats {
			continue
		}
		switch name {
		case "lines":
			f.Lines = v
		case "unknown_records":
			f.Unknown = v
		case "malformed_records":
			f.Malformed = v
		case "oversize_lines":
			f.Oversize = v
		default:
			continue
		}
		if ts.Formats == nil {
			ts.Formats = map[string]TranscriptFormat{}
		}
		ts.Formats[format] = f
	}
	return ts
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// lastHeartbeat returns the newest daemon heartbeat in the outbox's health
// stream, or nil when there is none. It reads the end of the newest few
// segments only, through descriptors that do not follow links.
func lastHeartbeat(dir string) (*event.Event, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range ents {
		if st, ok := sink.ParseSegmentName(e.Name()); ok && st == "health" && e.Type().IsRegular() {
			names = append(names, e.Name())
		}
	}
	// Segment names sort by hour and number within a stream.
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	if len(names) > heartbeatSegments {
		names = names[:heartbeatSegments]
	}
	for _, n := range names {
		if hb := heartbeatIn(filepath.Join(dir, n)); hb != nil {
			return hb, nil
		}
	}
	return nil, nil
}

// heartbeatIn returns the last complete daemon heartbeat line in the last
// heartbeatTail bytes of a segment.
func heartbeatIn(path string) *event.Event {
	f, err := platform.OpenNoFollow(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	off := max(fi.Size()-heartbeatTail, 0)
	b, err := io.ReadAll(io.LimitReader(io.NewSectionReader(f, off, fi.Size()-off), heartbeatTail))
	if err != nil {
		return nil
	}
	if off > 0 {
		// The first line is cut: start after it.
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b = b[i+1:]
		} else {
			return nil
		}
	}
	// Only complete lines: a torn or growing end is skipped.
	if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
		b = b[:i]
	} else {
		return nil
	}
	lines := bytes.Split(b, []byte{'\n'})
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		if !bytes.Contains(l, []byte(`"health.heartbeat"`)) {
			continue
		}
		var ev event.Event
		if json.Unmarshal(l, &ev) != nil || ev.Type != event.TypeHealthHeartbeat || ev.Health == nil || ev.Health.Mode != "daemon" {
			continue
		}
		return &ev
	}
	return nil
}
