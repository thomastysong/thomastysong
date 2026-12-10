package state

import (
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A replay writes what the database lacks and nothing else: a stored row
// keeps its count and its deduplication key, which the outbox copy lacks.
func TestReplayWritesOnlyMissingDetections(t *testing.T) {
	s, _ := newStore(t)
	dev := user("dev", "1001")
	stored := detectionEvent("det-1", 0, "HB-EXEC-001", "high", "lkey", dev, "s1")
	stored.Detection.Count = 3
	mustApply(t, s, stored)

	again := detectionEvent("det-1", time.Second, "HB-EXEC-001", "high", "", dev, "s1")
	missing := detectionEvent("det-2", 2*time.Second, "HB-EXEC-001", "high", "", dev, "s2")
	other := heartbeat("hb-1", 0, "daemon", map[string]uint64{"ingest.processed": 1})
	n, err := s.Replay([]*event.Event{again, missing, other, nil, detectionEvent("", 0, "HB-EXEC-001", "high", "", dev, "")})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d rows written, want 1", n)
	}
	row := one(t, s, "detections", "event_id", "det-1")
	if row["count"] != "3" || row["dedup_key"] != "lkey" {
		t.Errorf("the stored row changed: %v", row)
	}
	if row := one(t, s, "detections", "event_id", "det-2"); row["rule_id"] != "HB-EXEC-001" || row["user"] != "dev" {
		t.Errorf("the missing row: %v", row)
	}
	if rows := mustQuery(t, s, "detections", "event_id"); len(rows) != 2 {
		t.Errorf("%d detection rows, want 2", len(rows))
	}
	// Replaying the same records again writes nothing.
	if n, err := s.Replay([]*event.Event{again, missing}); err != nil || n != 0 {
		t.Errorf("second replay: %d rows, %v", n, err)
	}
}

// Every purge is counted, also one that matched nothing, so a daemon can
// tell that the outbox may hold lines of an account the database no longer
// has.
func TestPurgesAreCounted(t *testing.T) {
	s, _ := newStore(t)
	if n, err := s.Purges(); err != nil || n != 0 {
		t.Fatalf("new database: %d purges, %v", n, err)
	}
	mustApply(t, s, detectionEvent("det-1", 0, "HB-EXEC-001", "high", "", user("dev", "1001"), "s1"))
	if _, err := s.PurgeUser("dev"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PurgeUser("nobody"); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Purges(); err != nil || n != 2 {
		t.Errorf("%d purges, %v; want 2", n, err)
	}
	if _, err := s.PurgeUser(" "); err == nil {
		t.Error("an empty purge was accepted")
	}
	if n, _ := s.Purges(); n != 2 {
		t.Errorf("a refused purge was counted: %d", n)
	}
}
