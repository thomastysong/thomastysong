package state

import (
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A heartbeat dated in the future is not a fresh heartbeat. It is what a
// clock that ran ahead leaves behind (no time sync at boot, a VM that
// drifted), and a guard with only a lower bound would accept it for as
// long as the clock was ahead, with the sensor stopped.
func TestHeartbeatGuardRejectsFutureBeat(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ahead time.Duration // heartbeat relative to the real clock
		alert bool          // the 30-minute guard holds
		guard bool          // the 24-hour guard holds
	}{
		{"now", 0, true, true},
		{"two minutes ahead: ordinary clock disagreement", 2 * time.Minute, true, true},
		{"one hour ahead", time.Hour, false, false},
		{"one year ahead", 365 * 24 * time.Hour, false, false},
		{"31 minutes old", -31 * time.Minute, false, true},
		{"25 hours old", -25 * time.Hour, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newStore(t)
			// The sensor's own clock is the one that is off.
			s.now = func() time.Time { return time.Now().Add(tc.ahead) }
			hb := heartbeat("hb", 0, "w", nil)
			hb.TS = event.At(s.now())
			mustApply(t, s, hb)
			if err := s.MarkScan(s.now().Add(-time.Minute), s.now(), nil); err != nil {
				t.Fatal(err)
			}
			db := atcViews(t, s)
			holds := func(q string) bool {
				t.Helper()
				var one int
				err := db.QueryRow(strings.TrimSuffix(q, ";")).Scan(&one)
				if err != nil && !strings.Contains(err.Error(), "no rows") {
					t.Fatalf("%v\n%s", err, q)
				}
				return err == nil
			}
			if got := holds("SELECT 1 WHERE " + HeartbeatGuard(DefaultAlertMaxAge)); got != tc.alert {
				t.Errorf("30-minute guard = %v, want %v", got, tc.alert)
			}
			if got := holds("SELECT 1 WHERE " + HeartbeatGuard(0)); got != tc.guard {
				t.Errorf("24-hour guard = %v, want %v", got, tc.guard)
			}
			for _, p := range Policies {
				want := tc.guard
				if p.Name == "sensor_reporting" {
					want = tc.alert
				}
				if got := holds(p.Query); got != want {
					t.Errorf("policy %s passes = %v, want %v", p.Name, got, want)
				}
			}
		})
	}
	g := HeartbeatGuard(DefaultAlertMaxAge)
	if !strings.Contains(g, "'-1800 seconds'") || !strings.Contains(g, "'+300 seconds'") {
		t.Errorf("guard bounds: %s", g)
	}
}

// Once the clock is right again the next heartbeat must replace a stored
// one from the future; otherwise a running sensor would fail the guard
// until real time caught up, and a stopped one would pass it.
func TestCorrectedClockHealsHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		name   string
		skew   time.Duration // how far ahead the clock was for the first beat
		healed bool          // the second beat, at the real time, replaces it
	}{
		{"nine hours ahead", 9 * time.Hour, true},
		{"one year ahead", 365 * 24 * time.Hour, true},
		{"six minutes ahead: past the slack", 6 * time.Minute, true},
		// Within the slack the newer value stands, as for any late record.
		{"two minutes ahead", 2 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := newStore(t)
			c.add(tc.skew)
			first := heartbeat("hb-ahead", 0, "w", nil)
			first.TS = event.At(c.now())
			mustApply(t, s, first)
			ahead := FormatTime(c.now())
			if got := one(t, s, "health", "mode", "daemon")["heartbeat"]; got != ahead {
				t.Fatalf("premise: stored heartbeat = %s, want %s", got, ahead)
			}
			c.add(-tc.skew) // the clock is stepped back
			second := heartbeat("hb-real", 0, "w", nil)
			second.TS = event.At(c.now())
			mustApply(t, s, second)
			want := ahead
			if tc.healed {
				want = FormatTime(c.now())
			}
			if got := one(t, s, "health", "mode", "daemon")["heartbeat"]; got != want {
				t.Errorf("heartbeat after the clock was corrected = %s, want %s", got, want)
			}
		})
	}

	// A record that arrives late still never moves the beat back.
	s, c := newStore(t)
	mustApply(t, s, heartbeat("hb-2", 0, "w", nil))
	c.add(time.Minute)
	mustApply(t, s, heartbeat("hb-1", -10*time.Minute, "w", nil))
	if got := one(t, s, "health", "mode", "daemon")["heartbeat"]; got != FormatTime(t0) {
		t.Errorf("a late record moved the heartbeat to %s", got)
	}
}
