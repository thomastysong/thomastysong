package state

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A row a time-bounded policy can no longer see is not worth protecting:
// rows dated before the policy's window must not crowd newer findings out
// of a capped table, and one account's rows must not crowd out everyone
// else's, while a violation the policy does see still survives every flood.

// floodDetections returns n findings of one account, each its own session
// and dedup key, aged from ago (oldest) to ago-n ms.
func floodDetections(now time.Time, who *event.User, sev string, ago time.Duration, n int) []*event.Event {
	evs := make([]*event.Event, n)
	for i := range evs {
		e := detectionEvent(fmt.Sprintf("f%05d", i), 0, "HB-NOISE-001", sev, fmt.Sprintf("k%05d", i), who, fmt.Sprintf("s%05d", i))
		e.TS = event.At(now.Add(-ago + time.Duration(i)*time.Millisecond))
		evs[i] = e
	}
	return evs
}

func TestDetectionEvictionFollowsPolicyWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the detections table past its cap")
	}
	limit := RowCaps()["detections"]
	victim, dev := user("victim", "1001"), user("dev", "1000")
	type finding struct {
		id, sev string
		ago     time.Duration
		after   bool // recorded after the flood instead of before it
	}
	for _, tc := range []struct {
		name     string
		findings []finding
		floodSev string
		floodAge time.Duration
		flooder  *event.User
		wantKept []string // finding ids still in the table
		wantGone []string
		wantFail bool // the 24 h policy has a violating row
	}{
		{
			name:     "high rows older than the window give way to a new medium finding",
			findings: []finding{{"new-medium", "medium", 0, true}},
			floodSev: "high", floodAge: 25 * time.Hour, flooder: dev,
			wantKept: []string{"new-medium"}, wantFail: false,
		},
		{
			name:     "high rows older than the 7-day report give way to a new low finding",
			findings: []finding{{"new-low", "low", 0, true}},
			floodSev: "critical", floodAge: 8 * 24 * time.Hour, flooder: dev,
			wantKept: []string{"new-low"}, wantFail: false,
		},
		{
			name:     "the account's own old high rows give way too",
			findings: []finding{{"new-medium", "medium", 0, true}},
			floodSev: "high", floodAge: 25 * time.Hour, flooder: victim,
			wantKept: []string{"new-medium"}, wantFail: false,
		},
		{
			name:     "a high finding inside the window outlasts an old high flood",
			findings: []finding{{"genuine-high", "high", 23 * time.Hour, false}},
			floodSev: "high", floodAge: 25 * time.Hour, flooder: dev,
			wantKept: []string{"genuine-high"}, wantFail: true,
		},
		{
			name:     "a high finding inside the window outlasts a fresh medium flood",
			findings: []finding{{"genuine-high", "high", 23 * time.Hour, false}},
			floodSev: "medium", floodAge: time.Hour, flooder: dev,
			wantKept: []string{"genuine-high"}, wantFail: true,
		},
		{
			name: "a fresh forged high flood keeps the policy failing and another account's findings",
			findings: []finding{
				{"genuine-high", "high", 2 * time.Hour, false},
				{"older-medium", "medium", 3 * time.Hour, false},
				{"new-medium", "medium", 0, true},
			},
			floodSev: "high", floodAge: time.Hour, flooder: dev,
			wantKept: []string{"genuine-high", "older-medium", "new-medium"}, wantFail: true,
		},
		{
			name:     "one account alone: an old medium finding still goes with the oldest",
			findings: []finding{{"old-medium", "medium", 3 * time.Hour, false}},
			floodSev: "medium", floodAge: time.Hour, flooder: victim,
			wantGone: []string{"old-medium"}, wantFail: false,
		},
		{
			name:     "one account alone: a high finding older than the window goes with the oldest",
			findings: []finding{{"old-high", "high", 26 * time.Hour, false}},
			floodSev: "low", floodAge: time.Hour, flooder: victim,
			wantGone: []string{"old-high"}, wantFail: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newStore(t)
			s.now = time.Now // the policy compares against SQLite's own clock
			now := time.Now()
			mk := func(f finding) *event.Event {
				e := detectionEvent(f.id, 0, "HB-EXEC-001", f.sev, f.id, victim, f.id)
				e.Integrity = event.IntegrityRoot
				e.TS = event.At(now.Add(-f.ago))
				return e
			}
			for _, f := range tc.findings {
				if !f.after {
					mustApply(t, s, mk(f))
				}
			}
			n := limit + floodExtra
			if tc.flooder == victim {
				n -= len(tc.findings) // the account fills the table exactly past its cap
			}
			applyChunks(t, s, "detections", floodDetections(now, tc.flooder, tc.floodSev, tc.floodAge, n))
			for _, f := range tc.findings {
				if f.after {
					mustApply(t, s, mk(f))
				}
			}
			if n := count(t, s, "detections"); n != limit {
				t.Fatalf("detections = %d rows, want the cap %d", n, limit)
			}
			for _, id := range tc.wantKept {
				if count(t, s, "detections WHERE event_id = ?", id) != 1 {
					t.Errorf("%s was evicted", id)
				}
			}
			for _, id := range tc.wantGone {
				if count(t, s, "detections WHERE event_id = ?", id) != 0 {
					t.Errorf("%s was kept while newer rows of its kind were evicted", id)
				}
			}
			db := atcViews(t, s)
			if got := violates(t, db, "no_high_detections_24h"); got != tc.wantFail {
				t.Errorf("24 h policy violation = %v, want %v", got, tc.wantFail)
			}
			// What a 7-day report over the table returns still holds every
			// kept finding of the last week.
			var week int
			if err := db.QueryRow("SELECT count(*) FROM hawkbell_detections WHERE user = 'victim' AND ts >= " +
				SQLTimeAgo(7*24*time.Hour)).Scan(&week); err != nil {
				t.Fatal(err)
			}
			if want := len(tc.wantKept); tc.flooder != victim && week != want {
				t.Errorf("7-day report sees %d of the account's findings, want %d", week, want)
			}
		})
	}
}

// Each account keeps its newest share of the table ahead of the others: a
// flood is cut back to the flooder's share once other accounts need the
// room, and an account over its share loses its own oldest rows first.
func TestDetectionShareBoundsOneAccount(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the detections table past its cap")
	}
	limit, share := RowCaps()["detections"], mustTable("detections").share
	if share <= 0 || share >= limit || limit%share != 0 {
		t.Fatalf("detections share = %d, want a proper divisor of the cap %d", share, limit)
	}
	s, _ := newStore(t)
	s.now = time.Now
	now := time.Now()
	dev := user("dev", "1000")
	applyChunks(t, s, "detections", floodDetections(now, dev, "high", time.Hour, limit+floodExtra))
	if n := count(t, s, "detections"); n != limit {
		t.Fatalf("detections = %d rows, want the cap %d while only one account writes", n, limit)
	}
	// Other accounts' findings arrive, older than the flood and of a
	// severity no policy fails on; each stays within its share.
	others := limit/share - 1
	mk := func(acct, i int, ago time.Duration) *event.Event {
		id := fmt.Sprintf("u%d-%05d", acct, i)
		e := detectionEvent(id, 0, "HB-CRED-002", "low", id, user(fmt.Sprintf("u%d", acct), fmt.Sprintf("%d", 2000+acct)), id)
		e.TS = event.At(now.Add(-ago + time.Duration(i)*time.Millisecond))
		return e
	}
	for a := 0; a < others; a++ {
		evs := make([]*event.Event, share)
		for i := range evs {
			evs[i] = mk(a, i, 2*time.Hour)
		}
		applyChunks(t, s, "detections", evs)
	}
	if n := count(t, s, "detections WHERE user = 'dev'"); n != share {
		t.Errorf("flooding account keeps %d rows, want its share %d", n, share)
	}
	for a := 0; a < others; a++ {
		if n := count(t, s, "detections WHERE user = ?", fmt.Sprintf("u%d", a)); n != share {
			t.Errorf("account u%d keeps %d rows, want all %d", a, n, share)
		}
	}
	if n := count(t, s, "detections WHERE event_id = ?", fmt.Sprintf("f%05d", limit+floodExtra-1)); n != 1 {
		t.Error("the flooding account's newest row was evicted")
	}
	// The policy still sees the flood.
	if !violates(t, atcViews(t, s), "no_high_detections_24h") {
		t.Error("the flooding account's high findings no longer fail the policy")
	}
	// An account past its own share now loses its own oldest rows, not the
	// flooder's share.
	more := make([]*event.Event, 10)
	for i := range more {
		more[i] = mk(0, share+i, time.Hour)
	}
	mustApply(t, s, more...)
	if n := count(t, s, "detections WHERE user = 'dev'"); n != share {
		t.Errorf("flooding account keeps %d rows after another went past its share, want %d", n, share)
	}
	if n := count(t, s, "detections WHERE user = 'u0'"); n != share {
		t.Errorf("account u0 keeps %d rows, want its share %d", n, share)
	}
	if n := count(t, s, "detections WHERE event_id IN ('u0-00000', 'u0-00009')"); n != 0 {
		t.Error("the oldest rows of the account over its share survived")
	}
}

// The protected window is the one the stock policies read.
func TestPolicyWindowIsTheEvictionWindow(t *testing.T) {
	p, _ := PolicyByName("no_high_detections_24h")
	if want := SQLTimeAgo(PolicyLookback); !strings.Contains(p.Violation, want) {
		t.Errorf("policy %q does not read the eviction window %s", p.Violation, want)
	}
	for _, table := range []string{"detections", "sessions"} {
		if !strings.Contains(mustTable(table).evict, policySince) {
			t.Errorf("%s protects its policy rows whatever their age: %s", table, mustTable(table).evict)
		}
	}
}

func TestSessionEvictionFollowsPolicyWindow(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the sessions table past its cap")
	}
	limit := RowCaps()["sessions"]
	summary := func(id, mode string, u *event.User, ts time.Duration) *event.Event {
		return &event.Event{
			ID: "sum-" + id, TS: at(ts), Kind: event.KindSummary, User: u, Agent: &event.Agent{ID: "claude-code"},
			Session: &event.Session{ID: id, PermissionMode: mode}, Summary: &event.Summary{},
		}
	}
	dev, victim := user("dev", "1000"), user("victim", "1001")
	for _, tc := range []struct {
		name     string
		target   *event.Event // recorded after the flood
		before   bool         // recorded before the flood instead
		floodAge time.Duration
		floodMd  string
		wantKept bool
	}{
		{"bypass sessions older than the window give way to a new session",
			summary("the-session", "default", victim, 0), false, 25 * time.Hour, "bypass", true},
		{"a bypass session inside the window outlasts old bypass sessions",
			summary("the-session", "bypass", victim, -23*time.Hour), true, 25 * time.Hour, "bypass", true},
		{"a bypass session older than the window goes with the oldest",
			summary("the-session", "bypass", victim, -25*time.Hour), true, time.Hour, "default", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newStore(t) // fixed clock at t0: the window is computed from it
			if tc.before {
				mustApply(t, s, tc.target)
			}
			evs := make([]*event.Event, limit+floodExtra)
			for i := range evs {
				evs[i] = summary(fmt.Sprintf("forged-%05d", i), tc.floodMd, dev, -tc.floodAge+time.Duration(i)*time.Millisecond)
			}
			applyChunks(t, s, "sessions", evs)
			if !tc.before {
				mustApply(t, s, tc.target)
			}
			if n := count(t, s, "sessions"); n != limit {
				t.Fatalf("sessions = %d rows, want the cap %d", n, limit)
			}
			kept := count(t, s, "sessions WHERE session_ref = ?", SessionRef("1001", "claude-code", "the-session")) == 1
			if kept != tc.wantKept {
				t.Errorf("session kept = %v, want %v", kept, tc.wantKept)
			}
		})
	}
}

// The hooks policy shipped for Fleet fails on every hook-capable agent
// whose hooks are not managed, including an install discovery saw with no
// account context (empty hooks): such a row must outlast newer compliant
// rows, while empty hooks on any other asset protect nothing.
func TestAgentEvictionKeepsUnhookedHookCapableInstall(t *testing.T) {
	if testing.Short() {
		t.Skip("fills the agents table past its cap")
	}
	limit := RowCaps()["agents"]
	dev := user("dev", "1000")
	for _, tc := range []struct {
		name     string
		target   event.Asset
		wantKept bool
	}{
		{"system install of a hook-capable agent with no hook state", event.Asset{ID: "target", Kind: event.AssetAgent,
			CatalogID: "claude-code", Scope: event.ScopeSystem}, true},
		{"hook-capable agent reported unsupported", event.Asset{ID: "target", Kind: event.AssetAgent,
			CatalogID: "codex", Telemetry: &event.Telemetry{Hooks: "unsupported"}}, true},
		{"hook-capable agent with user hooks", event.Asset{ID: "target", Kind: event.AssetAgent,
			CatalogID: "cursor-agent", Telemetry: &event.Telemetry{Hooks: "user"}}, true},
		{"hook-capable agent with managed hooks", event.Asset{ID: "target", Kind: event.AssetAgent,
			CatalogID: "gemini-cli", Telemetry: &event.Telemetry{Hooks: "managed"}}, false},
		{"agent without a hook dialect and no hook state", event.Asset{ID: "target", Kind: event.AssetAgent,
			CatalogID: "aider", Scope: event.ScopeSystem}, false},
		{"app with no hook state", event.Asset{ID: "target", Kind: event.AssetApp, CatalogID: "chatgpt-desktop"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newStore(t)
			mustApply(t, s, assetEvent(-time.Minute, tc.target, nil))
			evs := make([]*event.Event, limit+floodExtra)
			for i := range evs {
				a := event.Asset{ID: fmt.Sprintf("fill-%05d", i), Kind: event.AssetAgent, CatalogID: "claude-code",
					Scope: event.ScopeUser, Owner: "dev", Telemetry: &event.Telemetry{Hooks: "managed"}}
				evs[i] = assetEvent(0, a, dev)
			}
			applyChunks(t, s, "agents", evs)
			if n := count(t, s, "agents"); n != limit {
				t.Fatalf("agents = %d rows, want the cap %d", n, limit)
			}
			if kept := count(t, s, "agents WHERE asset_id = 'target'") == 1; kept != tc.wantKept {
				t.Errorf("kept = %v, want %v", kept, tc.wantKept)
			}
		})
	}
}
