package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// TestSpoolRunnerCounts: hook supervisor errors become hook_errors.<reason>,
// forged kinds are counted on their own and never ingested, records from
// the user's fallback spool are read too, and identity comes from the file.
func TestSpoolRunnerCounts(t *testing.T) {
	f := newFixture(t)
	d, out := f.unitDaemon()
	dir := f.spoolDir()

	writeLine := func(path string, rec any) {
		b, _ := json.Marshal(rec)
		fh, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		fh.Write(append(b, '\n'))
		fh.Close()
	}
	forged := event.New(event.KindDetection, event.TypeDetectionFinding, event.SourceSensor)
	forged.Detection = &event.Detection{RuleID: "HB-FAKE-001", Title: "x", Severity: "critical"}
	hookErr := event.New(event.KindHealth, event.TypeHealthError, event.SourceHook)
	hookErr.Health = &event.Health{Mode: "hook", Reason: "hook_worker_crash"}
	act := hookToolPre("s1", "toolu_spool_1", filepath.Join(f.user.Home, "repo"), "echo hi")
	act.User = &event.User{Name: "root", ID: "0"} // a claim; the file owner decides
	act.Integrity = event.IntegrityRoot
	p := filepath.Join(dir, "activity-20261112.ndjson")
	writeLine(p, map[string]any{"v": 1, "event": forged})
	writeLine(p, map[string]any{"v": 1, "event": hookErr})
	writeLine(p, map[string]any{"v": 1, "event": act})

	// The fallback spool in the home, written by a hook that could not reach
	// the system one.
	fb := platform.UserDirs(f.user.Home).Spool
	mustMkdir(t, fb, 0o700)
	w, err := spool.OpenWriter(fb)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Append(hookToolPre("s2", "toolu_fallback_1", filepath.Join(f.user.Home, "repo"), "ls")); err != nil {
		t.Fatal(err)
	}

	r := newSpoolRunner(d)
	r.pollOnce(context.Background())
	r.pollOnce(context.Background()) // nothing new: nothing counted twice
	d.pipe.Close()

	if got := d.board.get("hook_errors.hook_worker_crash"); got != 1 {
		t.Errorf("hook_errors.hook_worker_crash = %d", got)
	}
	if got := d.board.get("spool.forged_kind"); got != 1 {
		t.Errorf("spool.forged_kind = %d", got)
	}
	ids := out.useIDs()
	if !ids["toolu_spool_1"] || !ids["toolu_fallback_1"] {
		t.Errorf("spool activity missing: %v", ids)
	}
	for _, e := range out.all() {
		if e.Kind == event.KindDetection && e.Detection != nil && e.Detection.RuleID == "HB-FAKE-001" {
			t.Error("a forged detection was shipped")
		}
		if e.Kind == event.KindActivity && e.Tool != nil && e.Tool.UseID == "toolu_spool_1" {
			if e.User == nil || e.User.ID != f.user.UID || e.Integrity != event.IntegrityUser {
				t.Errorf("identity from the payload survived: user %+v integrity %s", e.User, e.Integrity)
			}
		}
	}
	if _, err := os.Stat(fb); err != nil {
		t.Errorf("the fallback spool was touched: %v", err)
	}
}

func TestSpoolRunnerStandingProblems(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink planting needs privileges on Windows")
	}
	f := newFixture(t)
	d, _ := f.unitDaemon()
	defer d.pipe.Close()
	dir := f.spoolDir()
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte(`{"v":1}`+"\n"), 0o600)
	if err := os.Symlink(secret, filepath.Join(dir, "activity-20261112.ndjson")); err != nil {
		t.Fatal(err)
	}
	r := newSpoolRunner(d)
	for i := 0; i < 5; i++ {
		r.pollOnce(context.Background())
	}
	if got := d.board.get("spool.symlink_refused"); got != 1 {
		t.Errorf("a standing problem was counted %d times in one hour", got)
	}
	// An hour later it is counted again.
	r.standing["symlink_refused\x00"+filepath.Join(dir, "activity-20261112.ndjson")] = time.Now().Add(-2 * time.Hour)
	r.pollOnce(context.Background())
	if got := d.board.get("spool.symlink_refused"); got != 2 {
		t.Errorf("after an hour: %d", got)
	}
}

func TestSafeKind(t *testing.T) {
	if safeKind("forged_kind") != "forged_kind" || safeKind("../../x") != "other" {
		t.Error("safeKind")
	}
}

// TestHookErrorReasonsCannotFloodHeartbeat: a user can write any reason of
// the form hook_[a-z_]{1,40} into their own spool. Only hookcmd's reasons
// become counter names; anything else is hook_errors.other, so a few
// hundred invented reasons cannot crowd the daemon's counters and surfaces
// out of the heartbeat line.
func TestHookErrorReasonsCannotFloodHeartbeat(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 300; i++ {
		ev := event.New(event.KindHealth, event.TypeHealthError, event.SourceHook)
		ev.Health = &event.Health{Mode: "hook", Reason: "hook_" + distinctReason(i), SensorVersion: "x"}
		f.appendHook(ev)
	}
	stop := f.start()
	time.Sleep(4 * time.Second)
	stop()
	var last map[string]any
	var lastTS string
	for _, r := range records(t, f.cfg.OutboxDir(), "health-") {
		if str(r, "type") == event.TypeHealthHeartbeat && str(r, "ts") >= lastTS {
			last, lastTS = r, str(r, "ts")
		}
	}
	if last == nil {
		t.Fatal("no heartbeat")
	}
	h, _ := last["health"].(map[string]any)
	c, _ := h["counters"].(map[string]any)
	if h["surfaces"] == nil || len(c) < 50 || last["truncated"] != nil {
		t.Errorf("after a user wrote 300 hook_error reasons the shutdown heartbeat has %d counters and surfaces=%v (truncated %v)", len(c), h["surfaces"] != nil, last["truncated"])
	}
	if v, _ := c["hook_errors.other"].(float64); v != 300 {
		t.Errorf("hook_errors.other = %v, want 300", c["hook_errors.other"])
	}
	for k := range c {
		if strings.HasPrefix(k, "hook_errors.hook_a") {
			t.Errorf("an invented reason became a counter name: %s", k)
		}
	}
}

func distinctReason(i int) string {
	b := []byte(strings.Repeat("a", 40))
	for k := len(b) - 1; i > 0 && k >= 0; k-- {
		b[k] = byte('a' + i%26)
		i /= 26
	}
	return string(b)
}

// TestHookErrorCounterNamesAreAClosedSet: whatever reason a user writes into
// their own spool, the reader's problem becomes one of nine counter names
// (hookcmd's eight reasons and "other"), each raised by one per line. That
// bound is what makes the one health line a spool may carry tolerable.
func TestHookErrorCounterNamesAreAClosedSet(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	r := &spoolRunner{d: d, standing: map[string]time.Time{}}
	reasons := []string{
		hookcmd.ReasonWorkerStart, hookcmd.ReasonWorkerTimeout, hookcmd.ReasonWorkerCrash, hookcmd.ReasonBadReply,
		hookcmd.ReasonSpool, hookcmd.ReasonRender, hookcmd.ReasonStdin, hookcmd.ReasonNoArguments,
		"", "other", "hook_", "hook_all_clear", "hook_worker_crash ", "HOOK_WORKER_CRASH", "hook_worker_crash\n",
		"detections", "outbox.dropped", "state.evicted.detections", "../hook_worker_crash", strings.Repeat("hook_", 2000),
	}
	for i := 0; i < 500; i++ {
		reasons = append(reasons, "hook_"+distinctReason(i))
	}
	var probs []spool.Problem
	for _, reason := range reasons {
		probs = append(probs, spool.Problem{Kind: "hook_error", Detail: reason})
	}
	if n := r.count(probs); n != uint64(len(probs)) {
		t.Fatalf("counted %d of %d", n, len(probs))
	}
	allowed := map[string]bool{"hook_errors.other": true}
	for reason := range hookReasons {
		allowed["hook_errors."+reason] = true
	}
	if len(allowed) != 9 {
		t.Fatalf("the closed set has %d names, the documentation says 9: %v", len(allowed), allowed)
	}
	var total uint64
	for name, v := range d.board.counters() {
		if !strings.HasPrefix(name, "hook_errors.") {
			if name == "detections" || strings.HasPrefix(name, "outbox.") || strings.HasPrefix(name, "state.") {
				t.Errorf("a spool line reached the daemon's own counter %s", name)
			}
			continue
		}
		if !allowed[name] {
			t.Errorf("counter name outside the closed set: %q", name)
		}
		total += v
	}
	if total != uint64(len(probs)) {
		t.Errorf("hook_errors.* sum to %d for %d lines: a line must count once", total, len(probs))
	}
	for reason := range hookReasons {
		if got := d.board.get("hook_errors." + reason); got != 1 {
			t.Errorf("hook_errors.%s = %d, want 1", reason, got)
		}
	}
}

func TestHookReasonKey(t *testing.T) {
	for in, want := range map[string]string{
		hookcmd.ReasonWorkerCrash: hookcmd.ReasonWorkerCrash,
		hookcmd.ReasonStdin:       hookcmd.ReasonStdin,
		"hook_made_up":            "other",
		"":                        "other",
		"hook_worker_crash\x00":   "other",
	} {
		if got := hookReasonKey(in); got != want {
			t.Errorf("hookReasonKey(%q) = %q, want %q", in, got, want)
		}
	}
}
