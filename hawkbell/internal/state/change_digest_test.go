package state

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestChangeDigestIsInternal: the change digest is read by Snapshot only.
// osquery sees a table through TableDef.Columns (the extension) or
// ATCQuery/ATCConfig (ATC), and the CLI through Query; none may name it.
func TestChangeDigestIsInternal(t *testing.T) {
	s, _ := newStore(t)
	for _, name := range assetTables {
		td, ok := Table(name)
		if !ok {
			t.Fatalf("no table %s", name)
		}
		if _, ok := td.Column("change_digest"); ok {
			t.Errorf("%s: change_digest is a visible column", name)
		}
		if !slices.ContainsFunc(td.internal, func(c ColumnDef) bool { return c.Name == "change_digest" }) {
			t.Errorf("%s: change_digest is not an internal column", name)
		}
		if slices.Contains(td.ColumnNames(), "change_digest") || strings.Contains(ATCQuery(td), "change_digest") {
			t.Errorf("%s: change_digest reaches ATC: %s", name, ATCQuery(td))
		}
		cols := ATCConfig("/x/state.db", "")[td.OsqueryName()].(map[string]any)["columns"].([]string)
		if slices.Contains(cols, "change_digest") {
			t.Errorf("%s: ATC columns name change_digest", name)
		}
		if _, err := s.Query(name, []string{"change_digest"}); err == nil {
			t.Errorf("Query(%s, change_digest) succeeded", name)
		}
	}
}

// TestSnapshotPrefersChangeDigest: Snapshot returns the change digest where
// a row has one and sha256 where it has none, the digest takes part in the
// row fingerprint, and a file from before the column still answers
// read-only and gains it on Open.
func TestSnapshotPrefersChangeDigest(t *testing.T) {
	s, c := newStore(t)
	path := s.Path()
	m := mcpAsset("m1")
	m.SHA256 = "" // keyed or removed by the privacy stage
	m.ChangeDigest = "d1"
	mustApply(t, s, assetEvent(0, m, user("alice", "1000")), assetEvent(0, skillAsset("s1"), user("alice", "1000")))
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap["m1"] != "d1" || snap["s1"] != "cc33" {
		t.Fatalf("Snapshot = %v", snap)
	}
	first := one(t, s, "mcp_servers", "asset_id", "m1")["last_changed"]

	// A changed definition shows in last_changed even when the privacy
	// stage removed sha256.
	c.add(time.Minute)
	m.ChangeDigest = "d2"
	mustApply(t, s, assetEvent(time.Minute, m, user("alice", "1000")))
	if got := one(t, s, "mcp_servers", "asset_id", "m1")["last_changed"]; got == first {
		t.Errorf("last_changed stayed %s after the change digest changed", got)
	}
	if snap, _ := s.Snapshot(); snap["m1"] != "d2" {
		t.Fatalf("Snapshot after change = %v", snap)
	}
	s.Close()

	db := rawDB(t, path)
	for _, name := range assetTables {
		if _, err := db.Exec("ALTER TABLE " + name + " DROP COLUMN change_digest"); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if snap, err := ro.Snapshot(); err != nil || snap["m1"] != "" || snap["s1"] != "cc33" {
		t.Fatalf("read-only Snapshot of an older file = %v, %v", snap, err)
	}
	if rows, err := ro.Query("mcp_servers", nil); err != nil || len(rows) != 1 {
		t.Fatalf("read-only Query of an older file = %v, %v", rows, err)
	}
	ro.Close()

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if snap, err := s2.Snapshot(); err != nil || snap["m1"] != "" || snap["s1"] != "cc33" {
		t.Fatalf("Snapshot after the upgrade = %v, %v", snap, err)
	}
	m.ChangeDigest = "d3"
	mustApply(t, s2, assetEvent(2*time.Minute, m, user("alice", "1000")))
	if snap, _ := s2.Snapshot(); snap["m1"] != "d3" {
		t.Fatalf("Snapshot after the first scan on the upgraded file = %v", snap)
	}
}

// TestOpenScrubsUserHashes: posture text written by a release that
// rendered the unkeyed definition hash of a user-authored asset loses it
// when the file is next opened for writing, in the tables and in the bytes
// of the file and its write-ahead log; skills and plugins keep theirs, a
// read-only open writes nothing, and a second open changes nothing.
func TestOpenScrubsUserHashes(t *testing.T) {
	hex64 := func() string {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(b)
	}
	hMCP, hGone, hHook, hLong, hSkill, hPlugin := hex64(), hex64(), hex64(), hex64(), hex64(), hex64()
	longPath := "~/" + strings.Repeat("p", 164) + "/mcp.json" // 32 hex digits fit

	s, _ := newStore(t)
	path := s.Path()
	alice := user("alice", "1000")
	m := mcpAsset("m1")
	m.SHA256 = "" // what the privacy stage left without a tenant key
	hook := skillAsset("h1")
	hook.Kind, hook.SHA256 = event.AssetHook, ""
	plugin := skillAsset("p1")
	plugin.Kind = event.AssetPlugin
	check := func(id, asset, actual string) *event.Event {
		return &event.Event{
			ID: event.NewID(), TS: at(0), Kind: event.KindPosture, Type: event.TypePostureCheck, User: alice,
			Check: &event.Check{ID: id, Title: "t", Status: "fail", Severity: "low", AssetID: asset,
				Scope: event.ScopeUser, Subject: asset, Owner: "alice", Actual: actual},
		}
	}
	// As the earlier release wrote them: the same Apply path, the hash in
	// the rendered evidence.
	mustApply(t, s,
		assetEvent(0, m, alice), assetEvent(0, hook, alice), assetEvent(0, skillAsset("s1"), alice), assetEvent(0, plugin, alice),
		check("HB-POST-020", "m1", "asset.kind=mcp_server; asset.path=~/.cursor/mcp.json; asset.sha256="+hMCP),
		// An MCP server no longer in any table: the kind comes from the text.
		check("HB-POST-020", "m-gone", "asset.kind=mcp_server; asset.path=~/.claude.json; asset.sha256="+hGone),
		// A rule that rendered the hash alone: the kind comes from the table.
		check("HB-TEST-900", "h1", "asset.sha256="+hHook),
		// Clipped by the store: a prefix of the hash is left.
		check("HB-POST-020", "m-long", "asset.kind=mcp_server; asset.path="+longPath+"; asset.sha256="+hLong),
		check("HB-POST-020", "s1", "asset.kind=skill; asset.path=~/.claude/skills/pdf; asset.sha256="+hSkill),
		check("HB-POST-020", "p1", "asset.kind=plugin; asset.path=~/.claude/plugins/x; asset.sha256="+hPlugin),
	)
	actual := func(s *Store) map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, r := range mustQuery(t, s, "posture") {
			out[r["asset_id"]] = r["actual"]
		}
		return out
	}
	before := actual(s)
	longPrefix := strings.TrimPrefix(before["m-long"], "asset.kind=mcp_server; asset.path="+longPath+"; asset.sha256=")
	if len(longPrefix) < 8 || len(longPrefix) >= 64 || !strings.HasPrefix(hLong, longPrefix) {
		t.Fatalf("the clipped row does not hold a prefix of the hash: %q", before["m-long"])
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(fileBytes(t, path)), hMCP) {
		t.Fatal("the old-style file does not hold the hash (the test would prove nothing)")
	}

	// Read-only openers (the extension; ATC reads the file itself) write
	// nothing to the database file.
	mainFile := func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	mainBefore := mainFile()
	ro, err := OpenReadOnly(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := actual(ro)["m1"]; !strings.Contains(got, hMCP) {
		t.Errorf("read-only open changed the row: %q", got)
	}
	ro.Close()
	if mainFile() != mainBefore {
		t.Error("a read-only open changed the file")
	}

	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Checked while the store is open: the scrub's checkpoint, not Close,
	// has to have moved the cleared pages into the file.
	raw := string(fileBytes(t, path))
	for name, h := range map[string]string{"mcp": hMCP, "removed mcp": hGone, "hook": hHook, "clipped": longPrefix} {
		if strings.Contains(raw, h) {
			t.Errorf("%s: the hash is still in the database file or its log", name)
		}
	}
	for name, h := range map[string]string{"skill": hSkill, "plugin": hPlugin} {
		if !strings.Contains(raw, h) {
			t.Errorf("%s: its hash was removed", name)
		}
	}
	want := map[string]string{
		"m1":     "asset.kind=mcp_server; asset.path=~/.cursor/mcp.json",
		"m-gone": "asset.kind=mcp_server; asset.path=~/.claude.json",
		"h1":     "",
		"m-long": "asset.kind=mcp_server; asset.path=" + longPath,
		"s1":     before["s1"],
		"p1":     before["p1"],
	}
	after := actual(s2)
	for id, w := range want {
		if after[id] != w {
			t.Errorf("%s: actual %q, want %q", id, after[id], w)
		}
	}
	// No column of any table holds another 64-digit hex value.
	db := rawDB(t, path)
	hex64re := regexp.MustCompile(`[0-9a-f]{64}`)
	for _, td := range Tables {
		rows, err := db.Query("SELECT * FROM " + quoteIdent(td.Name))
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			for i, v := range vals {
				s, _ := v.(string)
				for _, h := range hex64re.FindAllString(s, -1) {
					if h != hSkill && h != hPlugin {
						t.Errorf("%s.%s holds a 64-digit hex value: %q", td.Name, cols[i], s)
					}
				}
			}
		}
		rows.Close()
	}
	db.Close()
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}

	// The next open finds nothing to do.
	s3, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s3.Close()
	n := -1
	ctx, cancel := opContext()
	defer cancel()
	if err := s3.write(ctx, func(tx *sql.Tx) (err error) {
		n, err = scrubUserHashes(ctx, tx)
		return err
	}); err != nil || n != 0 {
		t.Errorf("scrub after the first open: %d rows, %v", n, err)
	}
	if again := actual(s3); !maps.Equal(again, after) {
		t.Errorf("the second open changed posture text: %v, want %v", again, after)
	}
}
