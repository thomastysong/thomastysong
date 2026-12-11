package rules

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// TestPostureActualOmitsUserAuthoredDigest: the definition hash of a
// user-authored asset (an MCP launch line, a hook command) is a lookup key
// for the text behind it. The privacy stage keys or removes it in
// asset.sha256, but cannot find it in a posture record's check.actual, so
// rendered evidence leaves it out. A skill's folder hash, which the privacy
// stage ships as it is, is still rendered.
func TestPostureActualOmitsUserAuthoredDigest(t *testing.T) {
	s, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	e := NewEngine(s, Options{})
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	hex64 := regexp.MustCompile(`[0-9a-f]{64}`)
	actual := func(a *event.Asset) (string, bool) {
		t.Helper()
		res := e.Eval(&event.Event{ID: "inv-" + a.ID, Kind: event.KindInventory, Type: event.TypeInventoryAsset, Asset: a})
		for _, d := range res.Detections {
			if d.Kind == event.KindPosture && d.Check != nil && d.Check.ID == "HB-POST-020" {
				return d.Check.Actual, true
			}
		}
		return "", false
	}

	mcp := &event.Asset{ID: "m1", Kind: event.AssetMCPServer, Name: "fs", Path: "/home/dev/.claude.json",
		Change: event.ChangeChanged, SHA256: sum("npx -y server-filesystem /")}
	got, ok := actual(mcp)
	if !ok {
		t.Fatal("HB-POST-020 did not fire on a changed MCP server")
	}
	if hex64.MatchString(got) || strings.Contains(got, "asset.sha256") || !strings.Contains(got, "asset.kind=mcp_server") {
		t.Errorf("MCP server check.actual %q", got)
	}

	skill := &event.Asset{ID: "s1", Kind: event.AssetSkill, Name: "basic", Path: "/home/dev/.claude/skills/basic",
		Change: event.ChangeChanged, SHA256: sum("skill folder")}
	got, ok = actual(skill)
	if !ok {
		t.Fatal("HB-POST-020 did not fire on a changed skill")
	}
	if !strings.Contains(got, "asset.sha256="+skill.SHA256) {
		t.Errorf("skill check.actual %q lost the folder hash", got)
	}

	for _, k := range []event.AssetKind{event.AssetMCPServer, event.AssetHook, event.AssetRulesFile, event.AssetSubagent,
		event.AssetCommand, event.AssetProjectConfig} {
		fields := map[string]any{"asset.kind": string(k), "asset.sha256": sum(string(k))}
		if v := evidenceValue("asset.sha256", fields); v != "" {
			t.Errorf("%s: asset.sha256 rendered as %q", k, v)
		}
	}
}
