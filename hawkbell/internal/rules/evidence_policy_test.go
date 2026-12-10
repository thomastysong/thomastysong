package rules

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
)

// A rule may ask for any field as evidence. What the privacy policy
// refuses must still be named in the finding, as "[WITHHELD]", so that
// whoever reviews the finding sees what the rule pack tried to collect.
const contentEvidenceRule = `  - id: HB-T-W01
    title: asks for content
    severity: low
    match: {type|in: [prompt.submit, tool.pre, tool.post]}
    evidence: [prompt.text, content.prompt_text, tool.input, content.tool_input, tool.input.command, tool.output,
               content.tool_output, content.file_content, target.query, made.up, tool.name, target.path,
               shell.download_and_execute, shell.hosts]` + dummyTest + "\n"

func evidenceKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestRefusedEvidenceIsNamed(t *testing.T) {
	s := mustPack(t, contentEvidenceRule)
	content := []string{"content.file_content", "content.prompt_text", "content.tool_input", "content.tool_output",
		"prompt.text", "target.query", "tool.input", "tool.input.command", "tool.output"}
	cases := []struct {
		name string
		in   *event.Event
		also []string // allowed fields the record has
	}{
		{"prompt", ev(event.TypePromptSubmit, func(e *event.Event) {
			e.Prompt = &event.Prompt{Len: 24}
			e.Content = &event.Content{PromptText: "draft the quarterly note"}
		}), nil},
		{"write", ev(event.TypeToolPre, file(event.ToolFileWrite, "/home/u/proj/notes.md"), func(e *event.Event) {
			e.Tool.Name = "Write"
			e.Content = &event.Content{FileContent: "meeting notes", ToolInput: map[string]any{"file_path": "/home/u/proj/notes.md", "content": "meeting notes"}}
		}), []string{"target.path", "tool.name"}},
		{"shell result", ev(event.TypeToolPost, shell("ls"), output("a.txt\nb.txt\n")), []string{"shell.download_and_execute", "tool.name"}},
		{"record without any content", ev(event.TypeToolPre, func(e *event.Event) {
			e.Tool = &event.Tool{Kind: event.ToolOther, Name: "Other"}
		}), []string{"tool.name"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := engine(s, newClock())
			r := e.Eval(c.in)
			if len(r.Detections) != 1 {
				t.Fatalf("detections: %v", ids(r.Detections))
			}
			got := r.Detections[0].Detection.Evidence
			for _, f := range content {
				if got[f] != privacy.Withheld {
					t.Errorf("%s = %q, want %q", f, got[f], privacy.Withheld)
				}
			}
			want := append(append([]string(nil), content...), c.also...)
			sort.Strings(want)
			if keys := evidenceKeys(got); !reflect.DeepEqual(keys, want) {
				t.Errorf("evidence names %v, want %v", keys, want)
			}
			// What ships: the privacy stage rebuilds evidence from the
			// names the engine reports.
			for _, prof := range []privacy.Profile{privacy.ProfileMinimal, privacy.ProfileStandard} {
				shipped := (&privacy.Policy{Profile: prof}).Evidence(r.Detections[0], evidenceKeys(got))
				for _, f := range content {
					if shipped[f] != privacy.Withheld {
						t.Errorf("%s: shipped %s = %q, want %q", prof, f, shipped[f], privacy.Withheld)
					}
				}
				all := strings.Join(evidenceValues(shipped), "\n")
				for _, leak := range []string{"quarterly", "meeting notes", "a.txt"} {
					if strings.Contains(all, leak) {
						t.Errorf("%s: content %q shipped as evidence: %v", prof, leak, shipped)
					}
				}
			}
		})
	}
}

func evidenceValues(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// In the full profile content may be evidence: a content field the record
// has is shown (redacted), one it lacks is left out, and a name that is
// never allowed stays withheld.
func TestRefusedEvidenceFullProfile(t *testing.T) {
	s := mustPack(t, contentEvidenceRule)
	e := engine(s, newClock())
	r := e.Eval(ev(event.TypePromptSubmit, func(e *event.Event) {
		e.Prompt = &event.Prompt{Len: 24}
		e.Content = &event.Content{PromptText: "draft the quarterly note"}
	}))
	if len(r.Detections) != 1 {
		t.Fatalf("detections: %v", ids(r.Detections))
	}
	d := r.Detections[0]
	shipped := (&privacy.Policy{Profile: privacy.ProfileFull}).Evidence(d, evidenceKeys(d.Detection.Evidence))
	if !strings.Contains(shipped["prompt.text"], "quarterly") || !strings.Contains(shipped["content.prompt_text"], "quarterly") {
		t.Errorf("full: prompt text evidence %v", shipped)
	}
	for _, f := range []string{"tool.output", "content.tool_output", "content.file_content", "tool.input", "target.query"} {
		if v, ok := shipped[f]; ok {
			t.Errorf("full: %s = %q for a record that has none", f, v)
		}
	}
	if v, ok := shipped["made.up"]; ok {
		t.Errorf("full: made.up = %q for a name no record has", v)
	}
}

// The engine's content names, its marker and its identity names are the
// privacy stage's: every content name is refused outside full, and every
// identity name is one the privacy stage pseudonymizes.
func TestEvidenceNamesMatchPrivacyPolicy(t *testing.T) {
	if evidenceWithheld != privacy.Withheld {
		t.Fatalf("marker %q, privacy uses %q", evidenceWithheld, privacy.Withheld)
	}
	src := ev(event.TypeToolPost, shell("ls"), func(e *event.Event) {
		e.Tool.Input = map[string]any{"command": "ls", "nested": map[string]any{"k": "v"}}
		e.Tool.Output = "out"
		e.Target.Query = "q"
		e.Prompt = &event.Prompt{Text: "p"}
		e.Content = &event.Content{PromptText: "p", ToolInput: e.Tool.Input, ToolOutput: "out", FileContent: "f"}
		e.User = &event.User{ID: "4242", Name: "cnryacct"}
		e.Process = &event.Process{User: "cnryacct"}
		e.Asset = &event.Asset{Owner: "cnryacct"}
	})
	names := []string{"prompt.text", "tool.input", "tool.output", "target.query", "content.prompt_text", "content.tool_input",
		"content.tool_output", "content.file_content", "tool.input.command", "content.tool_input.nested"}
	for _, f := range names {
		if !contentEvidence(f) {
			t.Errorf("%s: not a content name in the engine", f)
		}
	}
	for _, prof := range []privacy.Profile{privacy.ProfileMinimal, privacy.ProfileStandard} {
		got := (&privacy.Policy{Profile: prof}).Evidence(src, names)
		for _, f := range names {
			if got[f] != privacy.Withheld {
				t.Errorf("%s: privacy shows %s = %q", prof, f, got[f])
			}
		}
	}
	for _, f := range []string{"tool.name", "target.command", "target.path", "tool.input_keys", "prompt.len", "content.truncated_scan", "tool.inputs", ""} {
		if contentEvidence(f) {
			t.Errorf("%q: content name in the engine", f)
		}
	}
	pseudo := &privacy.Policy{Key: []byte("0123456789abcdef-test-tenant-key"), PseudonymizeUsers: true}
	var ids []string
	for f := range identityEvidence {
		ids = append(ids, f)
	}
	got := pseudo.Evidence(src, ids)
	for _, f := range ids {
		if !strings.HasPrefix(got[f], "u_") || strings.Contains(got[f], "cnryacct") {
			t.Errorf("%s: privacy does not pseudonymize it: %q", f, got[f])
		}
	}
}

// Posture text is not evidence: a check's "actual" lists what was found,
// and a field the asset lacks is simply not listed.
func TestPostureActualHasNoWithheldMarker(t *testing.T) {
	s := mustPack(t, `  - id: HB-T-W02
    title: unpinned
    kind: inventory
    severity: medium
    when: {asset.kind: mcp_server}
    match: {asset.mcp.pinned: false}
    evidence: [asset.mcp.runner, asset.sha256, prompt.text, made.up]`+dummyTest+"\n")
	e := engine(s, newClock())
	r := e.Eval(&event.Event{V: 1, ID: "inv-w", Kind: event.KindInventory, Type: event.TypeInventoryAsset, Source: event.SourceScan,
		Host: &event.Host{ID: "h"}, User: &event.User{ID: "0"},
		Asset: &event.Asset{ID: "asset-w", Kind: event.AssetMCPServer, Name: "fs", MCP: &event.MCP{Runner: "npx"}}})
	if len(r.Detections) != 1 || r.Detections[0].Check == nil {
		t.Fatalf("posture: %v", ids(r.Detections))
	}
	if got := r.Detections[0].Check.Actual; got != "asset.mcp.runner=npx" {
		t.Errorf("check.actual = %q", got)
	}
}

// The account that owns an asset is reported in check.owner, which the
// privacy stage can replace with a pseudonym. Text rendered from the same
// field cannot be replaced afterwards, so identity fields are never part
// of check.actual.
func TestPostureActualOmitsIdentityFields(t *testing.T) {
	s := mustPack(t, `  - id: HB-T-I01
    title: hooks missing
    kind: inventory
    severity: medium
    when: {type: inventory.asset}
    match: {asset.telemetry.hooks: missing}
    evidence: [asset.catalog_id, asset.owner, user.name, user.id, process.user, asset.telemetry.hooks]`+dummyTest+"\n")
	e := engine(s, newClock())
	r := e.Eval(&event.Event{V: 1, ID: "inv-i", Kind: event.KindInventory, Type: event.TypeInventoryAsset, Source: event.SourceScan,
		Host: &event.Host{ID: "h"}, User: &event.User{ID: "4242", Name: "cnryacct"},
		Process: &event.Process{User: "cnryacct"},
		Asset: &event.Asset{ID: "asset-i", Kind: event.AssetAgent, Name: "Claude Code", CatalogID: "claude-code", Owner: "cnryacct",
			Path: "/home/cnryacct/.local/bin/claude", Telemetry: &event.Telemetry{Hooks: "missing"}}})
	if len(r.Detections) != 1 || r.Detections[0].Check == nil {
		t.Fatalf("posture: %v", ids(r.Detections))
	}
	c := r.Detections[0].Check
	if c.Owner != "cnryacct" {
		t.Errorf("check.owner = %q", c.Owner)
	}
	if c.Actual != "asset.catalog_id=claude-code; asset.telemetry.hooks=missing" {
		t.Errorf("check.actual = %q", c.Actual)
	}
	if strings.Contains(c.Actual, "cnryacct") || strings.Contains(c.Actual, "4242") {
		t.Errorf("check.actual names the account: %q", c.Actual)
	}
}

// The embedded coverage rule is the common case: every installed agent
// without hawkbell's hooks produces it.
func TestCoveragePostureDoesNotNameOwnerInText(t *testing.T) {
	s, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	e := engine(s, newClock())
	r := e.Eval(&event.Event{V: 1, ID: "inv-c", Kind: event.KindInventory, Type: event.TypeInventoryAsset, Source: event.SourceScan,
		Host: &event.Host{ID: "h"}, User: &event.User{ID: "4242", Name: "cnryacct"},
		Asset: &event.Asset{ID: "asset-c", Kind: event.AssetAgent, Name: "Claude Code", CatalogID: "claude-code", Owner: "cnryacct",
			Path: "/home/cnryacct/.local/bin/claude", Telemetry: &event.Telemetry{Hooks: "missing"}}})
	found := false
	for _, d := range r.Detections {
		if d.Check == nil || d.Check.ID != "HB-COV-001" {
			continue
		}
		found = true
		if strings.Contains(d.Check.Actual, "cnryacct") {
			t.Errorf("HB-COV-001 check.actual names the account: %q", d.Check.Actual)
		}
		if !strings.Contains(d.Check.Actual, "asset.telemetry.hooks=missing") || !strings.Contains(d.Check.Actual, "asset.catalog_id=claude-code") {
			t.Errorf("HB-COV-001 check.actual lost its facts: %q", d.Check.Actual)
		}
		if d.Check.Owner != "cnryacct" {
			t.Errorf("HB-COV-001 check.owner = %q", d.Check.Owner)
		}
	}
	if !found {
		t.Fatalf("HB-COV-001 not reported: %v", ids(r.Detections))
	}
}
