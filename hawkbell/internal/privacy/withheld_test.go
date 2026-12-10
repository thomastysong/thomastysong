package privacy

import (
	"sort"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

// The rule engine keeps its own copy of two lists this package owns: the
// content evidence names (it reports a request for one as Withheld even
// when the record has no value) and the identity fields (it keeps them out
// of posture text). A name added here must be added there.
func TestEngineKnowsContentAndIdentityNames(t *testing.T) {
	var content, ident []string
	for f, m := range evidenceFields {
		if m == evContent {
			content = append(content, f)
		}
	}
	content = append(content, "tool.input.command", "content.tool_input.file_path")
	for f := range identityFields {
		ident = append(ident, f)
	}
	sort.Strings(content)
	sort.Strings(ident)
	pack := "pack: p\nversion: \"1\"\nrules:\n" +
		"  - id: HB-T-N01\n    title: content\n    severity: low\n    match: {type: tool.pre}\n" +
		"    evidence: [" + strings.Join(content, ", ") + "]\n" +
		"    tests:\n      - {name: t, event: {type: tool.pre}, expect: match}\n" +
		"  - id: HB-T-N02\n    title: identity\n    kind: inventory\n    severity: low\n    match: {type: inventory.asset}\n" +
		"    evidence: [asset.kind, " + strings.Join(ident, ", ") + "]\n" +
		"    tests:\n      - {name: t, event: {type: inventory.asset, asset: {id: a, kind: agent}}, expect: match}\n"
	set, err := rules.Load(map[string][]byte{"p.yaml": []byte(pack)})
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.NewEngine(set, rules.Options{OS: "linux"})
	act := activity(event.TypeToolPre)
	act.Tool = &event.Tool{Name: "Other", Kind: event.ToolOther}
	res := eng.Eval(act)
	if len(res.Detections) != 1 || res.Detections[0].Detection == nil {
		t.Fatalf("content rule: %d detections", len(res.Detections))
	}
	for _, f := range content {
		if got := res.Detections[0].Detection.Evidence[f]; got != Withheld {
			t.Errorf("engine reports %s as %q, want %q", f, got, Withheld)
		}
	}
	inv := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
	inv.User = &event.User{Name: "wrenacct", ID: "wrenid"}
	inv.Process = &event.Process{User: "finchacct"}
	inv.Asset = &event.Asset{ID: "a", Kind: event.AssetAgent, Owner: "larkacct"}
	res = eng.Eval(inv)
	if len(res.Detections) != 1 || res.Detections[0].Check == nil {
		t.Fatalf("identity rule: %d records", len(res.Detections))
	}
	if got := res.Detections[0].Check.Actual; got != "asset.kind=agent" {
		t.Errorf("engine renders identity fields into check.actual: %q", got)
	}
}

// A finding written without the pipeline's evidence rebuild (the hook's
// own detection when no daemon runs) carries the engine's marker for a
// content field. Outside full it stays; in full the field is shown from
// the record's own content or left out when the record has none.
func TestEmitWithheldMarkerOnContentEvidence(t *testing.T) {
	build := func() *event.Event {
		e := event.New(event.KindDetection, event.TypeDetectionFinding, event.SourceSensor)
		e.User = &event.User{Name: "bob"}
		e.Content = &event.Content{PromptText: "summarise the heron report, password=Prompt99x"}
		e.Detection = &event.Detection{RuleID: "R", Title: "t", Severity: "low", Evidence: map[string]string{
			"prompt.text": Withheld, "tool.output": Withheld, "made.up": Withheld, "tool.name": "Bash",
		}}
		return e
	}
	for _, prof := range []Profile{ProfileMinimal, ProfileStandard} {
		out, _, _ := (&Policy{Profile: prof}).Emit(build())
		ev := out.Detection.Evidence
		if ev["prompt.text"] != Withheld || ev["tool.output"] != Withheld || ev["made.up"] != Withheld || ev["tool.name"] != "Bash" {
			t.Errorf("%s: evidence %v", prof, ev)
		}
	}
	out, _, _ := (&Policy{Profile: ProfileFull}).Emit(build())
	ev := out.Detection.Evidence
	if got := ev["prompt.text"]; got == Withheld || !strings.Contains(got, "heron report") || strings.Contains(got, "Prompt99x") {
		t.Errorf("full: prompt.text = %q", got)
	}
	if v, ok := ev["tool.output"]; ok {
		t.Errorf("full: tool.output = %q for a record without output", v)
	}
	if ev["made.up"] != Withheld || ev["tool.name"] != "Bash" {
		t.Errorf("full: evidence %v", ev)
	}
}
