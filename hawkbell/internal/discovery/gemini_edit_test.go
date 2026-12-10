package discovery

import (
	"encoding/json"
	"os"
	"testing"
)

// editJSON rewrites a fixture's JSON file through encoding/json.
func editJSON(t *testing.T, f *fx, p string, edit func(doc map[string]any)) {
	t.Helper()
	data, err := os.ReadFile(f.real(p))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	edit(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	f.file(p, string(out), 0o644)
}

func unpin(t *testing.T, f *fx, p string) {
	editJSON(t, f, p, func(doc map[string]any) { delete(doc, "hooksConfig") })
}

func setEnabled(t *testing.T, f *fx, p string, v bool) {
	editJSON(t, f, p, func(doc map[string]any) { doc["hooksConfig"] = map[string]any{"enabled": v} })
}

func addHooksConfig(t *testing.T, f *fx, p string, hc map[string]any) {
	editJSON(t, f, p, func(doc map[string]any) { doc["hooksConfig"] = hc })
}
