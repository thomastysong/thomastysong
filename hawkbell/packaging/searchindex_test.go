package packaging

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The Elasticsearch and OpenSearch fragments write into an index whose
// mapping grows with every new key name unless the index template next to
// them is installed. These tests hold the templates to the record schema;
// test/e2e/fluentbit_elasticsearch_test.go runs the Elasticsearch one
// against a real server.

// freeFormObjects lists the JSON paths of every map in a record: the
// objects whose key names are data, not schema.
func freeFormObjects(t reflect.Type, prefix string, seen map[reflect.Type]bool, out *[]string) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Map:
		*out = append(*out, prefix)
	case reflect.Struct:
		if seen[t] {
			return
		}
		seen[t] = true
		defer delete(seen, t)
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || name == "-" {
				continue
			}
			p := prefix
			if !f.Anonymous || name != "" {
				if name == "" {
					name = f.Name
				}
				p = strings.TrimPrefix(prefix+"."+name, ".")
			}
			freeFormObjects(f.Type, p, seen, out)
		}
	}
}

// timeFields lists the JSON paths of every event.Time in a record: the
// values the sensor writes as timestamps.
func timeFields(t reflect.Type, prefix string, seen map[reflect.Type]bool, out *[]string) {
	for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Array || t.Kind() == reflect.Map {
		t = t.Elem()
	}
	if t == reflect.TypeOf(event.Time{}) {
		*out = append(*out, prefix)
		return
	}
	if t.Kind() != reflect.Struct || seen[t] {
		return
	}
	seen[t] = true
	defer delete(seen, t)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || name == "-" {
			continue
		}
		p := prefix
		if !f.Anonymous || name != "" {
			if name == "" {
				name = f.Name
			}
			p = strings.TrimPrefix(prefix+"."+name, ".")
		}
		timeFields(f.Type, p, seen, out)
	}
}

// mappedTypes walks a mapping's properties and returns path -> type for
// every property that has a type.
func mappedTypes(props map[string]any, prefix string, out map[string]string) {
	for name, v := range props {
		m, _ := v.(map[string]any)
		p := strings.TrimPrefix(prefix+"."+name, ".")
		if typ, _ := m["type"].(string); typ != "" {
			out[p] = typ
		}
		if sub, _ := m["properties"].(map[string]any); sub != nil {
			mappedTypes(sub, p, out)
		}
	}
}

func TestSearchIndexTemplates(t *testing.T) {
	var all []string
	freeFormObjects(reflect.TypeOf(event.Event{}), "", map[reflect.Type]bool{}, &all)
	sort.Strings(all)
	// The walk itself is checked against objects known to be in a record,
	// so a change that makes it find nothing does not pass silently.
	for _, p := range []string{"labels", "tool.input", "health.counters"} {
		if i := sort.SearchStrings(all, p); i == len(all) || all[i] != p {
			t.Fatalf("the schema walk found %v, without %s", all, p)
		}
	}
	// Objects whose key names the sensor's own code chooses from a fixed
	// list stay with dynamic mapping, so their values keep their types. A
	// new map in the record schema has to be put on one side or the other
	// here.
	sensorKeyed := map[string]string{
		"health.counters":    "the sensor's counter names; numbers that dashboards sum and compare",
		"summary.tool_calls": "tool kinds, a closed vocabulary (the engine replaces any other value); counts",
		"asset.detail":       "a handful of keys set by the inventory scan",
	}
	var want []string
	for _, p := range all {
		if sensorKeyed[p] == "" {
			want = append(want, p)
		}
	}
	for p := range sensorKeyed {
		if i := sort.SearchStrings(all, p); i == len(all) || all[i] != p {
			t.Errorf("%s is listed as sensor-keyed but is not a map in the record schema any more", p)
		}
	}
	// Every timestamp is mapped as a date, so that with date detection
	// off they still answer time ranges. @timestamp is the event time
	// the es and opensearch outputs add (Logstash_Format off, which
	// still writes Time_Key).
	var dates []string
	timeFields(reflect.TypeOf(event.Event{}), "", map[reflect.Type]bool{}, &dates)
	for _, p := range []string{"ts", "emitted", "summary.started", "health.surfaces.last_event"} {
		if !slices.Contains(dates, p) {
			t.Fatalf("the schema walk found the timestamps %v, without %s", dates, p)
		}
	}
	dates = append(dates, "@timestamp")
	sort.Strings(dates)
	dir := filepath.Join(root(t), "deploy", "fluent-bit", "outputs")
	for _, tc := range []struct{ name, plugin, flat string }{
		{"elasticsearch", "es", "flattened"},
		{"opensearch", "opensearch", "flat_object"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := tc.name + "-index-template.json"
			b, err := os.ReadFile(filepath.Join(dir, file))
			if err != nil {
				t.Fatal(err)
			}
			var tmpl struct {
				IndexPatterns []string `json:"index_patterns"`
				Template      struct {
					Settings map[string]any `json:"settings"`
					Mappings struct {
						DateDetection *bool          `json:"date_detection"`
						Properties    map[string]any `json:"properties"`
					} `json:"mappings"`
				} `json:"template"`
			}
			if err := json.Unmarshal(b, &tmpl); err != nil {
				t.Fatalf("%s: %v", file, err)
			}
			got := map[string]string{}
			mappedTypes(tmpl.Template.Mappings.Properties, "", got)
			for _, p := range want {
				if got[p] != tc.flat {
					t.Errorf("%s: %s is mapped as %q, want %s: its key names would become index fields", file, p, got[p], tc.flat)
				}
			}
			// With date detection on (the default), the first value a
			// string field gets fixes its type for the life of the
			// index: an agent's command "2026-12-10" makes
			// target.command a date, and every later record with an
			// ordinary command there is refused, and retried for ever.
			if dd := tmpl.Template.Mappings.DateDetection; dd == nil || *dd {
				t.Errorf("%s: mappings.date_detection is not false: a date-shaped first value makes a string field a date and the index refuses every later record with an ordinary value there", file)
			}
			for _, p := range dates {
				if got[p] != "date" {
					t.Errorf("%s: %s is mapped as %q, want date: with date detection off it would be a string and time ranges on it would not work", file, p, got[p])
				}
			}
			// Nothing else is typed by the template: the rest of the
			// schema is left to the destination's dynamic mapping.
			for p, typ := range got {
				if slices.Contains(dates, p) {
					continue
				}
				if i := sort.SearchStrings(want, p); i == len(want) || want[i] != p {
					t.Errorf("%s: %s is mapped as %s but is not a free-form object or a timestamp of the record", file, p, typ)
				}
			}

			fb, err := os.ReadFile(filepath.Join(dir, tc.name+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var frag struct {
				Pipeline struct {
					Outputs []map[string]any `yaml:"outputs"`
				} `yaml:"pipeline"`
			}
			if err := yaml.Unmarshal(fb, &frag); err != nil {
				t.Fatal(err)
			}
			if len(frag.Pipeline.Outputs) != 1 || frag.Pipeline.Outputs[0]["name"] != tc.plugin {
				t.Fatalf("%s.yaml: want one %s output, got %v", tc.name, tc.plugin, frag.Pipeline.Outputs)
			}
			index, _ := frag.Pipeline.Outputs[0]["index"].(string)
			matched := false
			for _, pat := range tmpl.IndexPatterns {
				if ok, _ := filepath.Match(pat, index); ok {
					matched = true
				}
			}
			if index == "" || !matched {
				t.Errorf("the fragment writes to index %q, which the template's patterns %v do not cover", index, tmpl.IndexPatterns)
			}
			// The fragment has to say that the template exists and what
			// to look at when records are refused.
			for _, w := range []string{file, "_index_template/hawkbell", "shipper.retrying"} {
				if !strings.Contains(string(fb), w) {
					t.Errorf("%s.yaml does not mention %q", tc.name, w)
				}
			}
		})
	}
}
