package packaging

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The no-binary rung's Lua processor (deploy/fluent-bit/no-binary) turns an
// agent's OpenTelemetry log record into a hawkbell-shaped record. Fluent Bit
// keeps whatever metadata the callback returns with that record, and with
// Fluent Bit 5.2.0 several outputs send it: http and s3 in an
// "__internal__" object, splunk as indexed fields, opentelemetry as log
// attributes. Returning the metadata it was given shipped every raw
// attribute of the export (the full tool_parameters, the user's e-mail
// address) next to the normalized record (deploy/fluent-bit/VERIFIED.md,
// "No-binary records and the raw OpenTelemetry attributes"). The callback
// returns no metadata.

// luaReturn matches a Lua processor's four-value return:
// code, timestamp, metadata, record.
var luaReturn = regexp.MustCompile(`(?m)^\s*return\s+([^,\n]+),\s*([^,\n]+),\s*([^,\n]+),\s*([^,\n]+?)\s*$`)

func TestNoBinaryProcessorReturnsNoMetadata(t *testing.T) {
	dir := filepath.Join(root(t), "deploy", "fluent-bit", "no-binary")
	frag, err := os.ReadFile(filepath.Join(dir, "otel.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Pipeline struct {
			Inputs []struct {
				Name       string `yaml:"name"`
				Processors struct {
					Logs []map[string]any `yaml:"logs"`
				} `yaml:"processors"`
			} `yaml:"inputs"`
		} `yaml:"pipeline"`
	}
	if err := yaml.Unmarshal(frag, &cfg); err != nil {
		t.Fatal(err)
	}
	var calls []string
	for _, in := range cfg.Pipeline.Inputs {
		for _, p := range in.Processors.Logs {
			if p["name"] != "lua" {
				continue
			}
			script, _ := p["script"].(string)
			call, _ := p["call"].(string)
			if !strings.HasSuffix(script, "/normalize.lua") || call == "" {
				t.Fatalf("otel.yaml: lua processor %v does not call a function of normalize.lua", p)
			}
			calls = append(calls, call)
		}
	}
	if len(calls) == 0 {
		t.Fatal("otel.yaml has no lua processor: the walk found nothing to check")
	}
	b, err := os.ReadFile(filepath.Join(dir, "normalize.lua"))
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	for _, call := range calls {
		start := strings.Index(src, "function "+call+"(")
		if start < 0 {
			t.Fatalf("normalize.lua does not define %s", call)
		}
		// The function ends at the first "end" at the start of a line.
		body := src[start:]
		if i := strings.Index(body, "\nend"); i >= 0 {
			body = body[:i]
		}
		rets := luaReturn.FindAllStringSubmatch(body, -1)
		if len(rets) == 0 {
			t.Fatalf("%s: no four-value return found", call)
		}
		for _, r := range rets {
			if strings.TrimSpace(r[3]) != "{}" {
				t.Errorf("%s returns %q as the record's metadata: Fluent Bit keeps it with the record and the http, s3, splunk and opentelemetry outputs send it, with every raw attribute of the agent's export; return {}", call, strings.TrimSpace(r[3]))
			}
		}
	}
}
