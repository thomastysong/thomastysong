package packaging

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// rewrite_tag re-emits each record it matches through an input of its own
// (the emitter), whose buffer is in memory unless emitter_storage.type says
// otherwise. Records read while the destination was down and waiting in
// that buffer were lost at a restart (0 of 300 delivered with Fluent Bit
// 5.2.0, deploy/fluent-bit/VERIFIED.md, "Kubernetes fragment"), although
// the tail input itself buffers on the file system. Every rewrite_tag the
// project ships therefore buffers on the file system, under an emitter
// name of its own: the emitter's chunks are kept in a directory named
// after it, and the fragments can be included together.

// emitterProblems checks the rewrite_tag filters of one Fluent Bit YAML
// file. seen maps an emitter name to the file that used it first.
func emitterProblems(name, body string, seen map[string]string) (n int, problems []string) {
	dec := yaml.NewDecoder(strings.NewReader(body))
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return n, problems
		}
		if err != nil {
			return n, append(problems, fmt.Sprintf("%s: %v", name, err))
		}
		filesystemInput := false
		inputs, _ := get(doc, "pipeline", "inputs").([]any)
		for _, in := range inputs {
			if s, _ := get(in, "storage.type").(string); s == "filesystem" {
				filesystemInput = true
			}
		}
		filters, _ := get(doc, "pipeline", "filters").([]any)
		for i, f := range filters {
			if fn, _ := get(f, "name").(string); fn != "rewrite_tag" {
				continue
			}
			n++
			where := fmt.Sprintf("%s: filter %d (rewrite_tag)", name, i)
			emitter, _ := get(f, "emitter_name").(string)
			switch {
			case emitter == "":
				problems = append(problems, where+": no emitter_name")
			case seen[emitter] != "":
				problems = append(problems, fmt.Sprintf("%s: emitter_name %q is also used in %s", where, emitter, seen[emitter]))
			default:
				seen[emitter] = name
			}
			if st, _ := get(f, "emitter_storage.type").(string); st != "filesystem" {
				problems = append(problems, fmt.Sprintf("%s: emitter_storage.type is %q, want filesystem (a memory emitter loses what it holds at a restart)", where, st))
			}
			if !filesystemInput {
				// The emitter's file-system buffer needs service.storage.path;
				// a fragment whose inputs already buffer on the file system
				// asks for it already, so the emitter adds no requirement.
				problems = append(problems, where+": no input of the fragment buffers on the file system, so nothing asks for service.storage.path")
			}
		}
	}
}

func TestEmitterProblems(t *testing.T) {
	const good = `
pipeline:
  inputs:
    - name: tail
      storage.type: filesystem
  filters:
    - name: rewrite_tag
      match: 'a.*'
      rule: '$log ^.*$ a.parse_error false'
      emitter_name: a_parse_error
      emitter_storage.type: filesystem
`
	for _, tc := range []struct {
		name     string
		files    []string
		n        int
		problems []string // a substring of each expected problem, in order
	}{
		{name: "ok", files: []string{good}, n: 1},
		{name: "not a rewrite_tag", files: []string{"pipeline:\n  filters:\n    - name: grep\n      match: a\n"}},
		{name: "default memory emitter", n: 1, problems: []string{"no emitter_name", "emitter_storage.type is \"\""}, files: []string{strings.Replace(good, "      emitter_name: a_parse_error\n      emitter_storage.type: filesystem\n", "", 1)}},
		{name: "on disk, unnamed", n: 1, problems: []string{"no emitter_name"}, files: []string{strings.Replace(good, "      emitter_name: a_parse_error\n", "", 1)}},
		{name: "named, still memory", n: 1, problems: []string{"emitter_storage.type is \"\""}, files: []string{strings.Replace(good, "      emitter_storage.type: filesystem\n", "", 1)}},
		{name: "memory said aloud", n: 1, problems: []string{"emitter_storage.type is \"memory\""}, files: []string{strings.Replace(good, "emitter_storage.type: filesystem", "emitter_storage.type: memory", 1)}},
		{name: "same name in two fragments", n: 2, problems: []string{"also used in f0.yaml"}, files: []string{good, good}},
		{name: "inputs in memory", n: 1, problems: []string{"service.storage.path"}, files: []string{strings.Replace(good, "      storage.type: filesystem\n  filters", "  filters", 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			seen := map[string]string{}
			n := 0
			var problems []string
			for i, body := range tc.files {
				k, p := emitterProblems(fmt.Sprintf("f%d.yaml", i), body, seen)
				n += k
				problems = append(problems, p...)
			}
			if n != tc.n {
				t.Errorf("%d rewrite_tag filters, want %d", n, tc.n)
			}
			ok := len(problems) == len(tc.problems)
			for i := 0; ok && i < len(problems); i++ {
				ok = strings.Contains(problems[i], tc.problems[i])
			}
			if !ok {
				t.Errorf("problems = %q, want %q", problems, tc.problems)
			}
		})
	}
}

// TestFluentBitEmittersOnFileSystem holds every shipped Fluent Bit
// fragment to the rule above.
func TestFluentBitEmittersOnFileSystem(t *testing.T) {
	dir := filepath.Join(root(t), "deploy", "fluent-bit")
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			rel, _ := filepath.Rel(root(t), p)
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(files)
	seen := map[string]string{}
	total := 0
	for _, f := range files {
		n, problems := emitterProblems(f, read(t, f), seen)
		total += n
		for _, p := range problems {
			t.Error(p)
		}
	}
	// kubernetes.yaml has two; hawkbell-inputs.yaml, numbat.yaml,
	// osquery.yaml and no-binary/otel.yaml one each. Fewer means the walk
	// or the parse missed some.
	if total < 6 {
		t.Errorf("found %d rewrite_tag filters in %d files, want at least 6", total, len(files))
	}
}
