package packaging

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A rewrite_tag filter hands each record it matches to its emitter under a
// new tag, and the emitter's records pass through the filters again. When
// the filter's own match also takes the tag it gives, Fluent Bit 5.2.0
// refuses the second emission and logs "[error] [input:emitter:...]
// emitter cycle detected" at every start that routes a record
// (deploy/fluent-bit/VERIFIED.md, "Emitter cycle"). Nothing is lost, but
// an error line at every start of a shipped configuration is noise that
// operators alert on or learn to ignore. Every rewrite_tag the project
// ships therefore matches only tags it does not give.

// accessor is a record accessor or tag reference in a rewrite_tag rule's
// new tag: $key, $TAG, $TAG[n], $0..$9.
var accessor = regexp.MustCompile(`\$[A-Za-z0-9_]+(\[[^\]]*\])*`)

// plainList reads a rule's regular expression when it accepts only a list
// of literal values (^a$, ^(a|b|c)$).
var plainList = regexp.MustCompile(`^\^\(?([A-Za-z0-9_.-]+(\|[A-Za-z0-9_.-]+)*)\)?\$$`)

// rewriteTargets returns the tags one rewrite_tag rule
// ("$KEY REGEX NEW_TAG KEEP") can give a record. The rule's own key in the
// new tag is filled with each value its expression accepts when that is a
// plain list; every other reference is filled with a sample value.
func rewriteTargets(rule string) ([]string, error) {
	f := strings.Fields(rule)
	if len(f) != 4 || !strings.HasPrefix(f[0], "$") {
		return nil, fmt.Errorf("rule %q is not '$KEY REGEX NEW_TAG KEEP'", rule)
	}
	key, expr, tag := f[0], f[1], f[2]
	values := []string{"sample"}
	if m := plainList.FindStringSubmatch(expr); m != nil {
		values = strings.Split(m[1], "|")
	}
	var out []string
	for _, v := range values {
		out = append(out, accessor.ReplaceAllStringFunc(tag, func(ref string) string {
			if ref == key {
				return v
			}
			return "sample"
		}))
	}
	return out, nil
}

// filterTakes reports whether a filter with this match (a pattern in which
// '*' stands for any run of characters) or match_regex (searched, as
// Fluent Bit does) takes records with this tag.
func filterTakes(match, matchRegex, tag string) (bool, error) {
	if matchRegex != "" {
		re, err := regexp.Compile(matchRegex)
		if err != nil {
			return false, err
		}
		return re.MatchString(tag), nil
	}
	parts := strings.Split(match, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return regexp.MustCompile("^" + strings.Join(parts, ".*") + "$").MatchString(tag), nil
}

// prop returns a property of a filter, whatever the case of its name.
func prop(f any, name string) any {
	m, _ := f.(map[string]any)
	for k, v := range m {
		if strings.EqualFold(k, name) {
			return v
		}
	}
	return nil
}

// cycleProblems checks the rewrite_tag filters of one Fluent Bit YAML file.
func cycleProblems(name, body string) (n int, problems []string) {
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
		filters, _ := get(doc, "pipeline", "filters").([]any)
		for i, f := range filters {
			if fn, _ := prop(f, "name").(string); fn != "rewrite_tag" {
				continue
			}
			n++
			where := fmt.Sprintf("%s: filter %d (rewrite_tag)", name, i)
			match, _ := prop(f, "match").(string)
			matchRegex, _ := prop(f, "match_regex").(string)
			if match == "" && matchRegex == "" {
				problems = append(problems, where+": no match or match_regex")
				continue
			}
			var rules []string
			switch r := prop(f, "rule").(type) {
			case string:
				rules = []string{r}
			case []any:
				for _, x := range r {
					s, _ := x.(string)
					rules = append(rules, s)
				}
			}
			if len(rules) == 0 {
				problems = append(problems, where+": no rule")
			}
			for _, rule := range rules {
				tags, err := rewriteTargets(rule)
				if err != nil {
					problems = append(problems, fmt.Sprintf("%s: %v", where, err))
					continue
				}
				for _, tag := range tags {
					takes, err := filterTakes(match, matchRegex, tag)
					if err != nil {
						problems = append(problems, fmt.Sprintf("%s: match_regex: %v", where, err))
						break
					}
					if takes {
						problems = append(problems, fmt.Sprintf("%s: its match %q takes %s, the tag it gives: Fluent Bit logs an emitter cycle error", where, match+matchRegex, tag))
					}
				}
			}
		}
	}
}

func TestCycleProblems(t *testing.T) {
	const filter = `
pipeline:
  filters:
    - name: rewrite_tag
      MATCH
      rule: 'RULE'
`
	mk := func(match, rule string) string {
		return strings.NewReplacer("MATCH", match, "RULE", rule).Replace(filter)
	}
	for _, tc := range []struct {
		name     string
		body     string
		problems []string // a substring of each expected problem, in order
	}{
		{name: "own tag under a wildcard", body: mk("match: 'a.*'", `$log ^.*$ a.parse_error false`), problems: []string{"takes a.parse_error"}},
		{name: "everything", body: mk("match: '*'", `$log ^.*$ a.parse_error false`), problems: []string{"takes a.parse_error"}},
		{name: "the streams by name", body: mk(`match_regex: '^a\.(x|y)$'`, `$log ^.*$ a.parse_error false`)},
		{name: "a regex that also takes its own tag", body: mk(`match_regex: '^a\.'`, `$log ^.*$ a.parse_error false`), problems: []string{"takes a.parse_error"}},
		{name: "the input tag only", body: mk("match: a.raw", `$kind ^(x|y)$ a.$kind false`)},
		{name: "a value from the record", body: mk("match: 'a.*'", `$kind ^(x|y)$ a.$kind false`), problems: []string{"takes a.x", "takes a.y"}},
		{name: "one listed value", body: mk(`match_regex: '^a\.(raw|y)$'`, `$kind ^(x|y)$ a.$kind false`), problems: []string{"takes a.y"}},
		{name: "a value that is not a list", body: mk("match: 'a.*'", `$name ^pack/[^/]+/x a.$name false`), problems: []string{"takes a.sample"}},
		{name: "a value that is not a list, other space", body: mk("match: a.raw", `$name ^pack/[^/]+/x b.$name false`)},
		{name: "no match", body: "pipeline:\n  filters:\n    - name: rewrite_tag\n      rule: '$log ^.*$ a.b false'\n", problems: []string{"no match"}},
		{name: "no rule", body: "pipeline:\n  filters:\n    - name: rewrite_tag\n      match: a\n", problems: []string{"no rule"}},
		{name: "not a rule", body: mk("match: a", "a.b"), problems: []string{"is not"}},
		{name: "not a rewrite_tag", body: "pipeline:\n  filters:\n    - name: grep\n      match: '*'\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, problems := cycleProblems("f.yaml", tc.body)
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

// TestFluentBitRewriteTagsDoNotMatchTheirOwnTags holds every shipped Fluent
// Bit fragment to the rule above.
func TestFluentBitRewriteTagsDoNotMatchTheirOwnTags(t *testing.T) {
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
	total := 0
	for _, f := range files {
		n, problems := cycleProblems(f, read(t, f))
		total += n
		for _, p := range problems {
			t.Error(p)
		}
	}
	// As in TestFluentBitEmittersOnFileSystem: six filters in five files.
	if total < 6 {
		t.Errorf("found %d rewrite_tag filters in %d files, want at least 6", total, len(files))
	}
}
