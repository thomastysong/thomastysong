package privacy

import (
	"go/ast"
	"go/parser"
	gotoken "go/token" // this package has a token type of its own
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The process monitor keeps its own table of agent command-line flags
// (traitsByAgent in internal/procmon/traits.go): it uses it to tell a
// headless run from an interactive one. agentCLIs here describes the same
// command lines to find the prompt in them. The two are edited apart, and a
// flag added to one and not the other turns into a prompt that ships: a
// flag procmon knows carries the prompt but this package does not mask, or
// a switch whose next operand this package keeps as a flag value when it is
// the prompt.
//
// The packages do not import each other and both tables are unexported, so
// this test reads procmon's table from its source file and checks, for
// every agent in it:
//
//   - the agent has an entry here;
//   - a flag that procmon says takes the prompt (headlessValue) is a
//     prompt flag here;
//   - a subcommand that procmon says runs a prompt (headlessSub) is a
//     prompt subcommand here;
//   - a flag that procmon says takes a value (valueFlags, and the flags of
//     headlessKV) is a keep or prompt flag here, so its value is not taken
//     for the prompt or the subcommand;
//   - a switch procmon knows (headless, bare, hook trust, no transcript)
//     is not a keep flag here, because the operand after a switch is often
//     the prompt;
//   - for the one agent with headless subcommands, every keep flag here is
//     a value flag there or one of the listed options of the subcommand.
//
// The tables do differ where the difference is harmless; the last point
// and the comments below say where.

// procTraits is one agent's entry in procmon's table: each []string field
// by name, and the keys of headlessKV.
type procTraits map[string][]string

const procmonTraitsFile = "../procmon/traits.go"

// readProcmonTraits parses traitsByAgent out of procmon's source.
func readProcmonTraits(t *testing.T) map[string]procTraits {
	t.Helper()
	f, err := parser.ParseFile(gotoken.NewFileSet(), procmonTraitsFile, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", procmonTraitsFile, err)
	}
	var table *ast.CompositeLit
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "traitsByAgent" || len(vs.Values) != 1 {
			return true
		}
		table, _ = vs.Values[0].(*ast.CompositeLit)
		return false
	})
	if table == nil {
		t.Fatalf("%s: no traitsByAgent map literal; if the table moved, point this test at it", procmonTraitsFile)
	}
	out := map[string]procTraits{}
	for _, el := range table.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			t.Fatalf("traitsByAgent: element %T is not key: value", el)
		}
		id := stringLit(t, kv.Key)
		body, ok := kv.Value.(*ast.CompositeLit)
		if !ok {
			t.Fatalf("traitsByAgent[%q]: value %T is not a literal", id, kv.Value)
		}
		tr := procTraits{}
		for _, fe := range body.Elts {
			field, ok := fe.(*ast.KeyValueExpr)
			if !ok {
				t.Fatalf("traitsByAgent[%q]: field %T is not name: value", id, fe)
			}
			name := field.Key.(*ast.Ident).Name
			lit, ok := field.Value.(*ast.CompositeLit)
			if !ok {
				t.Fatalf("traitsByAgent[%q].%s: %T is not a literal", id, name, field.Value)
			}
			for _, v := range lit.Elts {
				if m, ok := v.(*ast.KeyValueExpr); ok {
					// headlessKV: the flag is the key.
					tr[name] = append(tr[name], stringLit(t, m.Key))
				} else {
					tr[name] = append(tr[name], stringLit(t, v))
				}
			}
		}
		out[id] = tr
	}
	return out
}

func stringLit(t *testing.T, e ast.Expr) string {
	t.Helper()
	b, ok := e.(*ast.BasicLit)
	if !ok || b.Kind != gotoken.STRING {
		t.Fatalf("%s: %T is not a string literal", procmonTraitsFile, e)
	}
	s, err := strconv.Unquote(b.Value)
	if err != nil {
		t.Fatalf("%s: %v", procmonTraitsFile, err)
	}
	return s
}

// subcommandOptions are keep flags here that procmon's valueFlags leave
// out on purpose. procmon reads valueFlags only to find the first plain
// operand, the subcommand, so it needs the flags that can come before the
// subcommand; these are options of "codex exec" itself
// (codex-rs/exec/src/cli.rs, as remembered, not re-read) and come after
// it.
var subcommandOptions = map[string][]string{
	"codex": {"--output-schema", "-o", "--output-last-message", "--color"},
}

// switchFields are the procmon fields that list flags without a value.
var switchFields = []string{"headlessFlags", "bareFlags", "hookTrustFlags", "persistFlags"}

// flagTableDrift lists where traits and agentCLIs disagree.
func flagTableDrift(traits map[string]procTraits) []string {
	var bad []string
	ids := make([]string, 0, len(traits))
	for id := range traits {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		tr := traits[id]
		spec, ok := agentCLIs[id]
		if !ok {
			bad = append(bad, id+": in procmon's table, missing from agentCLIs")
			continue
		}
		for _, f := range tr["headlessValue"] {
			if !isPromptFlag(spec, f) {
				bad = append(bad, id+": "+f+" takes the prompt in procmon, is not a prompt flag here")
			}
		}
		for _, s := range tr["headlessSub"] {
			if !containsStr(spec.promptSubs, s) {
				bad = append(bad, id+": subcommand "+s+" runs a prompt in procmon, is not a prompt subcommand here")
			}
		}
		for _, f := range append(append([]string(nil), tr["valueFlags"]...), tr["headlessKV"]...) {
			if !containsStr(spec.keepFlags, f) && !isPromptFlag(spec, f) {
				bad = append(bad, id+": "+f+" takes a value in procmon, is neither a keep nor a prompt flag here")
			}
		}
		for _, field := range switchFields {
			for _, f := range tr[field] {
				if containsStr(spec.keepFlags, f) {
					bad = append(bad, id+": "+f+" is a switch in procmon ("+field+"), a keep flag here")
				}
			}
		}
		if len(tr["headlessSub"]) > 0 {
			for _, f := range spec.keepFlags {
				if !containsStr(tr["valueFlags"], f) && !containsStr(subcommandOptions[id], f) {
					bad = append(bad, id+": keep flag "+f+" is not in procmon's valueFlags, which find the subcommand")
				}
			}
		}
	}
	return bad
}

func TestAgentFlagTablesAgree(t *testing.T) {
	traits := readProcmonTraits(t)
	// A parse that finds nothing would pass every check below.
	for _, id := range []string{"claude-code", "codex", "gemini-cli", "copilot-cli"} {
		if _, ok := traits[id]; !ok {
			t.Fatalf("procmon's table read from %s has no %q; the parse found %d agents", procmonTraitsFile, id, len(traits))
		}
	}
	if len(traits["codex"]["headlessSub"]) == 0 || len(traits["claude-code"]["valueFlags"]) == 0 {
		t.Fatalf("procmon's table parsed without its flag lists: %v", traits["codex"])
	}
	for _, d := range flagTableDrift(traits) {
		t.Error(d)
	}
}

// The agreement matters because of what each side does with it: every
// command line procmon counts as headless, with a one-word prompt in the
// place procmon expects it, has that word masked here.
func TestAgentHeadlessPromptsMasked(t *testing.T) {
	const word = "quillmarmot"
	traits := readProcmonTraits(t)
	for id, tr := range traits {
		var lines [][]string
		for _, f := range tr["headlessValue"] {
			lines = append(lines, []string{id, f, word}, []string{id, f + "=" + word})
		}
		for _, s := range tr["headlessSub"] {
			lines = append(lines, []string{id, s, word})
			for _, f := range tr["valueFlags"] {
				lines = append(lines, []string{id, f, "v1", s, word})
			}
		}
		if agentCLIs[id].positional {
			for _, f := range tr["headlessFlags"] {
				lines = append(lines, []string{id, f, word})
			}
		}
		for _, args := range lines {
			out, _, _ := (&Policy{Profile: ProfileStandard}).Emit(agentStart(id, args...))
			if out == nil || out.Process == nil {
				t.Errorf("%s %q: no process on the shipped record", id, args)
				continue
			}
			got := strings.Join(out.Process.Args, " ")
			if strings.Contains(got, word) || !promptMarkerRe.MatchString(got) {
				t.Errorf("%s %q: prompt not masked: %q", id, args, out.Process.Args)
			}
		}
	}
}

// The check fails when the tables drift: one edit to procmon's side of
// each kind, made to a copy.
func TestAgentFlagTableDriftCaught(t *testing.T) {
	edits := []struct {
		name string
		edit func(map[string]procTraits)
	}{
		{"new prompt flag", func(m map[string]procTraits) {
			m["gemini-cli"]["headlessValue"] = append(m["gemini-cli"]["headlessValue"], "--query")
		}},
		{"new headless subcommand", func(m map[string]procTraits) {
			m["codex"]["headlessSub"] = append(m["codex"]["headlessSub"], "run")
		}},
		{"new value flag", func(m map[string]procTraits) {
			m["claude-code"]["valueFlags"] = append(m["claude-code"]["valueFlags"], "--betas")
		}},
		{"switch kept as a value flag", func(m map[string]procTraits) {
			m["claude-code"]["bareFlags"] = append(m["claude-code"]["bareFlags"], "--model")
		}},
		{"value flag dropped before the subcommand", func(m map[string]procTraits) {
			m["codex"]["valueFlags"] = m["codex"]["valueFlags"][1:]
		}},
		{"new agent", func(m map[string]procTraits) {
			m["newagent"] = procTraits{"headlessFlags": {"--batch"}}
		}},
	}
	for _, e := range edits {
		traits := readProcmonTraits(t)
		e.edit(traits)
		if d := flagTableDrift(traits); len(d) == 0 {
			t.Errorf("%s: drift not reported", e.name)
		}
	}
}
