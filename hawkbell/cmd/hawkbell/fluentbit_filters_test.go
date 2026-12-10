package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// shippedFragments lists the YAML fragments under deploy/fluent-bit,
// relative to it.
func shippedFragments(t *testing.T) (string, []string) {
	t.Helper()
	root := filepath.Join("..", "..", "deploy", "fluent-bit")
	var out []string
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".yaml") {
			rel, _ := filepath.Rel(root, p)
			out = append(out, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 10 {
		t.Fatalf("only %d fragments found under %s", len(out), root)
	}
	return root, out
}

// withStorage puts a service section with storage.path in front, as the
// configuration that includes a fragment has.
func withStorage(secs []fbSection) []fbSection {
	return append([]fbSection{{kind: "service", props: map[string]string{"storage.path": "/var/lib/fluent-bit/storage"}}}, secs...)
}

func emitterFindings(f []fbFinding) []string {
	var out []string
	for _, x := range f {
		if strings.HasPrefix(x.Detail, "rewrite_tag ") {
			if x.Code != "shipper.unsafe_config" || x.Status != "warn" {
				panic(fmt.Sprintf("finding %+v", x))
			}
			out = append(out, x.Detail)
		}
	}
	return out
}

func rewriteTags(secs []fbSection) int {
	n := 0
	for _, s := range secs {
		if s.kind == "filter" && strings.EqualFold(s.props["name"], "rewrite_tag") {
			n++
		}
	}
	return n
}

// Every rewrite_tag filter in the shipped fragments buffers on the file
// system and passes the check; the same fragments with that setting taken
// out are reported, once for each such filter.
func TestFluentBitShippedFiltersBufferOnDisk(t *testing.T) {
	root, frags := shippedFragments(t)
	const outbox = "/var/lib/hawkbell/outbox"
	bare := t.TempDir()
	total := 0
	for _, rel := range frags {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		var kept []string
		for _, l := range strings.Split(string(b), "\n") {
			if strings.TrimSpace(l) != "emitter_storage.type: filesystem" {
				kept = append(kept, l)
			}
		}
		dst := filepath.Join(bare, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			t.Fatal(err)
		}
		writeTestFile(t, dst, strings.Join(kept, "\n"), 0o600)
	}
	for _, rel := range frags {
		secs, err := readFluentBitConfig(filepath.Join(root, rel), 0)
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		n := rewriteTags(secs)
		total += n
		if f := emitterFindings(checkFluentBitConfig(withStorage(secs), outbox)); len(f) != 0 {
			t.Errorf("%s flagged: %v", rel, f)
		}
		secs, err = readFluentBitConfig(filepath.Join(bare, rel), 0)
		if err != nil {
			t.Fatalf("%s without emitter storage: %v", rel, err)
		}
		f := emitterFindings(checkFluentBitConfig(withStorage(secs), outbox))
		if len(f) != n {
			t.Errorf("%s without emitter storage: %d finding(s) for %d rewrite_tag filter(s): %v", rel, len(f), n, f)
		}
		for _, d := range f {
			if !strings.Contains(d, "buffers in memory") || !strings.Contains(d, "set emitter_storage.type: filesystem") {
				t.Errorf("%s: %q", rel, d)
			}
		}
		// Without storage.path the emitter cannot use the file system;
		// the inputs are reported for that instead.
		if f := emitterFindings(checkFluentBitConfig(secs, outbox)); len(f) != 0 && !hasStoragePath(secs) {
			t.Errorf("%s without storage.path: %v", rel, f)
		}
	}
	// hawkbell-inputs (also through hawkbell.yaml), kubernetes (2), numbat,
	// osquery and no-binary/otel.
	if total < 7 {
		t.Errorf("read %d rewrite_tag filters from the fragments, want at least 7", total)
	}
}

func hasStoragePath(secs []fbSection) bool {
	for _, s := range secs {
		if s.kind == "service" && s.props["storage.path"] != "" {
			return true
		}
	}
	return false
}

// The classic format, and which match patterns count as taking records
// from hawkbell, numbat or osquery tags.
func TestFluentBitRewriteTagMatches(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, filter string
		want         bool
	}{
		{"hawkbell glob", "Match hawkbell.*", true},
		{"everything", "Match *", true},
		{"shorter glob", "Match hawk*", true},
		{"one hawkbell tag", "Match hawkbell.otel", true},
		{"numbat", "Match numbat.*", true},
		{"osquery results", "Match osquery.results", true},
		{"other tags", "Match kube.*", false},
		{"no dot", "Match hawkbell", false},
		{"upper case", "Match HAWKBELL.*", false},
		{"no match at all", "", false},
		{"regex", `Match_Regex ^numbat\..*$`, true},
		{"regex on tail tags", `Match_Regex ^hawkbell\.var\.`, true},
		{"regex elsewhere", "Match_Regex ^kube", false},
		{"regex Go cannot compile", `Match_Regex (?<=x)hawkbell`, true},
		{"overlong regex", "Match_Regex ^kube" + strings.Repeat("x", 2000), true},
		{"on the file system", "Match hawkbell.*\n    Emitter_Storage.type filesystem", false},
		{"upper-case value", "Match hawkbell.*\n    emitter_storage.type FileSystem", false},
		{"memory said out loud", "Match hawkbell.*\n    Emitter_Storage.type memory", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := filepath.Join(dir, "fluent-bit.conf")
			writeTestFile(t, conf, "[SERVICE]\n    storage.path /var/lib/fluent-bit/storage\n\n[FILTER]\n    Name rewrite_tag\n    Alias my_rewrite\n    Rule $log ^.*$ hawkbell.parse_error false\n    "+tc.filter+"\n", 0o600)
			secs, err := readFluentBitConfig(conf, 0)
			if err != nil {
				t.Fatal(err)
			}
			f := emitterFindings(checkFluentBitConfig(secs, "/var/lib/hawkbell/outbox"))
			if (len(f) == 1) != tc.want || len(f) > 1 {
				t.Fatalf("findings %v, want one: %v", f, tc.want)
			}
			if tc.want && !strings.HasPrefix(f[0], "rewrite_tag my_rewrite buffers in memory") {
				t.Errorf("%q", f[0])
			}
		})
	}
}

func TestGlobCoversPrefix(t *testing.T) {
	for _, tc := range []struct {
		p    string
		want bool
	}{
		{"*", true}, {"hawkbell.*", true}, {"h*", true}, {"hawkbell.", true}, {"hawkbell.a.b", true},
		{"hawkbell", false}, {"", false}, {"hawkbelL.*", false}, {"x*", false}, {"*hawkbell", true},
	} {
		if got := globCoversPrefix(tc.p, "hawkbell."); got != tc.want {
			t.Errorf("globCoversPrefix(%q) = %v", tc.p, got)
		}
	}
}

// A configuration that includes itself, or many files, many times, or
// holds a great many sections, is refused within fixed limits instead of
// being read without end.
func TestReadFluentBitConfigHostile(t *testing.T) {
	dir := t.TempDir()
	// Each level includes the next ten times, eight levels deep: 10^8
	// reads without a limit on files.
	for lvl := 0; lvl <= 8; lvl++ {
		var b strings.Builder
		b.WriteString("pipeline:\n  filters:\n    - name: rewrite_tag\n      match: '*'\n")
		if lvl < 8 {
			b.WriteString("includes:\n")
			for i := 0; i < 10; i++ {
				fmt.Fprintf(&b, "  - l%d.yaml\n", lvl+1)
			}
		}
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("l%d.yaml", lvl)), b.String(), 0o600)
	}
	if _, err := readFluentBitConfig(filepath.Join(dir, "l0.yaml"), 0); err == nil || !strings.Contains(err.Error(), "more than 64 files") {
		t.Errorf("fan-out of includes: %v", err)
	}

	// The classic format's glob includes.
	cdir := filepath.Join(dir, "classic")
	if err := os.MkdirAll(cdir, 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		writeTestFile(t, filepath.Join(cdir, fmt.Sprintf("part%03d.conf", i)), "[FILTER]\n    Name rewrite_tag\n    Match *\n", 0o600)
	}
	writeTestFile(t, filepath.Join(dir, "main.conf"), "@INCLUDE classic/*.conf\n@INCLUDE classic/*.conf\n", 0o600)
	if _, err := readFluentBitConfig(filepath.Join(dir, "main.conf"), 0); err == nil || !strings.Contains(err.Error(), "more than 64 files") {
		t.Errorf("glob includes: %v", err)
	}

	// Sections, in both formats.
	var y, c strings.Builder
	y.WriteString("pipeline:\n  filters:\n")
	for i := 0; i < 5000; i++ {
		y.WriteString("    - {name: rewrite_tag, match: '*'}\n")
		c.WriteString("[FILTER]\n")
	}
	writeTestFile(t, filepath.Join(dir, "many.yaml"), y.String(), 0o600)
	writeTestFile(t, filepath.Join(dir, "many.conf"), c.String(), 0o600)
	for _, f := range []string{"many.yaml", "many.conf"} {
		if _, err := readFluentBitConfig(filepath.Join(dir, f), 0); err == nil || !strings.Contains(err.Error(), "more than 4096 sections") {
			t.Errorf("%s: %v", f, err)
		}
	}

	// Bytes: five files just under the per-file limit.
	pad := "# " + strings.Repeat("x", 4<<20-4096) + "\n"
	var inc strings.Builder
	inc.WriteString("includes:\n")
	for i := 0; i < 5; i++ {
		writeTestFile(t, filepath.Join(dir, fmt.Sprintf("big%d.yaml", i)), pad, 0o600)
		fmt.Fprintf(&inc, "  - big%d.yaml\n", i)
	}
	writeTestFile(t, filepath.Join(dir, "big.yaml"), inc.String(), 0o600)
	if _, err := readFluentBitConfig(filepath.Join(dir, "big.yaml"), 0); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("bytes: %v", err)
	}
}
