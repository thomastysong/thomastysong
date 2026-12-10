package main

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/thomastysong/thomastysong/hawkbell/internal/daemon"
)

// makeFluentBitDB creates a tail database shaped like Fluent Bit 5.2.0's
// (internal/daemon/taildb.go has the captured schema).
func makeFluentBitDB(t *testing.T, path string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE in_tail_files (id INTEGER PRIMARY KEY, name TEXT NOT NULL, offset INTEGER, inode INTEGER, created INTEGER, rotated INTEGER DEFAULT 0, offset_marker INTEGER DEFAULT 0, offset_marker_size INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO in_tail_files (name, offset, inode, created) VALUES ('/outbox/detection-20261112-10-0001.ndjson', 100, 7, 1)`); err != nil {
		t.Fatal(err)
	}
}

func tailDBDetails(f []fbFinding) string {
	var s []string
	for _, x := range f {
		if x.Code != "shipper.tail_db" || x.Status != "warn" {
			s = append(s, "unexpected "+x.Code+"/"+x.Status)
		}
		s = append(s, x.Detail)
	}
	return strings.Join(s, "\n")
}

// Doctor accepts what the daemon accepts: comma-separated paths and globs,
// with one finding per database that is missing or unreadable.
func TestCheckTailDBSpec(t *testing.T) {
	dir := t.TempDir()
	findings := filepath.Join(dir, "hawkbell-findings.db")
	activity := filepath.Join(dir, "hawkbell-activity.db")
	makeFluentBitDB(t, findings)
	makeFluentBitDB(t, activity)

	if f := checkTailDB(""); f != nil {
		t.Errorf("unset: %+v", f)
	}
	// A glob matching both databases: nothing to report.
	if f := checkTailDB(filepath.Join(dir, "hawkbell-*.db")); len(f) != 0 {
		t.Errorf("glob:\n%s", tailDBDetails(f))
	}
	// A comma list, with spaces and an empty member, as the daemon reads it.
	if f := checkTailDB(" " + findings + " ,," + activity + " "); len(f) != 0 {
		t.Errorf("comma list:\n%s", tailDBDetails(f))
	}
	// One member missing: one finding, about that member.
	missing := filepath.Join(dir, "hawkbell-other.db")
	f := checkTailDB(findings + "," + missing + "," + activity)
	if len(f) != 1 || !strings.Contains(f[0].Detail, missing) || strings.Contains(f[0].Detail, findings) {
		t.Errorf("missing member:\n%s", tailDBDetails(f))
	}
	// A pattern with no match, and one filepath.Glob refuses.
	f = checkTailDB(filepath.Join(dir, "nope-*.db") + "," + filepath.Join(dir, "x[") + "," + findings)
	all := tailDBDetails(f)
	if len(f) != 2 || !strings.Contains(all, "matches no file") || !strings.Contains(all, "not a valid pattern") {
		t.Errorf("patterns:\n%s", all)
	}
	// A file the glob matches that is not a tail database is unreadable.
	junk := filepath.Join(dir, "hawkbell-junk.db")
	writeTestFile(t, junk, "not sqlite", 0o600)
	f = checkTailDB(filepath.Join(dir, "hawkbell-*.db"))
	if len(f) != 1 || !strings.Contains(f[0].Detail, junk) {
		t.Errorf("junk member:\n%s", tailDBDetails(f))
	}
	if f := checkTailDB(" , "); len(f) != 1 || !strings.Contains(f[0].Detail, "names no database") {
		t.Errorf("blank:\n%s", tailDBDetails(f))
	}
}

// A database Fluent Bit holds locked (db.locking true: journal_mode WAL,
// locking_mode EXCLUSIVE) cannot be read in place, and the pruner reads a
// copy of it instead (internal/daemon/taildb.go, readTailDB). Doctor does
// the same, so it does not warn about a database the pruner reads, and it
// leaves no copy behind.
func TestCheckTailDBLocked(t *testing.T) {
	dir := t.TempDir()
	findings := filepath.Join(dir, "hawkbell-findings.db")
	activity := filepath.Join(dir, "hawkbell-activity.db")
	makeFluentBitDB(t, activity)
	db, err := sql.Open("sqlite", "file:"+findings+"?_pragma=journal_mode(WAL)&_pragma=locking_mode(EXCLUSIVE)")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE in_tail_files (id INTEGER PRIMARY KEY, name TEXT NOT NULL, offset INTEGER, inode INTEGER, created INTEGER, rotated INTEGER DEFAULT 0, offset_marker INTEGER DEFAULT 0, offset_marker_size INTEGER DEFAULT 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO in_tail_files (name, offset, inode, created) VALUES ('/outbox/detection-20261112-10-0001.ndjson', 100, 7, 1)`); err != nil {
		t.Fatal(err)
	}
	// The database is locked: an in-place read fails.
	if _, inPlace, err := daemon.CheckTailDB(findings, ""); err == nil || inPlace == nil {
		t.Fatalf("the test database is not locked: %v, %v", inPlace, err)
	}
	tmp := t.TempDir()
	setTempDir(t, tmp)
	start := time.Now()
	if f := checkTailDB(filepath.Join(dir, "hawkbell-*.db")); len(f) != 0 {
		t.Errorf("locked database flagged:\n%s", tailDBDetails(f))
	}
	t.Logf("checkTailDB took %.1f s", time.Since(start).Seconds())
	if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
		t.Errorf("doctor left %d entries in the temporary directory", len(ents))
	}
	// Without a directory for the copy, the locked database is reported.
	setTempDir(t, filepath.Join(tmp, "missing"))
	f := checkTailDB(filepath.Join(dir, "hawkbell-*.db"))
	if len(f) != 1 || !strings.Contains(f[0].Detail, findings) || !strings.Contains(f[0].Detail, "could not create a directory for a copy") {
		t.Errorf("no copy directory:\n%s", tailDBDetails(f))
	}
}

// setTempDir points os.TempDir, which checkTailDB's os.MkdirTemp("", ...)
// uses, at dir: $TMPDIR on Unix; on Windows GetTempPath, which takes %TMP%
// first, then %TEMP%.
func setTempDir(t *testing.T, dir string) {
	t.Helper()
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, dir)
	}
}

var flbVar = regexp.MustCompile(`\$\{[A-Z_]+:-([^}]*)\}`)

// The tail_db value docs/FLUENT-BIT.md recommends matches every database
// the shipped inputs write, and doctor accepts it.
func TestCheckTailDBShippedSpec(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "FLUENT-BIT.md"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*tail_db:\s*(\S+)`).FindSubmatch(doc)
	if m == nil {
		t.Fatal("docs/FLUENT-BIT.md recommends no tail_db")
	}
	spec := string(m[1])

	cfg, _ := testConfig(t, "")
	out := filepath.Join(t.TempDir(), "fb")
	ta := newTestApp(t)
	ta.mustRun(t, exitOK, "export", "fluent-bit", "--config", cfg, "--out", out)
	secs, err := readFluentBitConfig(filepath.Join(out, "hawkbell-inputs.yaml"), 0)
	if err != nil {
		t.Fatal(err)
	}
	var dbs []string
	for _, s := range secs {
		if s.kind == "input" && s.props["db"] != "" {
			dbs = append(dbs, flbVar.ReplaceAllString(s.props["db"], "$1")) // the default of ${VAR:-default}
		}
	}
	if len(dbs) != 2 {
		t.Fatalf("shipped tail databases: %v", dbs)
	}
	for _, db := range dbs {
		if ok, _ := filepath.Match(spec, db); !ok {
			t.Errorf("recommended tail_db %s does not match the shipped database %s", spec, db)
		}
	}

	// The same layout under a temporary root.
	root := t.TempDir()
	reroot := func(p string) string { return filepath.Join(root, strings.TrimPrefix(p, "/var/lib/fluent-bit")) }
	if !strings.HasPrefix(spec, "/var/lib/fluent-bit/") {
		t.Fatalf("recommended tail_db %s is not under /var/lib/fluent-bit", spec)
	}
	local := reroot(spec)
	f := checkTailDB(local)
	if len(f) != 1 || !strings.Contains(f[0].Detail, "matches no file") {
		t.Errorf("before Fluent Bit started:\n%s", tailDBDetails(f))
	}
	for _, db := range dbs {
		makeFluentBitDB(t, reroot(db))
	}
	if f := checkTailDB(local); len(f) != 0 {
		t.Errorf("shipped spec flagged:\n%s", tailDBDetails(f))
	}

	// End to end through doctor: the fluent_bit check is clean.
	cfg2, _ := testConfig(t, "output:\n  fluent_bit:\n    tail_db: "+local+"\n")
	ta = newTestApp(t)
	ta.run("doctor", "--config", cfg2, "--json")
	var r doctorReport
	decodeJSON(t, ta.out.String(), &r)
	if c := checkOf(&r, "fluent_bit"); c.Status != "ok" {
		t.Errorf("doctor flags the shipped tail_db: %+v", c)
	}
}

// /api/v1/storage answers 404 for the first seconds after Fluent Bit starts
// as well as when storage.metrics is off: the warning says both, and to
// rerun. /api/v1/metrics answers 404 for a moment after start too.
func TestFluentBitStorageNotUpYet(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(w http.ResponseWriter)
		want   []string
	}{
		{"404", func(w http.ResponseWriter) { http.NotFound(w, nil) },
			[]string{"answered 404", "started only seconds ago", "storage.metrics is off", "rerun hawkbell doctor"}},
		{"500", func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
			[]string{"could not be read", "500", "rerun hawkbell doctor"}},
		{"no storage_layer", func(w http.ResponseWriter) { fmt.Fprint(w, `{"input_chunks":{}}`) },
			[]string{"no storage_layer"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"fluent-bit":{"version":"5.2.0","edition":"Community","flags":[]}}`)
			})
			mux.HandleFunc("/api/v1/metrics", func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, `{"input":{},"filter":{},"output":{}}`)
			})
			mux.HandleFunc("/api/v1/storage", func(w http.ResponseWriter, r *http.Request) { tc.answer(w) })
			srv := httptest.NewServer(mux)
			defer srv.Close()
			f, ver := checkFluentBitAPI(context.Background(), loopbackClient(3*time.Second), srv.URL)
			if ver != "5.2.0" || len(f) != 1 || f[0].Code != "shipper.storage_metrics" || f[0].Status != "warn" {
				t.Fatalf("%s %+v", ver, f)
			}
			for _, w := range tc.want {
				if !strings.Contains(f[0].Detail, w) {
					t.Errorf("no %q in %q", w, f[0].Detail)
				}
			}
			if tc.name != "404" && strings.Contains(f[0].Detail, "storage.metrics is off") {
				t.Errorf("blames storage.metrics for %s: %q", tc.name, f[0].Detail)
			}
		})
	}
}

func TestFluentBitMetricsNotUpYet(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"fluent-bit":{"version":"5.2.0","edition":"Community","flags":[]}}`)
	})
	mux.HandleFunc("/api/v1/metrics", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	mux.HandleFunc("/api/v1/storage", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	f, _ := checkFluentBitAPI(context.Background(), loopbackClient(3*time.Second), srv.URL)
	if len(f) != 2 || f[0].Code != "shipper.metrics" || !strings.Contains(f[0].Detail, "started less than a second ago") || !strings.Contains(f[0].Detail, "rerun hawkbell doctor") {
		t.Fatalf("%+v", f)
	}
}

// The Fluent Bit configuration doctor is pointed at is read as YAML with
// includes; whatever it holds, the read returns sections or an error. The
// decoder panics on a merge key next to a mapping or sequence used as a
// key, in the file itself and in a file it includes.
func TestReadFluentBitConfigNeverPanics(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		name, body string
		wantErr    bool
	}{
		{"merge key, mapping as key", "<<:\n{}:", true},
		{"merge value, sequence as key beside it", "<<: {service: {flush: 1}}\n[a]: 1\n", true},
		{"mapping as key in a merged input", "pipeline:\n  inputs:\n    - <<: {? {a: b} : c}\n      name: tail\n", true},
		{"merge beside a mapping key in the service section", "service:\n  <<: {flush: 1}\n  {}: x\n", true},
		// Ordinary merge keys are YAML an operator may write.
		{"ordinary merge", "x-common: &c {storage.type: filesystem, db: /state/t.db}\npipeline:\n  inputs:\n    - <<: *c\n      name: tail\n      path: /outbox/*.ndjson\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("readFluentBitConfig panicked: %v", r)
				}
			}()
			leaf := filepath.Join(dir, "leaf.yaml")
			writeTestFile(t, leaf, tc.body, 0o600)
			secs, err := readFluentBitConfig(leaf, 0)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, sections %+v", err, secs)
			}
			if !tc.wantErr {
				if len(secs) != 1 || secs[0].kind != "input" || secs[0].props["storage.type"] != "filesystem" || secs[0].props["name"] != "tail" {
					t.Fatalf("merged input not read: %+v", secs)
				}
			}
			// The same file reached through an include.
			main := filepath.Join(dir, "main.yaml")
			writeTestFile(t, main, "includes:\n  - leaf.yaml\n", 0o600)
			if _, err := readFluentBitConfig(main, 0); (err != nil) != tc.wantErr {
				t.Fatalf("through an include: err = %v", err)
			}
		})
	}
}

// fbAPIWithOutputs serves the three endpoints doctor reads, with the given
// "output" object of /api/v1/metrics and file-system buffering in place.
func fbAPIWithOutputs(t *testing.T, outputs string) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"fluent-bit":{"version":"5.2.0","edition":"Community","flags":[]}}`)
	})
	mux.HandleFunc("/api/v1/metrics", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"input":{},"filter":{},"output":%s}`, outputs)
	})
	mux.HandleFunc("/api/v1/storage", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"storage_layer":{"chunks":{"total_chunks":0,"mem_chunks":0,"fs_chunks":0,"fs_chunks_up":0,"fs_chunks_down":0}},"input_chunks":{"storage_backlog.2":{"status":{"overlimit":false,"mem_size":"0b","mem_limit":"0b"},"chunks":{"total":0,"up":0,"down":0,"busy":0,"busy_size":"0b"}}}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

// An output that re-sends records without ever giving one up looks healthy
// in the counters doctor used to read (nothing dropped, no retry given up).
// The first case is what Fluent Bit 5.2.0's es output reported while
// Elasticsearch 8.15.3 rejected one record of a chunk for good and the
// chunk was sent again and again (deploy/fluent-bit/VERIFIED.md).
func TestFluentBitAPIRetryingOutput(t *testing.T) {
	ctx := context.Background()
	c := loopbackClient(3 * time.Second)
	for _, tc := range []struct {
		name, outputs string
		want          []string // codes, in order
		detail        []string // words the retrying finding must carry
	}{
		{"records rejected for good, retried without end",
			`{"hawkbell_es":{"proc_records":125,"proc_bytes":78181,"errors":0,"retries":15,"retries_failed":0,"dropped_records":0,"retried_records":1485}}`,
			[]string{"shipper.retrying"}, []string{"hawkbell_es", "1485", "15", "125"}},
		{"nothing delivered yet, retrying",
			`{"http.0":{"proc_records":0,"proc_bytes":0,"errors":2,"retries":2,"retries_failed":0,"dropped_records":0,"retried_records":40}}`,
			[]string{"shipper.retrying"}, []string{"http.0", "40"}},
		{"only the retrying output is named",
			`{"a_ok":{"proc_records":500,"proc_bytes":1,"errors":0,"retries":0,"retries_failed":0,"dropped_records":0,"retried_records":0},"b_stuck":{"proc_records":3,"proc_bytes":1,"errors":0,"retries":9,"retries_failed":0,"dropped_records":0,"retried_records":90}}`,
			[]string{"shipper.retrying"}, []string{"b_stuck"}},
		{"delivered after the template was installed",
			`{"hawkbell_es":{"proc_records":367,"proc_bytes":251465,"errors":0,"retries":0,"retries_failed":0,"dropped_records":0,"retried_records":0}}`,
			nil, nil},
		{"a few retries that went through",
			`{"splunk.0":{"proc_records":10,"proc_bytes":1,"errors":0,"retries":3,"retries_failed":0,"dropped_records":0,"retried_records":3}}`,
			nil, nil},
		{"as many re-sent as delivered",
			`{"splunk.0":{"proc_records":50,"proc_bytes":1,"errors":1,"retries":1,"retries_failed":0,"dropped_records":0,"retried_records":50}}`,
			nil, nil},
		{"given up and dropped: the existing findings say so",
			`{"http.0":{"proc_records":10,"proc_bytes":1,"errors":1,"retries":1,"retries_failed":1,"dropped_records":99,"retried_records":99}}`,
			[]string{"shipper.dropped_records", "shipper.unsafe_config"}, nil},
		{"counters missing from an older Fluent Bit",
			`{"http.0":{"proc_records":10,"errors":0,"retries":4,"retries_failed":0,"dropped_records":0}}`,
			nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, _ := checkFluentBitAPI(ctx, c, fbAPIWithOutputs(t, tc.outputs))
			var codes []string
			for _, x := range f {
				codes = append(codes, x.Code)
				if x.Status != "warn" {
					t.Errorf("%s has status %q, want warn", x.Code, x.Status)
				}
				if x.Code != "shipper.retrying" {
					continue
				}
				for _, w := range tc.detail {
					if !strings.Contains(x.Detail, w) {
						t.Errorf("detail lacks %q: %s", w, x.Detail)
					}
				}
				for _, w := range []string{"Fluent Bit's log", "index template"} {
					if !strings.Contains(x.Detail, w) {
						t.Errorf("detail does not say where to look (%q): %s", w, x.Detail)
					}
				}
			}
			if strings.Join(codes, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("findings %v, want %v: %+v", codes, tc.want, f)
			}
		})
	}
}
