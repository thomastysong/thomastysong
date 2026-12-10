package main

import (
	"bytes"
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/discovery"
)

// overwriteTable fills the b-tree root pages of table in the database file
// with 0xff, as a disk fault leaves them; the health row stays readable.
func overwriteTable(t *testing.T, path, table string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	var size int64
	if err := db.QueryRow("PRAGMA page_size").Scan(&size); err != nil {
		t.Fatal(err)
	}
	var root int64
	if err := db.QueryRow("SELECT rootpage FROM sqlite_master WHERE name = ?", table).Scan(&root); err != nil {
		t.Fatal(err)
	}
	db.Close()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(bytes.Repeat([]byte{0xff}, int(size)), (root-1)*size); err != nil {
		t.Fatal(err)
	}
}

// doctor fails the heartbeat check on a state database SQLite finds
// damaged, although its health row still holds a heartbeat, and warns
// about a damaged copy the daemon moved aside.
func TestDoctorStateDatabaseDamage(t *testing.T) {
	cfgPath, data := testConfig(t, "")
	ta := newTestApp(t)
	ta.mustRun(t, exitOK, "scan", "--config", cfgPath, "--host-root", fakeHostRoot(t), "--projects=false", "--state")
	db := filepath.Join(data, "state.db")
	doctor := func() (int, *doctorReport) {
		code := ta.run("doctor", "--config", cfgPath, "--json")
		var r doctorReport
		decodeJSON(t, ta.out.String(), &r)
		return code, &r
	}

	_, r := doctor()
	if c := checkOf(r, "heartbeat"); c.Status != "ok" {
		t.Fatalf("healthy database: heartbeat check %+v", c)
	}
	if c := checkOf(r, "state_db"); c.ID != "" {
		t.Errorf("healthy database: %+v", c)
	}

	saved, err := os.ReadFile(db)
	if err != nil {
		t.Fatal(err)
	}
	overwriteTable(t, db, "detections")
	code, r := doctor()
	if c := checkOf(r, "heartbeat"); c.Status != "fail" || !strings.Contains(c.Summary, "damaged") || !strings.Contains(c.Detail, "moves it aside") {
		t.Errorf("damaged database: heartbeat check %+v", c)
	}
	if code != exitCheck {
		t.Errorf("damaged database: exit %d, want %d", code, exitCheck)
	}

	// The daemon moved it aside and made a new one.
	if err := os.Rename(db, db+".damaged"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(db, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	_, r = doctor()
	if c := checkOf(r, "heartbeat"); c.Status != "ok" {
		t.Errorf("new database: heartbeat check %+v", c)
	}
	if c := checkOf(r, "state_db"); c.Status != "warn" || !strings.Contains(c.Detail, "state.db.damaged") {
		t.Errorf("moved-aside copy: state_db check %+v", c)
	}
}

// doctor searches the caller's PATH for agent releases when it audits the
// caller's own home, as hooks install and status do, and only then.
func TestDoctorSearchesCallerPathForOwnHome(t *testing.T) {
	saved := installationsOf
	t.Cleanup(func() { installationsOf = saved })
	var got [][]string
	installationsOf = func(_ context.Context, o discovery.Options, id string) ([]discovery.Installation, string, error) {
		if id == "claude-code" {
			got = append(got, o.SearchPath)
		}
		return nil, "", nil
	}
	_, data := testConfig(t, "")
	cfg := config.Default(data)
	ta := newTestApp(t)
	home := t.TempDir()
	ta.env["HOME"] = home
	ta.env["PATH"] = "/opt/a/bin" + string(filepath.ListSeparator) + "/usr/bin"

	got = nil
	ta.app.doctorHooks(&doctorReport{}, cfg, "")
	if want := []string{"/opt/a/bin", "/usr/bin"}; len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("the caller's own home: searched PATH %v, want %v", got, want)
	}
	got = nil
	ta.app.doctorHooks(&doctorReport{}, cfg, home)
	if len(got) != 1 || got[0] != nil {
		t.Errorf("--home: searched PATH %v, want none", got)
	}
}
