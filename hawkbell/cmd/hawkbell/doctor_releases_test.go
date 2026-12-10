package main

import (
	"strings"
	"testing"
)

// doctor judges a Claude Code hook file against the release installed in
// the home it audits: it looks the release up instead of reporting that
// nobody did.
func TestDoctorLooksUpInstalledRelease(t *testing.T) {
	cfg, _ := testConfig(t, "")
	home := t.TempDir()
	ta := newTestApp(t)
	ta.mustRun(t, exitOK, "hooks", "install", "--scope", "user", "--home", home, "--agents", "claude-code", "--binary", "/usr/bin/hawkbell")
	ta.run("doctor", "--config", cfg, "--home", home, "--json")
	var r doctorReport
	decodeJSON(t, ta.out.String(), &r)
	found := false
	for _, h := range r.Hooks {
		if h.Agent != "claude-code" {
			continue
		}
		found = true
		if strings.Contains(h.Detail, "was not looked up") {
			t.Errorf("%s %s: %s", h.Agent, h.Scope, h.Detail)
		}
	}
	if !found {
		t.Fatalf("no claude-code hook state in the report: %+v", r.Hooks)
	}
	if c := checkOf(&r, "hooks"); strings.Contains(c.Detail, "was not looked up") {
		t.Errorf("hooks check: %+v", c)
	}
}
