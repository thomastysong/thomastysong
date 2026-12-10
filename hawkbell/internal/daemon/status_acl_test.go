package daemon

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform/winacl"
)

// judgeACL is what the daemon's status reports on Windows for the data
// directory, hawkbell.yaml and the kill switch (dirstat_windows.go); the
// descriptors here are SDDL text, so the judgement runs on every OS.
func TestJudgeACL(t *testing.T) {
	const (
		user  = "S-1-5-21-11-22-33-1001"
		admin = "S-1-5-21-11-22-33-1002"
		entra = "S-1-12-1-111-222-333-444"
	)
	classify := func(sid string) winacl.Trust {
		switch sid {
		case user:
			return winacl.NotAdmin
		case admin:
			return winacl.Admin
		}
		return winacl.Unknown
	}
	for _, tc := range []struct {
		name, sddl string
		prefix     string // "" when nothing is wrong
		detail     string
	}{
		{"owned by Users", "O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", InsecurePermissions, "owned by BU"},
		{"owned by a standard account", "O:" + user + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)", InsecurePermissions, "owned by " + user},
		{"users modify", "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)", InsecurePermissions, "write access to BU"},
		{"left with ProgramData's entries", "O:SYD:AI(A;OICIIOID;GA;;;CO)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)", InsecurePermissions, "write access to BU"},
		{"authenticated users", "O:BAD:P(A;;FA;;;SY)(A;;FW;;;AU)", InsecurePermissions, "write access to AU"},
		{"everyone", "O:BAD:P(A;;FA;;;SY)(A;;GA;;;WD)", InsecurePermissions, "write access to WD"},
		{"null DACL", "O:SYD:NO_ACCESS_CONTROL", InsecurePermissions, "NULL DACL"},
		{"unparseable", "O:BAD:(A;;FA;;;SY", InsecurePermissions, "cannot be parsed"},
		{"owner not confirmed", "O:" + entra + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", notConfirmed, "owned by " + entra},
		{"unreadable", "", notConfirmed, "cannot be read"},
		{"installer layout", "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)", "", ""},
		{"daemon-created, owned by SYSTEM", "O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)", "", ""},
		{"owned by an administrator account", "O:" + admin + "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "", ""},
		{"owned by the built-in Administrator", "O:LAD:PAI(A;ID;FA;;;SY)(A;ID;FA;;;BA)", "", ""},
		{"configuration readable by Users", "O:BAD:AI(A;;0x120089;;;BU)(A;ID;FA;;;SY)(A;ID;FA;;;BA)", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := DirStatus{Name: "data", Path: `C:\ProgramData\hawkbell`, Exists: true}
			judgeACL(&d, tc.sddl, "RISK", classify)
			if d.ACL != tc.sddl {
				t.Errorf("ACL = %q", d.ACL)
			}
			if tc.prefix == "" {
				if d.Problem != "" {
					t.Errorf("Problem = %q, want none", d.Problem)
				}
				return
			}
			if !strings.HasPrefix(d.Problem, tc.prefix+": ") || !strings.Contains(d.Problem, tc.detail) {
				t.Errorf("Problem = %q, want %q ... %q", d.Problem, tc.prefix, tc.detail)
			}
			if (tc.prefix == InsecurePermissions) != strings.HasSuffix(d.Problem, "; RISK") {
				t.Errorf("Problem = %q: the consequence belongs to insecure entries only", d.Problem)
			}
		})
	}
}

// The configuration files a platform judges join the directory table and
// the daemon's problem list, as the directories do.
func TestStatusConfigFiles(t *testing.T) {
	cfg := config.Default(filepath.Join(t.TempDir(), "data"))
	var gotDir string
	env := statusEnv{
		now: time.Now(), disabled: func() bool { return true },
		killPath: filepath.Join("cfgdir", "disabled"),
		host:     func() HostStatus { return HostStatus{ID: "h", Source: "config"} },
		configFiles: func(c *config.Config, dir string) []DirStatus {
			gotDir = dir
			d := DirStatus{Name: "kill switch", Path: filepath.Join(dir, "disabled"), Exists: true}
			judgeACL(&d, "O:S-1-5-21-11-22-33-1001D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)", "RISK",
				func(string) winacl.Trust { return winacl.NotAdmin })
			return []DirStatus{d}
		},
	}
	s, err := status(cfg, env)
	if err != nil {
		t.Fatal(err)
	}
	if gotDir != "cfgdir" {
		t.Errorf("configuration directory %q", gotDir)
	}
	last := s.Dirs[len(s.Dirs)-1]
	if last.Name != "kill switch" || !strings.HasPrefix(last.Problem, InsecurePermissions) {
		t.Errorf("dirs end with %+v", last)
	}
	joined := strings.Join(s.Problems, "\n")
	if !strings.Contains(joined, "kill switch "+filepath.Join("cfgdir", "disabled")+": "+InsecurePermissions+": is owned by S-1-5-21-11-22-33-1001") {
		t.Errorf("problems:\n%s", joined)
	}
	// Without a kill switch path there is no configuration directory to
	// judge.
	env.killPath, gotDir = "", "unset"
	if _, err := status(cfg, env); err != nil || gotDir != "unset" {
		t.Errorf("judged %q without a configuration directory (%v)", gotDir, err)
	}
}
