//go:build windows

package daemon

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
)

// UNVERIFIED: compiled for windows (go vet, go test -c), not run in the
// build environment.

// setDACL gives path a protected DACL from sddl, leaving the owner (the
// account running the test) alone: setting another owner needs a
// privilege the test may not hold.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

// The account running the test keeps full control so that the temporary
// directory can be removed.
func selfFull(t *testing.T) string {
	t.Helper()
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	return "(A;OICI;FA;;;" + u.User.Sid.String() + ")"
}

func TestCheckDirJudgesDataDirACL(t *testing.T) {
	data := t.TempDir()
	setDACL(t, data, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"+selfFull(t)+"(A;CI;DCLCRPCR;;;BU)")
	d := checkDir("data", data, dirData, "")
	// Reported for the Users entry, or first for the owner when the test
	// runs as a standard account.
	if !strings.HasPrefix(d.Problem, InsecurePermissions) || d.OK ||
		!(strings.Contains(d.Problem, "BU") || strings.Contains(d.Problem, "owned by")) {
		t.Errorf("Users may create files in the data directory: %+v", d)
	}
	// The other directories are reported, not judged.
	if d := checkDir("outbox", data, dirOutbox, ""); d.Problem != "" || d.ACL == "" {
		t.Errorf("outbox: %+v", d)
	}
	setDACL(t, data, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"+selfFull(t)+"(A;;0x1200a9;;;BU)")
	if d := checkDir("data", data, dirData, ""); strings.HasPrefix(d.Problem, InsecurePermissions) {
		// The owner is the account running the test: an administrator
		// passes, a standard account is reported, anything else is
		// "not confirmed".
		if tok := windows.GetCurrentProcessToken(); tok.IsElevated() {
			t.Errorf("installer layout, owned by an elevated test account: %+v", d)
		}
	}
}

func TestWindowsConfigStatuses(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default(dir)
	if got := windowsConfigStatuses(cfg, dir); len(got) != 0 {
		t.Errorf("nothing to judge, got %+v", got)
	}
	yaml := filepath.Join(dir, "hawkbell.yaml")
	if err := os.WriteFile(yaml, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	setDACL(t, yaml, "D:P(A;;FA;;;SY)(A;;FA;;;BA)"+selfFull(t)+"(A;;FW;;;WD)")
	got := windowsConfigStatuses(cfg, dir)
	if len(got) != 1 || got[0].Name != "hawkbell.yaml" || !strings.HasPrefix(got[0].Problem, InsecurePermissions) {
		t.Errorf("hawkbell.yaml writable by Everyone: %+v", got)
	}
	// A configuration directory apart from the data directory is judged
	// as a directory of its own.
	cfg = config.Default(t.TempDir())
	if got := windowsConfigStatuses(cfg, dir); len(got) != 2 || got[0].Name != "config" {
		t.Errorf("separate configuration directory: %+v", got)
	}
}
