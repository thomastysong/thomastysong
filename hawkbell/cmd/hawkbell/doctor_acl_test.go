package main

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/daemon"
)

// On Windows the daemon's snapshot judges the owner and access list of the
// data directory, hawkbell.yaml and the kill switch. An entry a standard
// user can change must fail the dirs check (exit 4), whatever doctor knows
// about POSIX modes; an owner that could not be confirmed as an
// administrator only warns.
func TestJudgeDirWindowsACL(t *testing.T) {
	const pd = `C:\ProgramData\hawkbell`
	for _, tc := range []struct {
		name string
		d    daemon.DirStatus
		want string
	}{
		{"owned by a standard user", daemon.DirStatus{Name: "data", Path: pd, Exists: true,
			ACL:     "O:S-1-5-21-1-2-3-1001D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
			Problem: "insecure_permissions: is owned by S-1-5-21-1-2-3-1001, not by Administrators or SYSTEM"}, "fail"},
		{"users may create files", daemon.DirStatus{Name: "data", Path: pd, Exists: true,
			ACL:     "O:SYD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;CIID;DCLCRPCR;;;BU)",
			Problem: "insecure_permissions: grants write access to BU"}, "fail"},
		{"kill switch owned by a user", daemon.DirStatus{Name: "kill switch", Path: pd + `\disabled`, Exists: true,
			Problem: "insecure_permissions: is owned by S-1-5-21-1-2-3-1001, not by Administrators or SYSTEM"}, "fail"},
		{"hawkbell.yaml writable by everyone", daemon.DirStatus{Name: "hawkbell.yaml", Path: pd + `\hawkbell.yaml`, Exists: true,
			Problem: "insecure_permissions: grants write access to WD"}, "fail"},
		{"owner not confirmed", daemon.DirStatus{Name: "data", Path: pd, Exists: true,
			Problem: "not confirmed as administrator-only: is owned by S-1-12-1-5-6-7-8, whose membership in Administrators could not be looked up"}, "warn"},
		{"descriptor unreadable", daemon.DirStatus{Name: "kill switch", Path: pd + `\disabled`, Exists: true,
			Problem: "not confirmed as administrator-only: its owner and access list cannot be read by this account (run doctor as an administrator)"}, "warn"},
		{"reparse point", daemon.DirStatus{Name: "outbox", Path: pd + `\outbox`, Exists: true,
			Problem: "is a reparse point; the daemon refuses it"}, "fail"},
		{"administrators only", daemon.DirStatus{Name: "data", Path: pd, Exists: true, OK: true,
			ACL: "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)"}, "ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, why := judgeDir(tc.d)
			if got != tc.want {
				t.Fatalf("judgeDir = %q (%s), want %q", got, why, tc.want)
			}
			if got != "ok" && !strings.Contains(why, tc.d.Problem) {
				t.Errorf("detail %q drops the daemon's problem %q", why, tc.d.Problem)
			}
		})
	}
}
