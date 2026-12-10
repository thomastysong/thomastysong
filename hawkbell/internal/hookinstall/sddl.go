package hookinstall

import "github.com/thomastysong/thomastysong/hawkbell/internal/platform/winacl"

// The Windows permission check works on the SDDL text of a security
// descriptor so that the rules can be tested on any OS; only fetching the
// descriptor needs Windows. The rules live in internal/platform/winacl,
// which the daemon's status (`hawkbell doctor`) shares.

// sddlProblem explains why a descriptor lets a non-admin change the object,
// or returns "". Every SID outside SYSTEM, Administrators,
// TrustedInstaller, domain and enterprise admins counts as a non-admin:
// this package makes Administrators the owner of what it manages
// (hardenIn), so it needs no account lookup. Anything it cannot parse is
// reported as a problem: an unreadable ACL must not pass as a safe one.
func sddlProblem(sddl string) string { return winacl.Problem(sddl) }
