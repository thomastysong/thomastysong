//go:build windows

package winacl

import (
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// UNVERIFIED: compiled and vetted for windows/amd64 and windows/arm64, not
// executed in the build environment. The NetUserGetInfo level 1 semantics
// below are read from the Windows documentation.

// userInfo1 is USER_INFO_1 (lmaccess.h); only Priv is read.
type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

// USER_PRIV_GUEST, USER_PRIV_USER, USER_PRIV_ADMIN.
const (
	userPrivGuest = 0
	userPrivUser  = 1
	userPrivAdmin = 2
)

// AccountTrust is a classify function for Judge: it says whether the
// account sid is a member of this computer's Administrators group. Only
// accounts of the computer's own account database are answered, without
// asking a domain controller: the SID must be one relative id below the
// computer's account domain, name a user, and the answer is that user's
// privilege level in the local account database (USER_PRIV_ADMIN for a
// member of Administrators; a local account can be a member only
// directly). Domain and Microsoft Entra accounts, groups, service SIDs and
// anything the lookup cannot answer (a deleted account, a caller not
// allowed to read the account database) are Unknown.
func AccountTrust(s string) Trust {
	dom := localDomainSID()
	if dom == "" {
		return Unknown
	}
	rid, ok := strings.CutPrefix(s, dom+"-")
	if !ok || rid == "" || strings.Contains(rid, "-") {
		return Unknown
	}
	sid, err := windows.StringToSid(s)
	if err != nil {
		return Unknown
	}
	account, _, use, err := sid.LookupAccount("")
	if err != nil || use != windows.SidTypeUser || account == "" {
		return Unknown
	}
	name, err := windows.UTF16PtrFromString(account)
	if err != nil {
		return Unknown
	}
	var buf *byte
	if err := windows.NetUserGetInfo(nil, name, 1, &buf); err != nil || buf == nil {
		return Unknown
	}
	defer windows.NetApiBufferFree(buf)
	switch (*userInfo1)(unsafe.Pointer(buf)).Priv {
	case userPrivAdmin:
		return Admin
	case userPrivUser, userPrivGuest:
		return NotAdmin
	}
	return Unknown
}

// localDomainSID is the SID of this computer's own account domain, looked
// up by the computer's name (a local lookup), or "".
var localDomainSID = sync.OnceValue(func() string {
	host, err := windows.ComputerName()
	if err != nil || host == "" {
		return ""
	}
	sid, _, use, err := windows.LookupSID("", host)
	if err != nil || use != windows.SidTypeDomain {
		return ""
	}
	return sid.String()
})
