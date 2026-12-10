// Package winacl judges a Windows security descriptor from its SDDL text:
// can anyone other than SYSTEM and Administrators change the object it
// protects? Working on the text keeps the rules testable on any OS; only
// reading a descriptor, and looking an account up (AccountTrust), needs
// Windows.
package winacl

import (
	"strconv"
	"strings"
)

// adminSIDs may own, and hold write access to, an object only
// administrators should change: SYSTEM, the Administrators group,
// TrustedInstaller, domain and enterprise admins.
var adminSIDs = map[string]bool{
	"SY": true, "S-1-5-18": true,
	"BA": true, "S-1-5-32-544": true,
	"DA": true, "EA": true,
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true,
}

// writeMask is every access right that lets its holder change a file, a
// directory's contents or the descriptor itself: FILE_WRITE_DATA (add
// file), FILE_APPEND_DATA (add sub-directory), FILE_WRITE_EA,
// FILE_DELETE_CHILD, FILE_WRITE_ATTRIBUTES, DELETE, WRITE_DAC, WRITE_OWNER,
// GENERIC_WRITE and GENERIC_ALL.
const writeMask = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x10000 | 0x40000 | 0x80000 | 0x40000000 | 0x10000000

// sddlRights are the two-letter access mnemonics SDDL uses for files.
var sddlRights = map[string]uint32{
	"GA": 0x10000000, "GR": 0x80000000, "GW": 0x40000000, "GX": 0x20000000,
	"RC": 0x20000, "SD": 0x10000, "WD": 0x40000, "WO": 0x80000,
	"FA": 0x1f01ff, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200a0,
	"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80, "CR": 0x100,
}

// Trust says whether only an administrator can stand behind a SID.
type Trust int

const (
	// NotAdmin: an account that is not an administrator can hold it.
	NotAdmin Trust = iota
	// Admin: only the system or an administrator holds it.
	Admin
	// Unknown: which of the two could not be established.
	Unknown
)

// Result is the judgement of one descriptor.
type Result struct {
	// Problem says how an account that is not an administrator can change
	// the object, or is "".
	Problem string
	// Unsure names an owner or writer that could not be confirmed as an
	// administrator. It is set only when Problem is "".
	Unsure string
}

// Problem explains why a descriptor lets a non-admin change the object,
// or returns "". Every SID outside the fixed administrator set counts as a
// non-admin: the strict reading, for objects whose owner hawkbell sets to
// Administrators itself. Anything it cannot parse is reported as a
// problem: an unreadable ACL must not pass as a safe one.
func Problem(sddl string) string { return Judge(sddl, nil).Problem }

// Judge is Problem for objects whose owner hawkbell does not set. classify
// settles the SIDs the text cannot: accounts and groups of a machine or
// domain, Microsoft Entra accounts and service SIDs (accountSID). The
// built-in Administrator account counts as an administrator, and every
// other SID outside the administrator set (Users, Authenticated Users,
// Everyone, Guests, the creator SIDs, ...) as a non-admin, whatever
// classify says. A nil classify is Problem.
func Judge(sddl string, classify func(sid string) Trust) Result {
	owner, dacl, ok := splitSDDL(sddl)
	if !ok {
		return Result{Problem: "has a security descriptor that cannot be parsed"}
	}
	unsure := ""
	if owner != "" {
		switch trustOf(owner, classify) {
		case NotAdmin:
			return Result{Problem: "is owned by " + owner + ", not by Administrators or SYSTEM"}
		case Unknown:
			unsure = "is owned by " + owner + ", which could not be confirmed as an administrator"
		}
	}
	if dacl == "" {
		return Result{Problem: "has no DACL (everyone has full control)"}
	}
	aces, null, ok := parseDACL(dacl)
	switch {
	case !ok:
		return Result{Problem: "has a DACL that cannot be parsed"}
	case null:
		return Result{Problem: "has a NULL DACL (everyone has full control)"}
	}
	for _, ace := range aces {
		f := strings.Split(ace, ";")
		if len(f) < 6 {
			return Result{Problem: "has an access control entry that cannot be parsed"}
		}
		typ, flags, rights, sid := f[0], f[1], f[2], f[5]
		if typ != "A" && typ != "OA" && typ != "XA" && typ != "ZA" {
			continue // deny, audit and label entries grant nothing
		}
		if adminSIDs[sid] {
			continue
		}
		// An inherit-only entry does not apply to this object. CREATOR
		// OWNER entries are of this kind; the children they would apply to
		// are checked on their own.
		if strings.Contains(flags, "IO") {
			continue
		}
		mask, ok := sddlMask(rights)
		if !ok {
			return Result{Problem: "has an access control entry that cannot be parsed"}
		}
		if mask&writeMask == 0 {
			continue
		}
		switch trustOf(sid, classify) {
		case NotAdmin:
			return Result{Problem: "grants write access to " + sid}
		case Unknown:
			if unsure == "" {
				unsure = "grants write access to " + sid + ", which could not be confirmed as an administrator"
			}
		}
	}
	return Result{Unsure: unsure}
}

func trustOf(sid string, classify func(string) Trust) Trust {
	switch {
	case adminSIDs[sid]:
		return Admin
	case classify == nil:
		return NotAdmin
	case BuiltinAdministrator(sid):
		return Admin
	case accountSID(sid):
		return classify(sid)
	}
	return NotAdmin
}

// accountSID reports a SID whose holder the text alone cannot place: an
// account or group of a machine or domain (S-1-5-21), of Microsoft Entra
// ID (S-1-12-1) or a service (S-1-5-80). Group and well-known SIDs such as
// Users or Everyone are never administrators whatever their name says.
func accountSID(sid string) bool {
	for _, p := range []string{"S-1-5-21-", "S-1-12-1-", "S-1-5-80-"} {
		if strings.HasPrefix(sid, p) {
			return true
		}
	}
	return false
}

// BuiltinAdministrator reports whether sid is the built-in Administrator
// account (relative id 500): of this machine (SDDL "LA"), which cannot be
// removed from Administrators, or of a domain, which administers every
// machine joined to it.
func BuiltinAdministrator(sid string) bool {
	if sid == "LA" {
		return true
	}
	rest, ok := strings.CutPrefix(sid, "S-1-5-21-")
	if !ok {
		return false
	}
	parts := strings.Split(rest, "-")
	if len(parts) != 4 || parts[3] != "500" {
		return false
	}
	for _, p := range parts[:3] {
		if _, err := strconv.ParseUint(p, 10, 32); err != nil {
			return false
		}
	}
	return true
}

// splitSDDL extracts the owner SID and the DACL body.
func splitSDDL(s string) (owner, dacl string, ok bool) {
	if len(s) > 64<<10 {
		return "", "", false
	}
	idx := func(tag string) int {
		// Section tags are "O:", "G:", "D:" and "S:" outside parentheses.
		depth := 0
		for i := 0; i+1 < len(s); i++ {
			switch s[i] {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth == 0 && s[i] == tag[0] && s[i+1] == ':' && (i == 0 || s[i-1] != '-') {
				return i
			}
		}
		return -1
	}
	end := func(from int) int {
		best := len(s)
		for _, tag := range []string{"O", "G", "D", "S"} {
			if j := idx(tag); j > from && j < best {
				best = j
			}
		}
		return best
	}
	if i := idx("O"); i >= 0 {
		owner = s[i+2 : end(i)]
	}
	i := idx("D")
	if i < 0 {
		return owner, "", true
	}
	dacl = s[i+2 : end(i)]
	if dacl == "" {
		// "D:" with neither flags nor entries is an empty DACL: nobody but
		// the owner has access, which is safe. (A missing "D:" section is
		// reported by the caller as no DACL at all.)
		return owner, "()", true
	}
	return owner, dacl, true
}

// parseDACL splits the body of a "D:" section into its flags and access
// control entries. The flags may only be P, AI, AR and NO_ACCESS_CONTROL;
// null reports NO_ACCESS_CONTROL, the NULL DACL that grants everyone full
// control. Anything else (unknown flags, text between entries, an
// unterminated entry) is not ok: an ACL that cannot be read must not pass
// as a safe one.
func parseDACL(dacl string) (aces []string, null, ok bool) {
	i := strings.IndexByte(dacl, '(')
	flags := dacl
	if i >= 0 {
		flags = dacl[:i]
	}
	for flags != "" {
		switch {
		case strings.HasPrefix(flags, "NO_ACCESS_CONTROL"):
			null = true
			flags = flags[len("NO_ACCESS_CONTROL"):]
		case strings.HasPrefix(flags, "AI"), strings.HasPrefix(flags, "AR"):
			flags = flags[2:]
		case strings.HasPrefix(flags, "P"):
			flags = flags[1:]
		default:
			return nil, false, false
		}
	}
	if i < 0 {
		return nil, null, true
	}
	rest := dacl[i:]
	for rest != "" {
		if rest[0] != '(' {
			return nil, false, false
		}
		j := strings.IndexByte(rest, ')')
		if j < 0 {
			return nil, false, false
		}
		if body := rest[1:j]; body != "" {
			aces = append(aces, body)
		}
		rest = rest[j+1:]
	}
	return aces, null, true
}

func sddlMask(rights string) (uint32, bool) {
	if strings.HasPrefix(rights, "0x") || strings.HasPrefix(rights, "0X") {
		v, err := strconv.ParseUint(rights[2:], 16, 32)
		return uint32(v), err == nil
	}
	if len(rights)%2 != 0 {
		return 0, false
	}
	var mask uint32
	for i := 0; i < len(rights); i += 2 {
		bits, ok := sddlRights[rights[i:i+2]]
		if !ok {
			return 0, false
		}
		mask |= bits
	}
	return mask, true
}
