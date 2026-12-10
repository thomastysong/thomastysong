//go:build windows

package daemon

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/hookcmd"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform/winacl"
)

// UNVERIFIED: compiled and vetted only. The judgement (judgeACL,
// internal/platform/winacl) is unit-tested on SDDL text; reading the
// descriptors and looking accounts up have not run on Windows.

// What an account other than SYSTEM and Administrators could do with
// write access to, or ownership of, each object judged here.
const (
	adminOnly  = "owner SYSTEM or Administrators; write access for SYSTEM and Administrators only"
	dataRisk   = "an account that can write here can plant what the daemon and the hooks read (in the default layout it is also the configuration directory: the kill switch and hawkbell.yaml)"
	configRisk = "an account that can write here can create the kill switch (hooks exit, collectors idle) or replace hawkbell.yaml"
	yamlRisk   = "an account that can change hawkbell.yaml can switch collection sources off, exclude any session or switch guard mode off"
	killRisk   = "an account that is not an administrator controls the kill switch that stops all collection"
)

func init() { configFileStatuses = windowsConfigStatuses }

// checkDir reports a directory's security descriptor; a reparse point is
// refused outright. The data directory is judged (judgeACL): it is also
// the configuration directory the hook reads, the daemon leaves its access
// list to the installer, and the installers check its owner only while
// they run. The other directories get the daemon's own protected access
// list at every privileged start (secureDir) and are reported, not judged.
func checkDir(name, path string, kind dirKind, ownerUID string) DirStatus {
	d := DirStatus{Name: name, Path: path, Want: "SYSTEM and Administrators full control"}
	switch kind {
	case dirBundle:
		d.Want += "; Users read"
	case dirUserSpool:
		d.Want += "; " + ownerUID + " modify"
	}
	fi, err := os.Lstat(path)
	if err != nil {
		d.Problem = "missing (the daemon creates it at start)"
		return d
	}
	d.Exists = true
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		d.Problem = "is a reparse point; the daemon refuses it"
		return d
	}
	if !fi.IsDir() {
		d.Problem = "is not a directory"
		return d
	}
	d.ACL = sddlOf(path)
	if kind == dirData {
		d.Want = adminOnly + "; Users read"
		judgeACL(&d, d.ACL, dataRisk, winacl.AccountTrust)
	}
	d.OK = d.Problem == ""
	return d
}

// windowsConfigStatuses judges what the hook and the daemon read from the
// system configuration directory: hawkbell.yaml, the kill switch, and the
// directory itself when data_dir is elsewhere (otherwise checkDir judged
// it as the data directory). A file that does not exist is not listed: no
// configuration means built-in defaults, no kill switch means collection
// runs, and who may create either is the directory's access list.
func windowsConfigStatuses(cfg *config.Config, configDir string) []DirStatus {
	var out []DirStatus
	judge := func(name, path, want, risk string) {
		if _, err := os.Lstat(path); err != nil {
			return
		}
		d := DirStatus{Name: name, Path: path, Exists: true, Want: want}
		judgeACL(&d, sddlOf(path), risk, winacl.AccountTrust)
		d.OK = d.Problem == ""
		out = append(out, d)
	}
	if !strings.EqualFold(filepath.Clean(cfg.DataDir), filepath.Clean(configDir)) {
		judge("config", configDir, adminOnly+"; Users read", configRisk)
	}
	judge(hookcmd.ConfigFileName, filepath.Join(configDir, hookcmd.ConfigFileName), adminOnly+"; Users read", yamlRisk)
	judge("kill switch", filepath.Join(configDir, platform.KillSwitchName), adminOnly, killRisk)
	return out
}

func checkStateFile(path string) DirStatus {
	d := DirStatus{Name: "state.db", Path: path}
	fi, err := os.Lstat(path)
	if err != nil {
		d.Problem = "missing (the daemon creates it at start)"
		return d
	}
	d.Exists = true
	if !fi.Mode().IsRegular() {
		d.Problem = "is not a regular file"
		return d
	}
	d.ACL = sddlOf(path)
	d.OK = true
	return d
}

func sddlOf(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ""
	}
	return sd.String()
}
