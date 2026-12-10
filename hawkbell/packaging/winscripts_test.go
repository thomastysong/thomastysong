package packaging

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// The Windows install and uninstall scripts, run here under PowerShell 7
// with stand-ins for what only Windows has (packaging/windows/testdata:
// the service manager, CIM, Start-Process, the administrator check, file
// ownership, and the rule that a running image or an open file can be
// renamed but not overwritten or deleted). The tests need pwsh: the
// environment variable HAWKBELL_TEST_PWSH names it, otherwise it is looked
// up on PATH; without it they are skipped. They never run on Windows, where
// icacls.exe and sc.exe would be the real ones. None of this has run on
// Windows: the Windows behaviour the stand-ins model is the scripts' own
// premise.

const (
	psFleetInstall   = "deploy/fleet/scripts/install-hawkbell.ps1"
	psFleetUninstall = "deploy/fleet/scripts/uninstall-hawkbell.ps1"
	psRegister       = "deploy/fleet/scripts/register-extension.ps1"
	psService        = "packaging/windows/install-service.ps1"
)

var psAmd64Build = regexp.MustCompile(`(?m)^  'amd64' = @\{ Url = '[^']*'; Sha256 = '[^']*' \}$`)

type winHost struct {
	t                  *testing.T
	pwsh, repo, root   string
	pf, dir, exe, ext  string
	data, config, load string
	n                  int
}

func needPwsh(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-ins would leave the real icacls.exe and sc.exe in reach")
	}
	if p := os.Getenv("HAWKBELL_TEST_PWSH"); p != "" {
		return p
	}
	p, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("no pwsh (set HAWKBELL_TEST_PWSH to run the PowerShell script tests)")
	}
	return p
}

// newWinHost returns an emulated Windows host with osquery's service
// running and nothing of hawkbell installed.
func newWinHost(t *testing.T) *winHost {
	t.Helper()
	pwsh := needPwsh(t)
	repo := root(t)
	r := t.TempDir()
	h := &winHost{t: t, pwsh: pwsh, repo: repo, root: r, pf: filepath.Join(r, "Program Files")}
	h.dir = filepath.Join(h.pf, "hawkbell")
	h.exe = filepath.Join(h.dir, "hawkbell.exe")
	h.ext = filepath.Join(h.dir, "hawkbell.ext.exe")
	h.data = filepath.Join(r, "ProgramData", "hawkbell")
	h.config = filepath.Join(h.data, "hawkbell.yaml")
	h.load = filepath.Join(h.pf, "osquery", "extensions.load")
	for _, d := range []string{h.pf, filepath.Join(r, "ProgramData"), "Temp", "home/.config/powershell", "bin", "src", "steps", "svc/osqueryd"} {
		if !filepath.IsAbs(d) {
			d = filepath.Join(r, d)
		}
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	td := filepath.Join(repo, "packaging", "windows", "testdata")
	h.write("home/.config/powershell/profile.ps1", ". '"+strings.ReplaceAll(filepath.Join(td, "emu.ps1"), "'", "''")+"'\n", 0o644)
	native, err := os.ReadFile(filepath.Join(td, "native.sh"))
	if err != nil {
		t.Fatal(err)
	}
	h.write("bin/icacls.exe", string(native), 0o755)
	h.write("bin/sc.exe", string(native), 0o755)
	for _, v := range []string{"v1", "v2", "v3"} {
		h.write("src/hawkbell-"+v+".exe", fakeHawkbell(v), 0o755)
	}
	h.write("svc/osqueryd/status", "Running", 0o644)
	h.write("svc/osqueryd/path", "osqueryd.exe", 0o644)
	for _, f := range []string{"calls.log", "locks", "pending"} {
		h.write(f, "", 0o644)
	}
	return h
}

// fakeHawkbell is hawkbell.exe as the scripts use it: export config writes
// a file, the hooks subcommands succeed.
func fakeHawkbell(v string) string {
	return "#!/bin/sh\n# hawkbell " + v + "\n" +
		`echo "hawkbell.exe $*" >>"$EMU_ROOT/calls.log"` + "\n" +
		`case "$1 $2" in 'export config') printf '# default configuration\n' >"$4" ;; esac` + "\nexit 0\n"
}

func (h *winHost) write(rel, content string, mode os.FileMode) {
	h.t.Helper()
	p := rel
	if !filepath.IsAbs(p) {
		p = filepath.Join(h.root, rel)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		h.t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		h.t.Fatal(err)
	}
}

func (h *winHost) src(v string) string { return filepath.Join(h.root, "src", "hawkbell-"+v+".exe") }

func (h *winHost) sha(v string) string {
	s := sha256.Sum256([]byte(fakeHawkbell(v)))
	return hex.EncodeToString(s[:])
}

func (h *winHost) script(rel string) string { return filepath.Join(h.repo, filepath.FromSlash(rel)) }

// fleetScript is install-hawkbell.ps1 with the amd64 build filled in, the
// edit the README asks of an administrator.
func (h *winHost) fleetScript(url, sha string) string {
	h.t.Helper()
	src := read(h.t, psFleetInstall)
	if n := len(psAmd64Build.FindAllString(src, -1)); n != 1 {
		h.t.Fatalf("install-hawkbell.ps1: %d amd64 build lines", n)
	}
	src = psAmd64Build.ReplaceAllLiteralString(src, "  'amd64' = @{ Url = '"+url+"'; Sha256 = '"+sha+"' }")
	h.n++
	p := filepath.Join(h.root, "steps", fmt.Sprintf("install-hawkbell-%02d.ps1", h.n))
	h.write(p, src, 0o644)
	return p
}

// install runs the Fleet install script for release v from HAWKBELL_SRC.
func (h *winHost) install(v string, env ...string) (int, string) {
	return h.run(h.fleetScript("https://downloads.example.com/hawkbell.exe", h.sha(v)), nil, append([]string{"HAWKBELL_SRC=" + h.src(v)}, env...)...)
}

// service runs install-service.ps1 for release v.
func (h *winHost) service(v string, env ...string) (int, string) {
	return h.run(h.script(psService), []string{"-Binary", h.src(v), "-Sha256", h.sha(v)}, env...)
}

func (h *winHost) env(extra ...string) []string {
	return append([]string{
		"EMU_ROOT=" + h.root, "EMU_NOSLEEP=1", "ProgramFiles=" + h.pf, "ProgramData=" + filepath.Join(h.root, "ProgramData"),
		"TMPDIR=" + filepath.Join(h.root, "Temp"), "HOME=" + filepath.Join(h.root, "home"),
		"XDG_CONFIG_HOME=" + filepath.Join(h.root, "home/.config"), "XDG_CACHE_HOME=" + filepath.Join(h.root, "home/.cache"),
		"XDG_DATA_HOME=" + filepath.Join(h.root, "home/.local/share"), "PATH=" + filepath.Join(h.root, "bin") + ":/usr/bin:/bin",
		"PROCESSOR_ARCHITECTURE=AMD64", "POWERSHELL_TELEMETRY_OPTOUT=1", "POWERSHELL_UPDATECHECK=Off",
		"DOTNET_CLI_TELEMETRY_OPTOUT=1", "NO_COLOR=1", "TERM=dumb",
	}, extra...)
}

var ansi = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]")

// run starts one script as its own pwsh -File process, as Fleet's orbit
// does, and returns its exit code and output.
func (h *winHost) run(script string, args []string, env ...string) (int, string) {
	h.t.Helper()
	cmd := exec.Command(h.pwsh, append([]string{"-NoLogo", "-NonInteractive", "-File", script}, args...)...)
	cmd.Env = h.env(env...)
	cmd.Dir = h.root
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		h.t.Fatalf("pwsh: %v\n%s", err, out)
	}
	return cmd.ProcessState.ExitCode(), ansi.ReplaceAllString(string(out), "")
}

// detached runs the command lines the scripts handed to Start-Process (the
// delayed osquery restart), as powershell.exe -NoProfile -Command would.
func (h *winHost) detached() {
	h.t.Helper()
	lines := strings.Split(strings.TrimSpace(h.file("pending")), "\n")
	h.write("pending", "", 0o644)
	for _, l := range lines {
		if l == "" {
			continue
		}
		code, ok := strings.CutPrefix(l, "powershell.exe -NoProfile -Command ")
		if !ok {
			h.t.Fatalf("unexpected detached command line %q", l)
		}
		cmd := exec.Command(h.pwsh, "-NoLogo", "-NonInteractive", "-Command", code)
		cmd.Env = h.env()
		cmd.Dir = h.root
		if out, err := cmd.CombinedOutput(); err != nil {
			h.t.Fatalf("detached %q: %v\n%s", code, err, out)
		}
	}
}

func (h *winHost) file(rel string) string {
	p := rel
	if !filepath.IsAbs(p) {
		p = filepath.Join(h.root, rel)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

func (h *winHost) exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// version returns which fake release a file is, "" when it is missing.
func (h *winHost) version(p string) string {
	if m := regexp.MustCompile(`(?m)^# hawkbell (v\d)$`).FindStringSubmatch(h.file(p)); m != nil {
		return m[1]
	}
	return ""
}

func (h *winHost) status(name string) string { return h.file("svc/" + name + "/status") }

func (h *winHost) lock(kind, p string) {
	h.write("locks", h.file("locks")+kind+":"+p+"\n", 0o644)
}

// unlock ends what holds p; unlockKind ends every holder of that kind.
func (h *winHost) unlock(p string) {
	h.keepLocks(func(l string) bool { return !strings.HasSuffix(l, ":"+p) })
}

func (h *winHost) unlockKind(kind string) {
	h.keepLocks(func(l string) bool { return !strings.HasPrefix(l, kind+":") })
}

func (h *winHost) keepLocks(keep func(string) bool) {
	var out []string
	for _, l := range strings.Split(h.file("locks"), "\n") {
		if l != "" && keep(l) {
			out = append(out, l+"\n")
		}
	}
	h.write("locks", strings.Join(out, ""), 0o644)
}

// mark returns how many calls are logged, for callsSince.
func (h *winHost) mark() int { return strings.Count(h.file("calls.log"), "\n") }

func (h *winHost) callsSince(n int) []string {
	all := strings.Split(strings.TrimRight(h.file("calls.log"), "\n"), "\n")
	if n > len(all) {
		return nil
	}
	return all[n:]
}

func hasCall(calls []string, prefix string) bool {
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

// installer is one of the two scripts that install or update the service.
type installer struct {
	name string
	run  func(h *winHost, v string, env ...string) (int, string)
}

var psInstallers = []installer{
	{"install-hawkbell.ps1", (*winHost).install},
	{"install-service.ps1", (*winHost).service},
}

// TestPowerShellUpdateKeepsSensorRunning: an update that fails after the
// service was stopped must start it again, and replacing the binary must
// not depend on nobody else running it (every hook call runs the same
// image): the new file is written beside it and the names are swapped. A
// second run with the same binary restarts nothing; a changed service
// command line is applied by a restart.
func TestPowerShellUpdateKeepsSensorRunning(t *testing.T) {
	for _, in := range psInstallers {
		t.Run(in.name, func(t *testing.T) {
			t.Run("image busy", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				if rc, out := in.run(h, "v1"); rc != 0 || h.status("hawkbell") != "Running" {
					t.Fatalf("install v1: exit %d, status %q\n%s", rc, h.status("hawkbell"), out)
				}
				h.lock("proc", h.exe) // a hook call runs hawkbell.exe
				rc, out := in.run(h, "v2")
				if rc != 0 || h.version(h.exe) != "v2" || h.status("hawkbell") != "Running" {
					t.Errorf("update while a hook runs the image: exit %d, binary %q, service %q\n%s", rc, h.version(h.exe), h.status("hawkbell"), out)
				}
				h.unlockKind("proc") // the hook call ends
				if rc, out := in.run(h, "v2"); rc != 0 {
					t.Errorf("next run: exit %d\n%s", rc, out)
				}
				if m, _ := filepath.Glob(h.exe + ".old*"); len(m) != 0 {
					t.Errorf("old images left after the next run: %v", m)
				}
			})
			t.Run("failure after the stop", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				in.run(h, "v1")
				rc, out := in.run(h, "v2", "EMU_FAIL_NATIVE=sc.exe:failure")
				if rc == 0 || h.status("hawkbell") != "Running" {
					t.Errorf("sc.exe failure fails during an update: exit %d, service %q (want non-zero, Running)\n%s", rc, h.status("hawkbell"), out)
				}
			})
			t.Run("service does not stop", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				in.run(h, "v1")
				rc, out := in.run(h, "v2", "EMU_STOP_FAILS=hawkbell")
				if rc == 0 || h.version(h.exe) != "v1" || h.status("hawkbell") != "Running" || !strings.Contains(out, "did not stop") {
					t.Errorf("Stop-Service fails: exit %d, binary %q, service %q (want non-zero, v1, Running, 'did not stop')\n%s", rc, h.version(h.exe), h.status("hawkbell"), out)
				}
			})
			t.Run("same binary", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				in.run(h, "v1")
				n := h.mark()
				rc, out := in.run(h, "v1")
				if c := h.callsSince(n); rc != 0 || hasCall(c, "Stop-Service") || hasCall(c, "Restart-Service hawkbell") || h.status("hawkbell") != "Running" {
					t.Errorf("second run with the same binary: exit %d, calls %q\n%s", rc, c, out)
				}
			})
			t.Run("changed command line", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				in.run(h, "v1")
				h.write("svc/hawkbell/path", `"`+h.exe+`" run --config "C:\elsewhere.yaml"`, 0o644)
				n := h.mark()
				rc, out := in.run(h, "v1")
				if c := h.callsSince(n); rc != 0 || !hasCall(c, "Restart-Service hawkbell") || hasCall(c, "Stop-Service") {
					t.Errorf("changed command line: exit %d, calls %q (want a restart)\n%s", rc, c, out)
				}
				n = h.mark()
				if rc, _ := in.run(h, "v1"); rc != 0 || hasCall(h.callsSince(n), "Restart-Service hawkbell") {
					t.Errorf("run after the change: exit %d, calls %q (want no restart)", rc, h.callsSince(n))
				}
			})
		})
	}
	t.Run("install-service.ps1 -Binary is the installed file", func(t *testing.T) {
		t.Parallel()
		h := newWinHost(t)
		h.service("v1")
		n := h.mark()
		rc, out := h.run(h.script(psService), []string{"-Binary", h.exe, "-Sha256", h.sha("v1")})
		if c := h.callsSince(n); rc != 0 || hasCall(c, "Stop-Service") || h.status("hawkbell") != "Running" {
			t.Errorf("exit %d, service %q, calls %q\n%s", rc, h.status("hawkbell"), c, out)
		}
	})
}

// TestPowerShellUninstallReportsLeftovers: uninstall-hawkbell.ps1 says
// "hawkbell removed" and exits 0 only when the program directory (and with
// HAWKBELL_PURGE=1 the data directory) is gone and the service stopped;
// when osquery must let go of the extension first, the files go after its
// restart and the script says so.
func TestPowerShellUninstallReportsLeftovers(t *testing.T) {
	t.Run("binary held", func(t *testing.T) {
		t.Parallel()
		h := newWinHost(t)
		h.install("v1", "HAWKBELL_TIER=atc")
		h.lock("proc", h.exe)
		rc, out := h.run(h.script(psFleetUninstall), nil)
		if rc == 0 || strings.Contains(out, "hawkbell removed") || !strings.Contains(out, h.dir) {
			t.Errorf("hawkbell.exe cannot be deleted: exit %d (want non-zero, naming %s)\n%s", rc, h.dir, out)
		}
		h.unlock(h.exe)
		rc, out = h.run(h.script(psFleetUninstall), nil)
		if rc != 0 || !strings.Contains(out, "hawkbell removed") || h.exists(h.dir) {
			t.Errorf("second run: exit %d, program directory left %v\n%s", rc, h.exists(h.dir), out)
		}
	})
	t.Run("service does not stop", func(t *testing.T) {
		t.Parallel()
		h := newWinHost(t)
		h.install("v1", "HAWKBELL_TIER=atc")
		rc, out := h.run(h.script(psFleetUninstall), nil, "EMU_STOP_FAILS=hawkbell")
		if rc == 0 || strings.Contains(out, "hawkbell removed") {
			t.Errorf("exit %d (want non-zero)\n%s", rc, out)
		}
	})
	t.Run("purge while the extension holds state.db", func(t *testing.T) {
		t.Parallel()
		h := newWinHost(t)
		h.install("v1")
		h.detached()
		db := filepath.Join(h.data, "state.db")
		h.write(db, "state", 0o644)
		h.lock("ext", db)
		rc, out := h.run(h.script(psFleetUninstall), nil, "HAWKBELL_PURGE=1")
		if rc != 0 || strings.Contains(out, "hawkbell removed") || !strings.Contains(out, "after the osquery restart") {
			t.Errorf("exit %d (want 0 and the removal announced for after the restart)\n%s", rc, out)
		}
		h.detached()
		if h.exists(h.data) || h.exists(h.dir) {
			t.Errorf("after the osquery restart: data directory left %v, program directory left %v", h.exists(h.data), h.exists(h.dir))
		}
	})
	t.Run("nothing installed", func(t *testing.T) {
		t.Parallel()
		h := newWinHost(t)
		if rc, out := h.run(h.script(psFleetUninstall), nil); rc != 0 || !strings.Contains(out, "hawkbell removed") {
			t.Errorf("exit %d\n%s", rc, out)
		}
	})
}

// TestPowerShellExtensionsLoadKeepsOtherLines: osquery's extensions.load is
// shared with other products. Adding or removing hawkbell's line keeps
// every byte of the other lines, whatever their encoding (a UTF-8 path, a
// path in an ANSI code page, a last line without a newline).
func TestPowerShellExtensionsLoadKeepsOtherLines(t *testing.T) {
	others := []string{"C:\\Program Files\\Caf\u00e9 Tools\\caf\u00e9.ext.exe", "C:\\caf\xe9\\ansi.ext.exe", "C:\\tools\\last.ext.exe"}
	for _, tc := range []struct {
		name     string
		run      func(h *winHost) (int, string)
		before   bool // hawkbell's line is there before
		wantLine bool
	}{
		{"install-hawkbell.ps1 extension tier", func(h *winHost) (int, string) { return h.install("v1") }, false, true},
		{"register-extension.ps1", func(h *winHost) (int, string) {
			h.write(h.exe, fakeHawkbell("v1"), 0o755)
			return h.run(h.script(psRegister), nil)
		}, false, true},
		{"install-hawkbell.ps1 atc tier", func(h *winHost) (int, string) { return h.install("v1", "HAWKBELL_TIER=atc") }, true, false},
		{"uninstall-hawkbell.ps1", func(h *winHost) (int, string) { return h.run(h.script(psFleetUninstall), nil) }, true, false},
		{"install-service.ps1 -Uninstall", func(h *winHost) (int, string) { return h.run(h.script(psService), []string{"-Uninstall"}) }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := newWinHost(t)
			content := others[0] + "\r\n" + others[1] + "\r\n"
			if tc.before {
				content += h.ext + "\r\n"
			}
			content += others[2]
			h.write(h.load, content, 0o644)
			rc, out := tc.run(h)
			got := h.file(h.load)
			for _, o := range others {
				if !strings.Contains(got, o+"\n") && !strings.HasSuffix(strings.TrimRight(got, "\r\n"), o) {
					t.Errorf("exit %d: line %q changed: extensions.load is now %q\n%s", rc, o, got, out)
				}
			}
			if strings.Contains(got, h.ext) != tc.wantLine {
				t.Errorf("hawkbell's line present = %v, want %v: %q", !tc.wantLine, tc.wantLine, got)
			}
		})
	}
	t.Run("byte order marks", func(t *testing.T) {
		t.Parallel()
		h := newWinHost(t)
		// A UTF-8 BOM before hawkbell's own line: no second line is added.
		h.write(h.load, "\xef\xbb\xbf"+h.ext+"\r\n", 0o644)
		h.install("v1")
		if got := h.file(h.load); strings.Count(got, h.ext) != 1 {
			t.Errorf("UTF-8 BOM: %q", got)
		}
		// UTF-16 (written by > in Windows PowerShell 5.1; osquery cannot
		// read it): read as UTF-16 and written back one byte per character.
		h.write(h.load, utf16le("\ufeffC:\\tools\\one.ext.exe\r\n"+h.ext+"\r\n"), 0o644)
		h.run(h.script(psFleetUninstall), nil)
		if got := h.file(h.load); got != "C:\\tools\\one.ext.exe\n" && got != "C:\\tools\\one.ext.exe\r\n" {
			t.Errorf("UTF-16: %q", got)
		}
	})
}

func utf16le(s string) string {
	var b strings.Builder
	for _, r := range s {
		b.WriteByte(byte(r))
		b.WriteByte(byte(r >> 8))
	}
	return b.String()
}

// TestPowerShellOldExtensionCopies: the running extension copy is renamed
// before the new one is written. The renamed copy is deleted after the
// osquery restart by every script that renames one, and one that osquery
// still runs (its restart never happened) does not block the next update.
func TestPowerShellOldExtensionCopies(t *testing.T) {
	t.Run("register-extension.ps1 deletes its .old", func(t *testing.T) {
		t.Parallel()
		h := newWinHost(t)
		h.write(h.exe, fakeHawkbell("v1"), 0o755)
		h.run(h.script(psRegister), nil)
		h.detached()
		h.write(h.exe, fakeHawkbell("v2"), 0o755) // the msi replaced hawkbell.exe
		if rc, out := h.run(h.script(psRegister), nil); rc != 0 {
			t.Fatalf("exit %d\n%s", rc, out)
		}
		h.detached()
		if m, _ := filepath.Glob(h.ext + ".old*"); len(m) != 0 || h.version(h.ext) != "v2" {
			t.Errorf("after the restart: extension %q, old copies %v", h.version(h.ext), m)
		}
	})
	for _, tc := range []struct {
		name string
		up   func(h *winHost, v string) (int, string)
	}{
		{"install-hawkbell.ps1", func(h *winHost, v string) (int, string) { return h.install(v) }},
		{"register-extension.ps1", func(h *winHost, v string) (int, string) {
			h.write(h.exe, fakeHawkbell(v), 0o755)
			return h.run(h.script(psRegister), nil)
		}},
		{"install-service.ps1", func(h *winHost, v string) (int, string) { return h.service(v) }},
	} {
		t.Run(tc.name+" with an .old osquery still runs", func(t *testing.T) {
			t.Parallel()
			h := newWinHost(t)
			tc.up(h, "v1")
			if tc.name == "install-service.ps1" {
				h.run(h.script(psRegister), nil)
			}
			h.detached()                  // osquery runs the v1 extension
			tc.up(h, "v2")                // v1 renamed to .old, still running
			h.write("pending", "", 0o644) // the osquery restart never happens
			rc, out := tc.up(h, "v3")
			if rc != 0 || h.version(h.ext) != "v3" || h.version(h.exe) != "v3" {
				t.Errorf("third release: exit %d, binary %q, extension %q\n%s", rc, h.version(h.exe), h.version(h.ext), out)
			}
		})
	}
}

// TestPowerShellNativeToolMissing: a native tool that cannot be started is
// a failure, not the previous tool's exit code.
func TestPowerShellNativeToolMissing(t *testing.T) {
	h := newWinHost(t)
	if err := os.Remove(filepath.Join(h.root, "bin", "sc.exe")); err != nil {
		t.Fatal(err)
	}
	if rc, out := h.service("v1"); rc == 0 || strings.Contains(out, "hawkbell service installed") {
		t.Errorf("install without sc.exe: exit %d\n%s", rc, out)
	}
	if rc, out := h.run(h.script(psService), []string{"-Uninstall"}); rc == 0 || strings.Contains(out, "hawkbell service removed") {
		t.Errorf("-Uninstall without sc.exe: exit %d\n%s", rc, out)
	}
}

// TestPowerShellDownloadsOverHTTPSOnly: install-hawkbell.ps1 refuses a
// download URL that is not https://, before any request.
func TestPowerShellDownloadsOverHTTPSOnly(t *testing.T) {
	h := newWinHost(t)
	n := h.mark()
	rc, out := h.run(h.fleetScript("http://127.0.0.1:9/hawkbell.exe", h.sha("v1")), nil)
	if rc == 0 || hasCall(h.callsSince(n), "Invoke-WebRequest") || !strings.Contains(out, "not an HTTPS URL") {
		t.Errorf("http:// URL: exit %d, calls %q\n%s", rc, h.callsSince(n), out)
	}
	n = h.mark()
	h.run(h.fleetScript("https://downloads.example.com/hawkbell.exe", h.sha("v1")), nil)
	if !hasCall(h.callsSince(n), "Invoke-WebRequest https://downloads.example.com/hawkbell.exe") {
		t.Errorf("https:// URL not fetched: %q", h.callsSince(n))
	}
}

// TestPowerShellPrecreatedDataDirectory: a data directory that SYSTEM or
// Administrators do not own was not made by an installer (a standard user
// can create ProgramData\hawkbell before the first install); the
// installers move it aside instead of adopting its configuration and kill
// switch. In a directory they own, a hawkbell.yaml or kill switch someone
// else owns is moved aside the same way; what they own is kept.
func TestPowerShellPrecreatedDataDirectory(t *testing.T) {
	const user = "S-1-5-21-1004336348-1177238915-682003330-1001"
	planted := "# emu-owner: " + user + "\nsources:\n  hooks:\n    enabled: false\n"
	for _, in := range psInstallers {
		t.Run(in.name, func(t *testing.T) {
			t.Run("directory owned by a user", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				h.write(filepath.Join(h.data, ".emu-owner"), user, 0o644)
				h.write(h.config, planted, 0o644)
				h.write(filepath.Join(h.data, "disabled"), "", 0o644)
				rc, out := in.run(h, "v1")
				aside, _ := filepath.Glob(h.data + ".untrusted-*")
				if rc != 0 || len(aside) != 1 || !strings.Contains(out, "moved to") {
					t.Fatalf("exit %d, set aside %v\n%s", rc, aside, out)
				}
				if h.file(h.config) != "# default configuration\n" || h.exists(filepath.Join(h.data, "disabled")) {
					t.Errorf("config %q, kill switch left %v", h.file(h.config), h.exists(filepath.Join(h.data, "disabled")))
				}
				if h.file(filepath.Join(aside[0], "hawkbell.yaml")) != planted {
					t.Errorf("the planted configuration did not go with the directory")
				}
			})
			t.Run("files owned by a user", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				h.write(filepath.Join(h.data, "state.db"), "state", 0o644)
				h.write(h.config, planted, 0o644)
				h.write(filepath.Join(h.data, "disabled"), "# emu-owner: "+user+"\n", 0o644)
				rc, out := in.run(h, "v1")
				if rc != 0 || h.file(filepath.Join(h.data, "state.db")) != "state" || h.file(h.config) != "# default configuration\n" ||
					h.exists(filepath.Join(h.data, "disabled")) || strings.Count(out, "moved to") != 2 {
					t.Errorf("exit %d, state.db %q, config %q, kill switch left %v\n%s", rc, h.file(filepath.Join(h.data, "state.db")),
						h.file(h.config), h.exists(filepath.Join(h.data, "disabled")), out)
				}
			})
			t.Run("all owned by Administrators", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				h.write(h.config, "# kept\n", 0o644)
				h.write(filepath.Join(h.data, "disabled"), "", 0o644)
				rc, out := in.run(h, "v1")
				if rc != 0 || h.file(h.config) != "# kept\n" || !h.exists(filepath.Join(h.data, "disabled")) || strings.Contains(out, "moved to") {
					t.Errorf("exit %d, config %q\n%s", rc, h.file(h.config), out)
				}
			})
			t.Run("owned by the administrator running it", func(t *testing.T) {
				// Windows can make an administrator, not the group, the
				// owner of what they create: their own earlier install.
				t.Parallel()
				h := newWinHost(t)
				h.write(filepath.Join(h.data, ".emu-owner"), user, 0o644)
				h.write(h.config, planted, 0o644)
				rc, out := in.run(h, "v1", "EMU_USER_SID="+user)
				if rc != 0 || h.file(h.config) != planted || strings.Contains(out, "moved to") {
					t.Errorf("exit %d, config %q\n%s", rc, h.file(h.config), out)
				}
			})
			t.Run("owner unreadable", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				h.write(filepath.Join(h.data, ".emu-owner"), "DENIED", 0o644)
				h.write(h.config, planted, 0o644)
				if rc, out := in.run(h, "v1"); rc != 0 || h.file(h.config) != "# default configuration\n" {
					t.Errorf("exit %d, config %q\n%s", rc, h.file(h.config), out)
				}
			})
			t.Run("directory is a link", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				target := filepath.Join(h.root, "elsewhere")
				h.write(filepath.Join(target, "hawkbell.yaml"), "# kept\n", 0o644)
				if err := os.Symlink(target, h.data); err != nil {
					t.Fatal(err)
				}
				rc, out := in.run(h, "v1")
				if fi, err := os.Lstat(h.data); rc != 0 || err != nil || !fi.IsDir() || h.file(filepath.Join(target, "hawkbell.yaml")) != "# kept\n" {
					t.Errorf("exit %d, data directory %v %v\n%s", rc, fi, err, out)
				}
			})
			t.Run("cannot be moved aside", func(t *testing.T) {
				t.Parallel()
				h := newWinHost(t)
				h.write(filepath.Join(h.data, ".emu-owner"), user, 0o644)
				h.write(h.config, planted, 0o644)
				h.lock("open", h.config) // the user holds the file open
				rc, out := in.run(h, "v1")
				if rc == 0 || h.exists(filepath.Join(h.root, "svc", "hawkbell")) || h.file(h.config) != planted {
					t.Errorf("exit %d, service created %v (want a failure before anything is adopted)\n%s", rc, h.exists(filepath.Join(h.root, "svc", "hawkbell")), out)
				}
			})
		})
	}
}

// psCode is a PowerShell script without its comment lines.
func psCode(t *testing.T, rel string) string {
	t.Helper()
	var out []string
	for _, l := range strings.Split(read(t, rel), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// before reports whether a occurs in s, and before the first b.
func before(s, a, b string) bool {
	i, j := strings.Index(s, a), strings.Index(s, b)
	return i >= 0 && j >= 0 && i < j
}

// TestPowerShellScriptText holds the shape of what the PowerShell tests
// above exercise, on every platform, pwsh or not.
func TestPowerShellScriptText(t *testing.T) {
	all := []string{psFleetInstall, psFleetUninstall, psRegister, psService}
	code := map[string]string{}
	for _, f := range all {
		code[f] = psCode(t, f)
	}
	for _, f := range all {
		c := code[f]
		// osquery's autoload file is shared: other tools' lines keep their
		// bytes (one byte per character both ways), never ASCII's '?'.
		if strings.Contains(c, "-Encoding ASCII") || !strings.Contains(c, "[Text.Encoding]::GetEncoding(28591)") {
			t.Errorf("%s: extensions.load is not read and written byte for byte", f)
		}
		// One owner check, not a recursive ACL reset that would undo the
		// daemon's own ACLs below the data directory.
		if strings.Contains(c, "/reset") || strings.Contains(c, "/setowner") {
			t.Errorf("%s: resets ACLs or owners recursively", f)
		}
	}
	for _, f := range []string{psFleetInstall, psService} {
		c := code[f]
		// A running image can be renamed but not overwritten.
		if regexp.MustCompile(`Copy-Item [^\n]*-Destination \$Exe\s*$`).MatchString(c) ||
			!regexp.MustCompile(`(?m)Copy-Item -Force -Path \$\w+ -Destination "\$Exe\.new"$`).MatchString(c) {
			t.Errorf("%s: the binary is not written beside the running one", f)
		}
		for _, w := range []string{
			`if ((Get-Service -Name $Name).Status -ne 'Stopped') { throw "the $Name service did not stop" }`,
			`catch { Move-Item -Force -ErrorAction SilentlyContinue -Path $old -Destination $Exe; throw }`,
			"} finally {\n",
			`if ($stopped -and (Get-Service -Name $Name).Status -ne 'Running') { Start-Service -Name $Name -ErrorAction SilentlyContinue }`,
			`elseif ($def) { Restart-Service -Name $Name -Force }`,
		} {
			if !strings.Contains(c, w) {
				t.Errorf("%s lacks %q", f, w)
			}
		}
		// The owner check runs before anything is created or adopted.
		if !before(c, "(Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier])", "New-Item -ItemType Directory") ||
			!regexp.MustCompile(`-notin 'S-1-5-18', 'S-1-5-32-544', \$(principal\.Identity|me)\.User\.Value\)`).MatchString(c) {
			t.Errorf("%s: an existing data directory is adopted without an owner check", f)
		}
		if strings.Contains(c, `-Destination "$Ext.old"`) {
			t.Errorf("%s: renames the extension copy onto a name osquery may still run", f)
		}
	}
	if !before(code[psFleetInstall], "if ($build.Url -notmatch '^https://') { throw", "Invoke-WebRequest") {
		t.Errorf("%s: the download URL is not checked for HTTPS first", psFleetInstall)
	}
	if !strings.Contains(code[psService], `(Get-FileHash -Algorithm SHA256 $Exe).Hash -eq $actual`) {
		t.Errorf("%s: stops the service even when the binary is unchanged", psService)
	}
	// A tool that cannot be started sets no exit code.
	if !before(code[psService], "$global:LASTEXITCODE = $null", "$out = & $Tool @ArgList") {
		t.Errorf("%s: Invoke-Native can pass a missing tool on the previous tool's exit code", psService)
	}
	if strings.Contains(code[psRegister], `-Destination "$Ext.old"`) {
		t.Errorf("%s: renames the extension copy onto a name osquery may still run", psRegister)
	}
	var cmd string
	for _, l := range strings.Split(code[psRegister], "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "$cmd = ") {
			cmd = l
		}
	}
	if !before(cmd, "Restart-Service", `Remove-Item -Force -ErrorAction SilentlyContinue -Path '$Ext.old*'`) {
		t.Errorf("%s: the renamed copies are not deleted after the osquery restart: %q", psRegister, cmd)
	}
	u := code[psFleetUninstall]
	if !before(u, "if ($left) { throw", "'hawkbell removed'") || regexp.MustCompile(`(?m)^Write-Output 'hawkbell removed'`).MatchString(u) {
		t.Errorf("%s: reports removal without checking what is left", psFleetUninstall)
	}
}
