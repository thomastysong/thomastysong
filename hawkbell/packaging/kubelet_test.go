package packaging

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
)

// What a kubelet does to the manifests, checked without a cluster. The
// container tests (test/e2e/container_test.go) run the same layouts under
// Docker with a volume shaped like a kubelet's emptyDir.

// strictlyBelow reports whether dir is a directory inside mount, not mount
// itself.
func strictlyBelow(dir, mount string) bool {
	dir, mount = path.Clean(dir), path.Clean(mount)
	return dir != mount && strings.HasPrefix(dir, strings.TrimSuffix(mount, "/")+"/")
}

func TestStrictlyBelow(t *testing.T) {
	for _, tc := range []struct {
		dir, mount string
		want       bool
	}{
		{"/var/lib/hawkbell/data", "/var/lib/hawkbell", true},
		{"/var/lib/hawkbell/a/b", "/var/lib/hawkbell/", true},
		{"/var/lib/hawkbell", "/var/lib/hawkbell", false},
		{"/var/lib/hawkbell/", "/var/lib/hawkbell", false},
		{"/var/lib/hawkbell/.", "/var/lib/hawkbell", false},
		{"/var/lib/hawkbell/data/..", "/var/lib/hawkbell", false},
		{"/var/lib/hawkbell-data", "/var/lib/hawkbell", false},
		{"/var/lib", "/var/lib/hawkbell", false},
	} {
		if got := strictlyBelow(tc.dir, tc.mount); got != tc.want {
			t.Errorf("strictlyBelow(%q, %q) = %v, want %v", tc.dir, tc.mount, got, tc.want)
		}
	}
}

// TestNodeSensorDataDirBelowEmptyDir: a kubelet creates an emptyDir owned
// by root with mode 0777, whatever user the pod runs as, and the daemon
// does not start in a data directory it can not make private (a non-owner
// can not chmod it). The data directory is therefore a directory the
// daemon creates itself inside the volume, never the mount point.
func TestNodeSensorDataDirBelowEmptyDir(t *testing.T) {
	pod := get(daemonSet(t), "spec", "template", "spec").(map[string]any)
	emptyDirs := map[string]bool{}
	for _, v := range pod["volumes"].([]any) {
		if get(v, "emptyDir") != nil {
			emptyDirs[get(v, "name").(string)] = true
		}
	}
	var mounts []string
	for _, m := range daemonSetContainer(t)["volumeMounts"].([]any) {
		if emptyDirs[get(m, "name").(string)] {
			mounts = append(mounts, get(m, "mountPath").(string))
		}
	}
	if len(mounts) != 1 {
		t.Fatalf("emptyDir mounts %v, want one (the data volume)", mounts)
	}
	cm := yamlDocs(t, "deploy/kubernetes/configmap.yaml")[0]
	body, _ := get(cm, "data").(map[string]any)["hawkbell.yaml"].(string)
	f := filepath.Join(t.TempDir(), "hawkbell.yaml")
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(f, "/nonexistent-default")
	if err != nil {
		t.Fatal(err)
	}
	if !strictlyBelow(cfg.DataDir, mounts[0]) {
		t.Errorf("ConfigMap data_dir %q is not a subdirectory of the emptyDir mounted at %q: the mount point belongs to root (mode 0777) under a kubelet and the daemon exits on it", cfg.DataDir, mounts[0])
	}
	// The pod must not ask the kubelet to change the volume's group either:
	// fsGroup leaves the owner root, so it does not make the mount point
	// usable, and nothing else in the pod needs it.
	if g := get(pod, "securityContext", "fsGroup"); g != nil {
		t.Errorf("pod sets fsGroup %v: it does not make the emptyDir the sensor's", g)
	}
}

var inImageConfig = regexp.MustCompile(`printf '(data_dir: [^']*)'`)

// TestInImageDataDirBelowVolume: the in-image examples create
// /var/lib/hawkbell for the workspace user and tell the reader to mount a
// volume there when the root file system is read-only. That volume is
// root's under a kubelet (with fsGroup too), so the configuration the
// examples write keeps the data directory one level below it.
func TestInImageDataDirBelowVolume(t *testing.T) {
	const volume = "/var/lib/hawkbell"
	for _, rel := range []string{"deploy/kubernetes/in-image/Dockerfile.example", "deploy/kubernetes/in-image/devcontainer-feature/install.sh"} {
		text := read(t, rel)
		m := inImageConfig.FindStringSubmatch(text)
		if m == nil {
			t.Errorf("%s: no printf 'data_dir: ...' line; check the configuration it writes with config.Load", rel)
			continue
		}
		body := strings.ReplaceAll(m[1], `\n`, "\n")
		f := filepath.Join(t.TempDir(), "in-image.yaml")
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := config.Load(f, "/nonexistent-default")
		if err != nil {
			t.Errorf("%s: the configuration it writes does not load: %v\n%s", rel, err, body)
			continue
		}
		if !cfg.Output.Stdout {
			t.Errorf("%s: output.stdout is off; records would not reach the container's log", rel)
		}
		if !strictlyBelow(cfg.DataDir, volume) {
			t.Errorf("%s: data_dir %q is not a subdirectory of %s, where the text says to mount a volume", rel, cfg.DataDir, volume)
		}
		if !strings.Contains(text, "install -d -m 0700") || !strings.Contains(text, volume) {
			t.Errorf("%s: no longer creates %s for the workspace user", rel, volume)
		}
		if strings.Contains(text, "fsGroup") && !strings.Contains(text, "fsGroup does not") {
			t.Errorf("%s recommends fsGroup: it changes the volume's group, not its owner, and the daemon still can not use the mount point", rel)
		}
	}
}

// TestNodeSensorPriorityClass: without a priority class the sensor pod has
// priority 0 and can not preempt. After a rollout or a node restart on a
// node whose requests are taken, it stays Pending and the node is not
// watched, while any waiting workload pod takes the freed requests.
func TestNodeSensorPriorityClass(t *testing.T) {
	pod := get(daemonSet(t), "spec", "template", "spec").(map[string]any)
	if got := pod["priorityClassName"]; got != "system-node-critical" {
		t.Errorf("pod priorityClassName = %v, want system-node-critical", got)
	}
	if pod["priority"] != nil || pod["preemptionPolicy"] != nil {
		t.Errorf("priority %v, preemptionPolicy %v: both come from the class", pod["priority"], pod["preemptionPolicy"])
	}
	readme := read(t, "deploy/kubernetes/README.md")
	for _, want := range []string{"priorityClassName: system-node-critical", "numberUnavailable", "ResourceQuota"} {
		if !strings.Contains(readme, want) {
			t.Errorf("deploy/kubernetes/README.md does not mention %q", want)
		}
	}
}

// entrypointRun runs the in-image entrypoint wrapper with a stand-in for
// the hawkbell binary and returns its exit code and output.
func entrypointRun(t *testing.T, sh, stub string, env []string, command ...string) (code int, stdout, stderr string, took time.Duration) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "hawkbell")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+stub), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root(t), "deploy", "kubernetes", "in-image", "hawkbell-entrypoint.sh")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := append([]string{script}, command...)
	if sh == "busybox" {
		args = append([]string{"sh"}, args...)
	}
	cmd := exec.CommandContext(ctx, sh, args...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HAWKBELL_BIN=" + bin, "STUB_DIR=" + dir}, env...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	// A stand-in that outlives the wrapper must not hold the test open.
	cmd.WaitDelay = 2 * time.Second
	start := time.Now()
	err := cmd.Run()
	took = time.Since(start)
	code = 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil && !strings.Contains(err.Error(), "WaitDelay") {
		t.Fatalf("%s %v: %v", sh, args, err)
	}
	return code, out.String(), errb.String(), took
}

// TestInImageEntrypoint: the wrapper starts the daemon next to the image's
// command. A daemon that exits while starting (a data directory it can not
// use, a configuration that does not load) used to leave the container
// running its command with no sensor and nothing said: the hooks then spool
// to a directory nobody reads. The wrapper now stops the container with
// the reason on stderr instead.
func TestInImageEntrypoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX shell")
	}
	var shells []string
	for _, sh := range []string{"sh", "dash", "bash", "busybox"} {
		if _, err := exec.LookPath(sh); err == nil {
			shells = append(shells, sh)
		}
	}
	if len(shells) == 0 {
		t.Skip("no POSIX shell")
	}
	for _, sh := range shells {
		t.Run(sh, func(t *testing.T) {
			// The daemon exits during start-up: no command, a non-zero
			// exit and the reason on stderr.
			code, out, errOut, _ := entrypointRun(t, sh, "echo 'daemon: data directory /var/lib/hawkbell: chmod: operation not permitted' >&2\nexit 1\n", nil,
				"sh", "-c", "echo command-ran")
			if code == 0 || strings.Contains(out, "command-ran") {
				t.Errorf("daemon exited 1 during start-up: wrapper exit %d, stdout %q (the command must not run)", code, out)
			}
			if !strings.Contains(errOut, "hawkbell-entrypoint:") || !strings.Contains(errOut, "exit 1") || !strings.Contains(errOut, "HAWKBELL_DISABLE=1") {
				t.Errorf("stderr does not say what happened and how to start without the sensor: %q", errOut)
			}
			if !strings.Contains(errOut, "chmod: operation not permitted") {
				t.Errorf("the daemon's own message is not on stderr: %q", errOut)
			}

			// A daemon that exits 0 at once is not running either.
			code, out, _, _ = entrypointRun(t, sh, "exit 0\n", nil, "sh", "-c", "echo command-ran")
			if code == 0 || strings.Contains(out, "command-ran") {
				t.Errorf("daemon exited 0 during start-up: wrapper exit %d, stdout %q", code, out)
			}

			// The daemon keeps running: the command runs with its own
			// arguments, exit code and stdout, and the daemon's stdout is
			// the wrapper's.
			code, out, errOut, _ = entrypointRun(t, sh, "echo daemon-record\necho \"args: $*\" >\"$STUB_DIR/args\"\nexec sleep 20\n", nil,
				"sh", "-c", `echo "command-ran $1"; exit 7`, "sh", "an arg")
			if code != 7 || !strings.Contains(out, "command-ran an arg") || !strings.Contains(out, "daemon-record") {
				t.Errorf("daemon running: wrapper exit %d, stdout %q, stderr %q; want the command's exit code 7 and both outputs", code, out, errOut)
			}
			if strings.Contains(errOut, "hawkbell-entrypoint:") {
				t.Errorf("wrapper complained about a running daemon: %q", errOut)
			}

			// HAWKBELL_DISABLE=1 starts no daemon and does not wait.
			code, out, errOut, took := entrypointRun(t, sh, "echo daemon-record\nexit 1\n", []string{"HAWKBELL_DISABLE=1", "HAWKBELL_START_WAIT=8"}, "sh", "-c", "echo command-ran")
			if code != 0 || strings.TrimSpace(out) != "command-ran" || errOut != "" {
				t.Errorf("HAWKBELL_DISABLE=1: exit %d, stdout %q, stderr %q", code, out, errOut)
			}
			if took > 6*time.Second {
				t.Errorf("HAWKBELL_DISABLE=1 took %s: the wrapper waited for a daemon it did not start", took)
			}

			// A missing binary is the image author's choice (the wrapper
			// is also used in images built without hawkbell): the command
			// runs, as before.
			code, out, _, _ = entrypointRun(t, sh, "exit 1\n", []string{"HAWKBELL_BIN=/nonexistent/hawkbell"}, "sh", "-c", "echo command-ran")
			if code != 0 || strings.TrimSpace(out) != "command-ran" {
				t.Errorf("no binary: exit %d, stdout %q", code, out)
			}
		})
	}

	// The copy the devcontainer Feature writes when the script is not next
	// to it is the same wrapper, comments aside.
	strip := func(s string) string {
		var keep []string
		for _, l := range strings.Split(s, "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	feature := read(t, "deploy/kubernetes/in-image/devcontainer-feature/install.sh")
	const open, shut = "<<'EOF'\n", "\nEOF\n"
	i := strings.Index(feature, open)
	j := strings.Index(feature, shut)
	if i < 0 || j < i {
		t.Fatal("devcontainer-feature/install.sh: no embedded entrypoint")
	}
	if got, want := strip(feature[i+len(open):j]), strip(read(t, "deploy/kubernetes/in-image/hawkbell-entrypoint.sh")); got != want {
		t.Errorf("devcontainer-feature/install.sh embeds a different wrapper than hawkbell-entrypoint.sh:\n--- embedded\n%s\n--- script\n%s", got, want)
	}
}
