package packaging

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

// devcontainerStart is the start script the devcontainer CLI composes from
// the Features' entrypoints (@devcontainers/cli 0.80.0,
// dist/spec-node/devContainersSpecCLI.js): it runs as
// `/bin/sh -c <script> - <the image's command>`, each Feature entrypoint is
// one line with no arguments, there is no `set -e`, and whatever an
// entrypoint returns the script goes on to the command and keeps the
// container running.
const devcontainerStart = "echo Container started\n" +
	"trap \"exit 0\" 15\n" +
	"%s\n" +
	"exec \"$@\"\n" +
	"while sleep 1 & wait $!; do :; done"

// featureFiles installs, into dir, the wrapper and whatever script the
// Feature names as its entrypoint, the way install.sh lays them out, and
// returns the entrypoint's path.
func featureFiles(t *testing.T, dir string) string {
	t.Helper()
	var meta struct {
		Entrypoint string `json:"entrypoint"`
	}
	if err := json.Unmarshal(readRaw(t, "deploy/kubernetes/in-image/devcontainer-feature/devcontainer-feature.json"), &meta); err != nil {
		t.Fatal(err)
	}
	install := read(t, "deploy/kubernetes/in-image/devcontainer-feature/install.sh")
	if !strings.Contains(install, meta.Entrypoint) {
		t.Fatalf("install.sh does not create the Feature's entrypoint %s", meta.Entrypoint)
	}
	if err := os.WriteFile(filepath.Join(dir, "hawkbell-entrypoint.sh"),
		readRaw(t, "deploy/kubernetes/in-image/hawkbell-entrypoint.sh"), 0o755); err != nil {
		t.Fatal(err)
	}
	name := path.Base(meta.Entrypoint)
	if name != "hawkbell-entrypoint.sh" {
		// A script of its own, written by install.sh from a heredoc.
		const open = "<<'FEATURE'\n"
		i := strings.Index(install, open)
		j := strings.Index(install, "\nFEATURE\n")
		if i < 0 || j < i {
			t.Fatalf("install.sh: no heredoc for %s", meta.Entrypoint)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(install[i+len(open):j+1]), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, name)
}

// TestDevcontainerFeatureSaysWhatHappens: under the devcontainer CLI the
// Feature cannot stop the container when the daemon fails to start; the
// message must say the container keeps running without the sensor, not
// that it is being stopped. The image ENTRYPOINT form still stops it.
func TestDevcontainerFeatureSaysWhatHappens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no POSIX shell")
	}
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no POSIX shell")
	}
	run := func(t *testing.T, stub string, argv ...string) (code int, stdout, stderr string) {
		t.Helper()
		dir := t.TempDir()
		bin := filepath.Join(dir, "hawkbell")
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+stub), 0o755); err != nil {
			t.Fatal(err)
		}
		entry := featureFiles(t, dir)
		for i, a := range argv {
			argv[i] = strings.ReplaceAll(a, "@ENTRY@", entry)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HAWKBELL_BIN=" + bin, "STUB_DIR=" + dir}
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		cmd.WaitDelay = 2 * time.Second
		err := cmd.Run()
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil && !strings.Contains(err.Error(), "WaitDelay") {
			t.Fatalf("%v: %v", argv, err)
		}
		return code, out.String(), errb.String()
	}
	failing := "echo 'daemon: data directory /var/lib/hawkbell/data: permission denied' >&2\nexit 1\n"

	t.Run("feature under the devcontainer CLI, daemon fails", func(t *testing.T) {
		script := strings.Replace(devcontainerStart, "%s", "@ENTRY@", 1)
		_, out, errOut := run(t, failing, "sh", "-c", script, "-", "sh", "-c", "echo command-ran")
		if !strings.Contains(out, "command-ran") {
			t.Fatalf("the composed start script did not go on to the command (stdout %q, stderr %q): the premise changed", out, errOut)
		}
		if strings.Contains(errOut, "Stopping the container") {
			t.Errorf("the Feature says it stops the container, which keeps running: %q", errOut)
		}
		if !strings.Contains(errOut, "WITHOUT the sensor") || !strings.Contains(errOut, "permission denied") {
			t.Errorf("the Feature does not say the container runs without the sensor, or hides the daemon's reason: %q", errOut)
		}
	})
	t.Run("feature under the devcontainer CLI, daemon runs", func(t *testing.T) {
		script := strings.Replace(devcontainerStart, "%s", "@ENTRY@", 1)
		_, out, errOut := run(t, "echo daemon-record\nexec sleep 20\n", "sh", "-c", script, "-", "sh", "-c", "echo command-ran")
		if !strings.Contains(out, "command-ran") || !strings.Contains(out, "daemon-record") || strings.Contains(errOut, "hawkbell-entrypoint:") {
			t.Errorf("daemon running: stdout %q, stderr %q; want the command and the daemon's record, no complaint", out, errOut)
		}
	})
	t.Run("image ENTRYPOINT, daemon fails", func(t *testing.T) {
		code, out, errOut := run(t, failing, "sh", "-c", `exec "$(dirname "$1")/hawkbell-entrypoint.sh" sh -c "echo command-ran"`, "sh", "@ENTRY@")
		if code == 0 || strings.Contains(out, "command-ran") || !strings.Contains(errOut, "Stopping the container") {
			t.Errorf("ENTRYPOINT form: exit %d, stdout %q, stderr %q; want the container stopped and said so", code, out, errOut)
		}
	})
}

// TestReadmeWrapperPathIsInstalled: every absolute path of the wrapper the
// Kubernetes README gives (for a pod's command:, say) is the path the
// example image installs it at.
func TestReadmeWrapperPathIsInstalled(t *testing.T) {
	m := regexp.MustCompile(`ENTRYPOINT \["([^"]+hawkbell-entrypoint\.sh)"\]`).FindStringSubmatch(read(t, "deploy/kubernetes/in-image/Dockerfile.example"))
	if m == nil {
		t.Fatal("Dockerfile.example has no ENTRYPOINT naming the wrapper")
	}
	readme := read(t, "deploy/kubernetes/README.md")
	// Absolute paths only: a word that starts with "/".
	paths := regexp.MustCompile("(?:^|[\\s\"`\\[(])(/[A-Za-z0-9_./-]*hawkbell-entrypoint\\.sh)").FindAllStringSubmatch(readme, -1)
	if len(paths) == 0 {
		t.Fatal("deploy/kubernetes/README.md names no absolute wrapper path")
	}
	for _, p := range paths {
		if p[1] != m[1] {
			t.Errorf("deploy/kubernetes/README.md names %s; the image installs the wrapper at %s", p[1], m[1])
		}
	}
}
