//go:build unix

package osqext

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// A database the root extension must not believe (another account could
// have written it) reads as empty too, and comes back once it is made
// private again.
func TestUntrustedDatabaseReadsAsEmpty(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the owner and mode rules apply to a privileged reader only")
	}
	for _, tc := range []struct {
		name string
		// reopen: the change is seen only when the file is opened, so the
		// handle from before it is dropped first, as an osquery restart
		// does. A change of the file's own mode needs no restart.
		reopen bool
		break_ func(t *testing.T, dir, path string)
		mend   func(t *testing.T, dir, path string)
	}{
		{"world-writable file", false,
			func(t *testing.T, dir, path string) { os.Chmod(path, 0o666) },
			func(t *testing.T, dir, path string) { os.Chmod(path, 0o600) }},
		{"group-writable file", false,
			func(t *testing.T, dir, path string) { os.Chmod(path, 0o660) },
			func(t *testing.T, dir, path string) { os.Chmod(path, 0o600) }},
		{"file owned by another account", true,
			func(t *testing.T, dir, path string) { os.Chown(path, 65534, 65534) },
			func(t *testing.T, dir, path string) { os.Chown(path, 0, 0) }},
		{"world-writable directory", true,
			func(t *testing.T, dir, path string) { os.Chmod(dir, 0o777) },
			func(t *testing.T, dir, path string) { os.Chmod(dir, 0o700) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logged := captureLog(t)
			dir := filepath.Join(t.TempDir(), "d")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "state.db")
			s := writeState(t, path)
			s.Close()
			src := newSource(path)
			defer src.close()
			health, _ := state.Table("health")
			if rows, err := generator(src, health)(t.Context(), table.QueryContext{}); err != nil || len(rows) != 1 {
				t.Fatalf("premise: private database not served: %v %v", rows, err)
			}

			tc.break_(t, dir, path)
			if tc.reopen {
				src.close()
			}
			allEmpty(t, src, tc.name)
			lines := logged()
			if len(lines) == 0 || !strings.Contains(strings.Join(lines, "\n"), "unsafe") {
				t.Errorf("the refusal was not logged with its reason: %v", lines)
			}

			tc.mend(t, dir, path)
			if rows, err := generator(src, health)(t.Context(), table.QueryContext{}); err != nil || len(rows) != 1 {
				t.Fatalf("after the location was made private again: rows=%v err=%v", rows, err)
			}
		})
	}
}
