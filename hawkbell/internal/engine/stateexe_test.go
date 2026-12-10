package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The agent_processes table is read by osquery and Fleet. The executable
// path in it is shown as a shipped record shows process.exe: the acting
// account's home as "~", and with pseudonyms no account name at all.
func TestAgentProcessExeIsRenderedLikeARecord(t *testing.T) {
	cases := []struct {
		name   string
		pseudo bool
		user   event.User
		exe    string
		want   string // "" means: only check that no account name is left
	}{
		{"own home", false, userDev, testHome + "/.local/bin/claude", "~/.local/bin/claude"},
		{"system path", false, userDev, "/usr/local/bin/claude", "/usr/local/bin/claude"},
		{"own home, pseudonyms", true, userDev, testHome + "/.local/bin/claude", "~/.local/bin/claude"},
		{"another account's home, pseudonyms", true, userDev, "/home/eve/.npm/bin/claude", ""},
		{"system path, pseudonyms", true, userDev, "/usr/local/bin/claude", "/usr/local/bin/claude"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := openState(t)
			keyFile := filepath.Join(t.TempDir(), "key")
			if err := os.WriteFile(keyFile, []byte("0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			h := newHarness(t, func(c *config.Config, o *Options) {
				o.State = st
				if tc.pseudo {
					c.Privacy.PseudonymizeUsers = true
					c.Privacy.HMACKeyFile = keyFile
				}
			})
			ps := procStart(830, tc.user, nil)
			ps.Process.Exe = tc.exe
			h.ingest(ps)
			h.tick()
			got := rows(t, st, "agent_processes")
			if len(got) != 1 {
				t.Fatalf("%d agent_processes rows, want 1", len(got))
			}
			if tc.want != "" && got[0]["exe"] != tc.want {
				t.Errorf("exe %q, want %q", got[0]["exe"], tc.want)
			}
			if got[0]["exe"] == "" {
				t.Errorf("the path was dropped")
			}
			for col, v := range got[0] {
				if strings.Contains(v, testHome) {
					t.Errorf("column %s shows the account's home: %q", col, v)
				}
				if tc.pseudo && (strings.Contains(v, "/home/eve") || v == "dev" || strings.Contains(v, "/dev/")) {
					t.Errorf("column %s shows an account name with pseudonyms on: %q", col, v)
				}
			}
		})
	}
}
