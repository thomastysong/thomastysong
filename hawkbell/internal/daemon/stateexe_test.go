package daemon

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// The executable path the state database shows must be the one a shipped
// record shows: the acting account's home as "~", and with pseudonyms no
// account name at all. The renderer sees the account as the store gets it,
// which with pseudonyms on is the pseudonym (or nothing, without a key).
func TestStateExeRendering(t *testing.T) {
	users := newUserSet()
	users.set([]platform.UserHome{
		{Name: "alice", UID: "1000", Home: "/home/alice"},
		{Name: "bob", UID: "1001", Home: "/home/bob"},
		{Name: "svc", UID: "990", Home: "/srv/agents/svc"},
		{Name: "root", UID: "0", Home: "/root"},
	})
	key := bytes.Repeat([]byte{0x5a}, 32)
	keyed := &privacy.Policy{Profile: privacy.ProfileStandard, Key: key, KeyID: "k1", PseudonymizeUsers: true}
	nokey := &privacy.Policy{Profile: privacy.ProfileStandard, PseudonymizeUsers: true}
	plain := &privacy.Policy{Profile: privacy.ProfileStandard}
	ps := keyed.Pseudonym
	if ps("alice") == "" {
		t.Fatal("test key not accepted")
	}
	long := "/home/alice/" + strings.Repeat("d/", 4000) + "claude"

	for _, tc := range []struct {
		what         string
		pol          *privacy.Policy
		user, userID string
		exe          string
		want         string   // exact result, or "" to check only the properties below
		never        []string // must not appear in the result
	}{
		// Pseudonyms with a key: the row carries the pseudonym in both fields.
		{"own home", keyed, ps("alice"), ps("alice"), "/home/alice/.local/bin/claude", "~/.local/bin/claude", nil},
		{"own home outside /home", keyed, ps("svc"), ps("svc"), "/srv/agents/svc/bin/codex", "~/bin/codex", nil},
		{"root's own home", keyed, ps("root"), ps("root"), "/root/.npm/bin/claude", "~/.npm/bin/claude", nil},
		{"account known by id only", keyed, "", ps("1001"), "/home/bob/bin/gemini", "~/bin/gemini", nil},
		{"another account's home", keyed, ps("bob"), ps("bob"), "/home/alice/.local/bin/claude", "~" + ps("alice") + "/.local/bin/claude", []string{"alice"}},
		{"an account the daemon has not listed, in its own home", keyed, ps("carol"), ps("carol"), "/home/carol/bin/claude", "~/bin/claude", []string{"carol"}},
		{"an unlisted home of someone else", keyed, ps("bob"), ps("bob"), "/home/carol/bin/claude", "~" + ps("carol") + "/bin/claude", []string{"carol"}},
		{"a name that only starts like the account's", keyed, ps("alice"), ps("alice"), "/home/alicex/bin/claude", "~" + ps("alicex") + "/bin/claude", []string{"alicex"}},
		{"outside every home", keyed, ps("alice"), ps("alice"), "/usr/local/bin/claude", "/usr/local/bin/claude", nil},
		{"a path that climbs out and back in", keyed, ps("bob"), ps("bob"), "/tmp/../home/alice/bin/x", "", []string{"alice"}},
		{"a very long path", keyed, ps("alice"), ps("alice"), long, "", []string{"alice", "/home/"}},
		{"no path", keyed, ps("alice"), ps("alice"), "", "", nil},
		// A path that was rendered before it reached the store is left as it is.
		{"already rendered: own home", keyed, ps("alice"), ps("alice"), "~/.local/bin/claude", "~/.local/bin/claude", nil},
		{"already rendered: another account's home", keyed, ps("bob"), ps("bob"), "~" + ps("alice") + "/bin/x", "~" + ps("alice") + "/bin/x", nil},

		// Pseudonyms without a key: the engine removed the account from the row.
		{"no key: a listed home", nokey, "", "", "/home/alice/.local/bin/claude", "~/.local/bin/claude", []string{"alice"}},
		{"no key: a listed home outside /home", nokey, "", "", "/srv/agents/svc/bin/codex", "~/bin/codex", []string{"svc"}},
		{"no key: an unlisted home", nokey, "", "", "/home/carol/bin/claude", "~/bin/claude", []string{"carol"}},
		{"no key: outside every home", nokey, "", "", "/opt/agents/bin/claude", "/opt/agents/bin/claude", nil},

		// No pseudonyms: the row names the account, and so may the path of
		// another account's home, exactly as in a shipped record.
		{"plain: own home", plain, "alice", "1000", "/home/alice/.local/bin/claude", "~/.local/bin/claude", nil},
		{"plain: own home, name unknown", plain, "1000", "1000", "/home/alice/.local/bin/claude", "~/.local/bin/claude", nil},
		{"plain: another account's home", plain, "bob", "1001", "/home/alice/bin/x", "/home/alice/bin/x", nil},
		{"plain: outside every home", plain, "alice", "1000", "/usr/bin/claude", "/usr/bin/claude", nil},
		{"plain: already rendered", plain, "alice", "1000", "~/.local/bin/claude", "~/.local/bin/claude", nil},
	} {
		t.Run(tc.what, func(t *testing.T) {
			r := &exeRenderer{pol: tc.pol, users: users, goos: "linux"}
			r.pol.HomeOf = r.homeOf
			got := r.render(tc.user, tc.userID, tc.exe)
			if tc.want != "" && got != tc.want {
				t.Errorf("render(%q) = %q, want %q", tc.exe, got, tc.want)
			}
			if len(got) > 4096+16 {
				t.Errorf("result is %d bytes", len(got))
			}
			for _, s := range tc.never {
				if strings.Contains(got, s) {
					t.Errorf("render(%.60q) = %.120q still shows %q", tc.exe, got, s)
				}
			}
			if tc.pol.PseudonymizeUsers {
				for _, name := range []string{"alice", "bob", "carol"} {
					if strings.Contains(got, "/"+name+"/") || strings.HasSuffix(got, "/"+name) {
						t.Errorf("with pseudonyms on the result names %s: %.120q", name, got)
					}
				}
			}
		})
	}
}

// The daemon installs the renderer on the store it opens, so the table
// osquery reads never holds the raw path.
func TestDaemonStoreRendersExe(t *testing.T) {
	f := newFixture(t)
	d, _ := f.unitDaemon()
	st, err := state.Open(filepath.Join(f.root, "state", "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := d.useStore(st); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(f.user.Home, ".local", "bin", "claude")
	if err := st.SetAgentProcesses([]state.AgentProcess{
		{PID: 4242, StartTime: time.Now().Add(-time.Minute), AgentID: "claude-code", User: f.user.Name, UserID: f.user.UID, Exe: exe},
	}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.Query("agent_processes", []string{"exe"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows %v err %v", rows, err)
	}
	if got, want := filepath.ToSlash(rows[0]["exe"]), "~/.local/bin/claude"; got != want {
		t.Errorf("exe stored as %q, want %q", rows[0]["exe"], want)
	}
}
