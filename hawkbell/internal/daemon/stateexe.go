package daemon

import (
	"path"
	"runtime"
	"strings"

	"github.com/thomastysong/thomastysong/hawkbell/internal/config"
	"github.com/thomastysong/thomastysong/hawkbell/internal/engine"
	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
	"github.com/thomastysong/thomastysong/hawkbell/internal/privacy"
	"github.com/thomastysong/thomastysong/hawkbell/internal/state"
)

// exeRenderer renders the executable path of an agent process for the
// state database the way the privacy stage renders process.exe in a
// shipped record (privacy.Policy.HomePath): the acting account's home as
// "~" and, with pseudonyms, no account name in another home either. The
// table is read by osquery and Fleet and must not show more than the
// outbox does.
//
// The store is handed the account as the table shows it, which with
// pseudonyms on is the pseudonym, or nothing when there is no key. The
// privacy stage needs the name from before that. It is found from the path
// itself: the account whose home the path lies in, when that account is
// the one the row carries.
type exeRenderer struct {
	pol   *privacy.Policy // its own copy: HomeOf is set on it
	users *userSet
	goos  string
}

func newExeRenderer(cfg *config.Config, users *userSet) (*exeRenderer, error) {
	pol, err := engine.PolicyFromConfig(cfg)
	if err != nil {
		return nil, err
	}
	r := &exeRenderer{pol: pol, users: users, goos: runtime.GOOS}
	pol.HomeOf = r.homeOf
	return r, nil
}

// homeOf is the policy's HomeOf: user is an account name, or an id for an
// account whose name is not known.
func (r *exeRenderer) homeOf(user string) string { return r.users.homeOf(user, user) }

// render is the store's renderer (state.Store.SetExeRenderer).
func (r *exeRenderer) render(user, userID, exe string) string {
	if exe == "" {
		return ""
	}
	// The path comes from the kernel and is canonical. Should one ever
	// arrive with "." or ".." in it, the home it really points into must
	// still be recognised.
	if strings.HasPrefix(exe, "/") && strings.Contains(exe, "/.") {
		exe = path.Clean(exe)
	}
	return r.pol.HomePath(exe, r.account(user, userID, exe), r.goos)
}

// account returns the account to render the path for, as the privacy
// stage wants it: the name from before pseudonymization, or "" when the
// path is not in the home of the row's account.
func (r *exeRenderer) account(user, userID, exe string) string {
	if !r.pol.PseudonymizeUsers {
		// The row holds the account as it is: the name, or the id when
		// the name is not known.
		if user != "" {
			return user
		}
		return userID
	}
	owner, listed := r.homeOwner(exe)
	name := owner.Name
	if name == "" {
		name = owner.UID
	}
	if !listed {
		name = conventionAccount(exe, r.goos)
	}
	if name == "" {
		return ""
	}
	if user == "" && userID == "" {
		// Pseudonyms without a key: the account was removed from the row,
		// and the path must not bring a name back. Nothing says whose
		// process it is, so the home it runs from is rendered as its own.
		return name
	}
	if ps := r.pol.Pseudonym(name); ps != "" && (user == ps || userID == ps) {
		return name
	}
	if listed && owner.UID != "" {
		// An account known by id only is pseudonymized by its id.
		if ps := r.pol.Pseudonym(owner.UID); ps != "" && userID == ps {
			return name
		}
	}
	return ""
}

// homeOwner returns the listed account whose home directory exe lies in,
// the longest home when several match.
func (r *exeRenderer) homeOwner(exe string) (platform.UserHome, bool) {
	fold := r.goos == "darwin" || r.goos == "windows"
	norm := func(s string) string {
		s = strings.ReplaceAll(s, `\`, "/")
		if fold {
			s = strings.ToLower(s)
		}
		return s
	}
	p := norm(exe)
	var best platform.UserHome
	bestLen := 0
	for _, u := range r.users.all() {
		h := strings.TrimRight(norm(u.Home), "/")
		if len(h) < 2 || len(h) <= bestLen || !strings.HasPrefix(p, h) {
			continue
		}
		if len(p) > len(h) && p[len(h)] != '/' {
			continue // /home/bobby is not in /home/bob
		}
		best, bestLen = u, len(h)
	}
	return best, bestLen > 0
}

// conventionAccount is the account a path names by the operating system's
// convention for home directories (/home/<name>, /Users/<name>,
// X:\Users\<name>, /root), for accounts the daemon has not listed, such as
// directory accounts. "" when the path follows none of them.
func conventionAccount(exe, goos string) string {
	p := strings.ReplaceAll(exe, `\`, "/")
	if len(p) > 2 && p[1] == ':' {
		p = p[2:]
	}
	parts := strings.SplitN(p, "/", 4)
	if len(parts) < 3 || parts[0] != "" {
		return ""
	}
	switch strings.ToLower(parts[1]) {
	case "home", "users":
		return parts[2]
	case "root":
		if goos == "linux" {
			return "root"
		}
	}
	return ""
}

// useStore takes the opened state database into use. The renderer goes in
// before anything can write a process row.
func (d *daemon) useStore(st *state.Store) error {
	r, err := newExeRenderer(d.cfg, d.users)
	if err != nil {
		return err
	}
	st.SetExeRenderer(r.render)
	d.store = st
	return nil
}
