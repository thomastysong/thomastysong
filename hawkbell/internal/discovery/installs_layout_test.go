package discovery

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestInstallationsNodeManagers: Claude Code installed with a Node.js
// version manager (asdf, mise, nodenv), under /opt/<node>, or under an npm
// prefix set in an npmrc file is found with its release. A prefix from an
// account's own npmrc is that account's place even outside the home.
func TestInstallationsNodeManagers(t *testing.T) {
	f := newFixture(t)
	f.dir("/home/alice")
	pkg := "/lib/node_modules/" + ccPkg
	put := func(prefix, version string) string {
		f.file(prefix+pkg+"/package.json", ccManifest(version), 0o644)
		return prefix + pkg
	}
	asdf := put("/home/alice/.asdf/installs/nodejs/20.11.0", "2.1.340")
	mise := put("/home/alice/.local/share/mise/installs/node/22.1.0", "2.1.341")
	nodenv := put("/home/alice/.nodenv/versions/18.19.0", "2.1.342")
	ownPrefix := put("/home/alice/.npm-custom", "2.1.343")
	outPrefix := put("/srv/alice-npm", "2.1.344")
	optNode := put("/opt/node22", "2.1.42")
	sysPrefix := put("/srv/npm-global", "2.1.345")
	nvmPrefix := put("/srv/from-nvm", "2.1.346")
	put("/home/alice/.nvm/versions/node/v20.0.0", "2.1.347")
	f.file("/home/alice/.npmrc", "; settings\nprefix = /srv/elsewhere\ncolor=false\nprefix=\"${HOME}/.npm-custom\"\n", 0o600)
	// npm reads the global npmrc of the npm being run: the system one and
	// <prefix>/etc/npmrc of each Node.js found.
	f.file("/etc/npmrc", "prefix=/srv/npm-global\n", 0o644)
	f.file("/home/alice/.nvm/versions/node/v20.0.0/etc/npmrc", "prefix=/srv/from-nvm\n", 0o644)
	// A prefix with a variable npm would resolve at run time is unknown.
	f.file("/opt/node22/etc/npmrc", "prefix=$OTHER/x\n", 0o644)

	o := f.opts(f.user("alice"))
	got, incomplete := installsOf(t, o)
	if incomplete != "" {
		t.Errorf("incomplete = %q", incomplete)
	}
	nvm := "/home/alice/.nvm/versions/node/v20.0.0" + pkg
	wantInstalls(t, got,
		Installation{Path: optNode, Version: "2.1.42"},
		Installation{Path: sysPrefix, Version: "2.1.345"},
		Installation{Home: "/home/alice", Path: asdf, Version: "2.1.340"},
		Installation{Home: "/home/alice", Path: mise, Version: "2.1.341"},
		Installation{Home: "/home/alice", Path: nodenv, Version: "2.1.342"},
		Installation{Home: "/home/alice", Path: ownPrefix, Version: "2.1.343"},
		Installation{Home: "/home/alice", Path: nvm, Version: "2.1.347"},
		Installation{Home: "/home/alice", Path: nvmPrefix, Version: "2.1.346"},
	)

	// The last prefix setting wins, as in npm; one outside the home is
	// still the account's, never machine-wide.
	f.file("/home/alice/.npmrc", "prefix=~/.npm-custom\nprefix=/srv/alice-npm\n", 0o600)
	got, _ = installsOf(t, o)
	found := false
	for _, in := range got {
		if in.Path == outPrefix {
			found = true
			if in.Home != "/home/alice" || in.Version != "2.1.344" {
				t.Errorf("prefix from the account's npmrc = %+v, want alice's 2.1.344", in)
			}
		}
		if in.Path == ownPrefix {
			t.Errorf("an earlier prefix setting was followed: %+v", in)
		}
	}
	if !found {
		t.Errorf("prefix outside the home not searched: %+v", got)
	}
}

// TestInstallationsNpmrcHostile: what an npmrc says cannot make the search
// read a relative path, a variable it cannot resolve, or more than the
// file's first 64 KiB.
func TestInstallationsNpmrcHostile(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"relative", "prefix=srv/rel\n"},
		{"variable", "prefix=$NPM_PREFIX/x\n"},
		{"windows variable", "prefix=%APPDATA%/npm\n"},
		{"other user's tilde", "prefix=~bob/npm\n"},
		{"nul", "prefix=/srv/rel\x00/x\n"},
		{"beyond the cap", strings.Repeat("; padding line\n", 6000) + "prefix=/srv/rel\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.dir("/home/alice")
			f.file("/home/alice/srv/rel/lib/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.300"), 0o644)
			f.file("/srv/rel/lib/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.300"), 0o644)
			f.file("/home/alice/.npmrc", tc.body, 0o600)
			got, _ := installsOf(t, f.opts(f.user("alice")))
			wantInstalls(t, got)
		})
	}
}

// TestInstallationsSearchPath: the PATH of the one account searched is
// looked in as well. What is found there is that account's, a link is
// followed within the directory's own tree only, and with several
// accounts no PATH is used.
func TestInstallationsSearchPath(t *testing.T) {
	f := newFixture(t)
	f.dir("/home/alice")
	f.dir("/home/bob")
	pkg := "/srv/tool/lib/node_modules/" + ccPkg
	f.file(pkg+"/package.json", ccManifest("2.1.200"), 0o644)
	f.file(pkg+"/cli.js", "// stand-in", 0o755)
	f.symlink("/srv/tool/bin/claude", "../lib/node_modules/"+ccPkg+"/cli.js")
	// A link that leads out of its tree is a place without a release.
	f.file("/etc/elsewhere/lib/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.10"), 0o644)
	f.symlink("/srv/t2/bin/claude", "/etc/elsewhere/lib/node_modules/"+ccPkg+"/cli.js")

	o := f.opts(f.user("alice"))
	got, _ := installsOf(t, o)
	wantInstalls(t, got)

	o.SearchPath = []string{"relative/bin", "/srv/tool/bin", "/srv/t2/bin", "/srv/tool/bin", "/nowhere"}
	got, incomplete := installsOf(t, o)
	if incomplete != "" {
		t.Errorf("incomplete = %q", incomplete)
	}
	wantInstalls(t, got,
		Installation{Home: "/home/alice", Path: "/srv/t2/bin/claude"},
		Installation{Home: "/home/alice", Path: pkg, Version: "2.1.200"},
	)

	o = f.opts(f.user("alice"), f.user("bob"))
	o.SearchPath = []string{"/srv/tool/bin"}
	got, _ = installsOf(t, o)
	wantInstalls(t, got)
}

// TestInstallationsAdminOnly: a machine-wide place counts as the
// administrator's only when it and every directory above it belong to the
// administrator and nobody else can write them.
func TestInstallationsAdminOnly(t *testing.T) {
	pkg := "/lib/node_modules/" + ccPkg
	cases := []struct {
		name   string
		prefix string
		prep   func(f *fx, prefix string) bool
		want   bool
	}{
		{"administrator's", "/usr", func(*fx, string) bool { return true }, true},
		{"writable by everyone", "/home/linuxbrew/.linuxbrew", func(f *fx, p string) bool {
			return os.Chmod(f.real(p), 0o777) == nil
		}, false},
		{"directory above writable by everyone", "/opt/homebrew", func(f *fx, p string) bool {
			return os.Chmod(f.real("/opt"), 0o1777) == nil
		}, false},
		{"group writable for another group", "/opt/homebrew", func(f *fx, p string) bool {
			if os.Chmod(f.real(p+"/lib"), 0o775) != nil {
				return false
			}
			if os.Geteuid() == 0 {
				return os.Chown(f.real(p+"/lib"), -1, 1000) == nil
			}
			return os.Getegid() != 0
		}, false},
		{"owned by an account", "/home/linuxbrew/.linuxbrew", func(f *fx, p string) bool {
			if os.Geteuid() != 0 {
				return false
			}
			return os.Chown(f.real(p), 1000, 1000) == nil
		}, false},
		{"manifest owned by an account", "/usr/local", func(f *fx, p string) bool {
			if os.Geteuid() != 0 {
				return false
			}
			return os.Chown(f.real(p+pkg+"/package.json"), 1000, 1000) == nil
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.file(tc.prefix+pkg+"/package.json", ccManifest("2.1.100"), 0o644)
			if !tc.prep(f, tc.prefix) {
				t.Skip("needs to run as root (chown) or with a group other than root's")
			}
			got, _ := installsOf(t, f.opts())
			if len(got) != 1 || got[0].Path != tc.prefix+pkg || got[0].Home != "" {
				t.Fatalf("got %+v, want the machine-wide package only", got)
			}
			if got[0].AdminOnly != tc.want {
				t.Errorf("AdminOnly = %v, want %v", got[0].AdminOnly, tc.want)
			}
		})
	}
}

// TestInstallationsHostRootHomes: under a HostRoot whose account database
// cannot be read, the homes under /home, /Users and /root are still
// searched (their owner stands for the account) and the result says the
// account list may be short; with the database, a home it does not list
// is searched too.
func TestInstallationsHostRootHomes(t *testing.T) {
	f := newFixture(t)
	f.file("/home/dev/.local/share/claude/versions/2.1.200", "ELF", 0o755)
	f.symlink("/home/dev/.local/bin/claude", "/home/dev/.local/share/claude/versions/2.1.200")
	f.file("/Users/mac/.claude/local/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.210"), 0o644)
	f.file("/root/.claude/local/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.220"), 0o644)
	f.dir("/home/.hidden/.claude/local")
	f.dir("/home/lost+found")
	f.symlink("/home/escape", "/etc")
	f.file("/usr/lib/node_modules/"+ccPkg+"/package.json", ccManifest("2.1.340"), 0o644)

	o := f.opts()
	o.Users = nil
	got, incomplete := installsOf(t, o)
	if incomplete == "" || !strings.Contains(incomplete, "/etc/passwd") {
		t.Errorf("no account database: incomplete = %q, want it to say so", incomplete)
	}
	wantInstalls(t, got,
		Installation{Path: "/usr/lib/node_modules/" + ccPkg, Version: "2.1.340"},
		Installation{Home: "/Users/mac", Path: "/Users/mac/.claude/local", Version: "2.1.210"},
		Installation{Home: "/home/dev", Path: "/home/dev/.local/share/claude/versions/2.1.200", Version: "2.1.200"},
		Installation{Home: "/root", Path: "/root/.claude/local", Version: "2.1.220"},
	)

	// With an account database that lists another account only, dev's
	// home is still searched and the list counts as complete; /root is
	// searched only as the database's entry.
	f.dir("/home/alice")
	f.file("/etc/passwd", "root:x:0:0:root:/root:/usr/sbin/nologin\nalice:x:"+f.uid+":"+f.uid+"::/home/alice:/bin/bash\n", 0o644)
	got, incomplete = installsOf(t, o)
	if incomplete != "" {
		t.Errorf("incomplete = %q", incomplete)
	}
	wantInstalls(t, got,
		Installation{Path: "/usr/lib/node_modules/" + ccPkg, Version: "2.1.340"},
		Installation{Home: "/Users/mac", Path: "/Users/mac/.claude/local", Version: "2.1.210"},
		Installation{Home: "/home/dev", Path: "/home/dev/.local/share/claude/versions/2.1.200", Version: "2.1.200"},
	)
}

// TestHostUsers: the accounts of a HostRoot, as a scan of it sees them,
// with nothing read outside the root and at most maxHostUsers listed.
func TestHostUsers(t *testing.T) {
	if _, _, err := HostUsers(context.Background(), Options{Catalog: testCatalog(t)}); err == nil {
		t.Error("HostUsers without a HostRoot: no error")
	}
	f := newFixture(t)
	f.dir("/home/dev")
	f.dir("/root")
	f.symlink("/home/escape", "/home/dev")
	o := f.opts()
	o.Users = nil
	users, partial, err := HostUsers(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if partial == "" {
		t.Error("no account database: partial is empty")
	}
	var homes []string
	for _, u := range users {
		homes = append(homes, u.Home+"="+u.UID)
	}
	if want := "/home/dev=" + f.uid + " /root=" + f.uid; strings.Join(homes, " ") != want {
		t.Errorf("homes = %q, want %q", strings.Join(homes, " "), want)
	}

	f.file("/etc/passwd", "dev:x:4242:4242::/home/dev:/bin/sh\n", 0o644)
	for i := 0; i < maxHostUsers+20; i++ {
		f.dir("/home/u" + strconv.Itoa(i))
	}
	users, partial, err = HostUsers(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if partial != "" {
		t.Errorf("partial = %q", partial)
	}
	if len(users) != maxHostUsers {
		t.Errorf("%d accounts listed, want the cap %d", len(users), maxHostUsers)
	}
	if users[0].Home != "/home/dev" || users[0].UID != "4242" || users[0].Name != "dev" {
		t.Errorf("first account = %+v, want the database's dev", users[0])
	}
	for _, u := range users {
		if u.Home == "/root" {
			t.Error("/root listed although the account database was read")
		}
	}
}
