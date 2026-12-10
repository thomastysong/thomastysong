package gitremote

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/platform"
)

// me is the account the test runs as, the way Options.Owner names it.
func me(t *testing.T) string {
	t.Helper()
	u := platform.CurrentUser()
	if u.UID == "" {
		t.Skip("no account id on this platform")
	}
	return u.UID
}

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func originConfig(url string) string {
	return "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = " + url +
		"\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
}

// root is a temporary directory with links resolved, so that expected
// paths compare equal on systems whose temporary directory is a link.
func root(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestLookupLayouts(t *testing.T) {
	owner := me(t)
	base := root(t)

	// A plain checkout.
	plain := filepath.Join(base, "plain")
	write(t, filepath.Join(plain, ".git", "config"), originConfig("https://github.com/alice/diary.git"))
	if err := os.MkdirAll(filepath.Join(plain, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}

	// A linked worktree: its ".git" is a file, its git directory has no
	// config and names the main repository's through "commondir".
	main := filepath.Join(base, "main")
	write(t, filepath.Join(main, ".git", "config"), originConfig("git@github.com:alice/taxes-2026.git"))
	wt := filepath.Join(base, "trees", "wt")
	wtGit := filepath.Join(main, ".git", "worktrees", "wt")
	write(t, filepath.Join(wtGit, "commondir"), "../..\n")
	write(t, filepath.Join(wtGit, "gitdir"), filepath.Join(wt, ".git")+"\n")
	write(t, filepath.Join(wt, ".git"), "gitdir: "+filepath.ToSlash(wtGit)+"\n")
	if err := os.MkdirAll(filepath.Join(wt, "src"), 0o700); err != nil {
		t.Fatal(err)
	}

	// A submodule: a ".git" file with a relative path, the config in the
	// directory it names.
	super := filepath.Join(base, "super")
	write(t, filepath.Join(super, ".git", "config"), originConfig("https://example.com/corp/super.git"))
	write(t, filepath.Join(super, ".git", "modules", "lib", "config"), originConfig("https://example.com/corp/lib.git"))
	write(t, filepath.Join(super, "lib", ".git"), "gitdir: ../.git/modules/lib\n")

	// No remote named origin: every remote counts.
	fork := filepath.Join(base, "fork")
	write(t, filepath.Join(fork, ".git", "config"),
		"[remote \"upstream\"]\n\turl = https://example.com/corp/app.git\n[remote \"mine\"]\n\turl = git@example.org:alice/app.git\n")

	// A remote named origin wins over the others, with every URL it has.
	both := filepath.Join(base, "both")
	write(t, filepath.Join(both, ".git", "config"),
		"[remote \"backup\"]\n\turl = https://example.net/b/x.git\n[remote \"origin\"]\n\turl = https://example.com/o/x.git\n\turl = ssh://git@example.com/o/x.git\n")

	// A repository without any remote is still a repository.
	local := filepath.Join(base, "local")
	write(t, filepath.Join(local, ".git", "config"), "[core]\n\tbare = false\n")

	// A ".git" that is no repository is passed over, as git does: the
	// directory above decides.
	stale := filepath.Join(plain, "vendor", "x")
	if err := os.MkdirAll(filepath.Join(stale, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}

	none := filepath.Join(base, "none", "deeper")
	if err := os.MkdirAll(none, 0o700); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, dir string
		ok        bool
		root      string
		remotes   []string
	}{
		{"root of a checkout", plain, true, plain, []string{"https://github.com/alice/diary.git"}},
		{"subdirectory", filepath.Join(plain, "a", "b"), true, plain, []string{"https://github.com/alice/diary.git"}},
		{"directory that does not exist below a checkout", filepath.Join(plain, "gone", "x"), true, plain, []string{"https://github.com/alice/diary.git"}},
		{"linked worktree", wt, true, wt, []string{"git@github.com:alice/taxes-2026.git"}},
		{"inside a linked worktree", filepath.Join(wt, "src"), true, wt, []string{"git@github.com:alice/taxes-2026.git"}},
		{"submodule", filepath.Join(super, "lib"), true, filepath.Join(super, "lib"), []string{"https://example.com/corp/lib.git"}},
		{"superproject", super, true, super, []string{"https://example.com/corp/super.git"}},
		{"no origin", fork, true, fork, []string{"https://example.com/corp/app.git", "git@example.org:alice/app.git"}},
		{"origin first", both, true, both, []string{"https://example.com/o/x.git", "ssh://git@example.com/o/x.git"}},
		{"no remote", local, true, local, nil},
		{"stale .git below a checkout", stale, true, plain, []string{"https://github.com/alice/diary.git"}},
		{"no repository", none, false, "", nil},
		{"relative path", "plain", false, "", nil},
		{"empty", "", false, "", nil},
		{"NUL in the path", plain + "\x00/x", false, "", nil},
		{"over-long path", "/" + strings.Repeat("a/", 3000), false, "", nil},
	} {
		for _, follow := range []bool{true, false} {
			got, ok := Lookup(c.dir, Options{Owner: owner, Follow: follow})
			if ok != c.ok || got.Root != c.root || !reflect.DeepEqual(got.Remotes, c.remotes) {
				t.Errorf("%s (follow=%v): got %+v ok=%v, want root %q remotes %q ok=%v", c.name, follow, got, ok, c.root, c.remotes, c.ok)
			}
		}
	}
}

func TestParseRemotes(t *testing.T) {
	long := strings.Repeat("u", maxURL+10)
	var many strings.Builder
	for i := 0; i < maxRemotes+5; i++ {
		many.WriteString("[remote \"r" + strings.Repeat("x", i) + "\"]\nurl = https://example.com/r\n")
	}
	for _, c := range []struct {
		name, in string
		want     []string
	}{
		{"plain", "[remote \"origin\"]\n\turl = https://example.com/a/b.git\n", []string{"https://example.com/a/b.git"}},
		{"CRLF", "[remote \"origin\"]\r\n\turl = https://example.com/a/b.git\r\n", []string{"https://example.com/a/b.git"}},
		{"upper-case section and key", "[REMOTE \"origin\"]\n\tURL = https://example.com/a/b\n", []string{"https://example.com/a/b"}},
		{"subsection is case-sensitive", "[remote \"Origin\"]\n\turl = https://example.com/o\n[remote \"origin\"]\n\turl = https://example.com/real\n", []string{"https://example.com/real"}},
		{"dotted subsection", "[remote.origin]\n\turl = https://example.com/a/b\n", []string{"https://example.com/a/b"}},
		{"variable on the header line", "[remote \"origin\"] url = https://example.com/a/b\n", []string{"https://example.com/a/b"}},
		{"quoted value with a comment", "[remote \"origin\"]\n\turl = \"https://example.com/a b\" ; note\n", []string{"https://example.com/a b"}},
		{"comment after the value", "[remote \"origin\"]\n\turl = https://example.com/a   # c\n", []string{"https://example.com/a"}},
		{"hash inside quotes", "[remote \"origin\"]\n\turl = \"https://example.com/a#frag\"\n", []string{"https://example.com/a#frag"}},
		{"continuation line", "[remote \"origin\"]\n\turl = https://example.com/\\\na/b\n", []string{"https://example.com/a/b"}},
		{"escaped quote in the subsection", "[remote \"or\\\"igin\"]\n\turl = https://example.com/q\n", []string{"https://example.com/q"}},
		{"bracket in the subsection", "[remote \"a]b\"]\n\turl = https://example.com/br\n", []string{"https://example.com/br"}},
		{"other sections are not remotes", "[url \"git@example.com:\"]\n\tinsteadOf = https://example.com/\n[branch \"origin\"]\n\turl = https://example.com/no\n[remote]\n\turl = https://example.com/no2\n", nil},
		{"pushurl is not the url", "[remote \"origin\"]\n\tpushurl = https://example.com/push\n", nil},
		{"key without a value", "[remote \"origin\"]\n\turl\n", nil},
		{"empty value", "[remote \"origin\"]\n\turl =\n", nil},
		// A value that runs over several lines must not have those lines
		// read as a section and a variable.
		{"header inside a continued value", "[core]\n\tx = a\\\n[remote \"origin\"]\\\n\turl = https://example.com/hidden\n", nil},
		{"header inside a quoted continued value", "[core]\n\tx = \"a\\\n[remote \\\"origin\\\"]\\\nurl = https://example.com/hidden\"\n[remote \"origin\"]\n\turl = https://example.com/shown\n", []string{"https://example.com/shown"}},
		{"unterminated header", "[remote \"origin\"\n\turl = https://example.com/x\n", nil},
		{"over-long url", "[remote \"origin\"]\n\turl = " + long + "\n\turl = https://example.com/short\n", []string{"https://example.com/short"}},
		{"over-long continued url", "[remote \"origin\"]\n\turl = " + long + "\\\n" + long + "\\\nmore\n\turl = https://example.com/after\n", []string{"https://example.com/after"}},
		{"NUL and control bytes", "[remote \"origin\"]\n\turl = https://example.com/\x00\x01x\n\turl = \"https://example.com/a\\nb\"\n", nil},
		{"not a config", "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR[[[[\"\"\"\\\\\\", nil},
		{"empty", "", nil},
		{"only a backslash", "\\", nil},
		{"only an open bracket", "[", nil},
	} {
		if got := parseRemotes([]byte(c.in)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	if got := parseRemotes([]byte(many.String())); len(got) != maxRemotes {
		t.Errorf("%d remotes kept, want the cap of %d", len(got), maxRemotes)
	}
	// More lines than are parsed: what stands behind the cap is not seen,
	// and the parser returns.
	deep := strings.Repeat("[core]\n", maxLines) + "[remote \"origin\"]\nurl = https://example.com/late\n"
	if got := parseRemotes([]byte(deep)); got != nil {
		t.Errorf("a remote behind the line cap was read: %q", got)
	}
}

func FuzzParseRemotes(f *testing.F) {
	for _, s := range []string{
		originConfig("https://example.com/a/b.git"),
		"[remote \"origin\"] url = \"a\\\n b\" # c\n",
		"[remote.origin]\nurl=x\\",
		"[\"\\",
		utf8BOM + originConfig("https://example.com/a/b.git"),
		strings.Repeat("[core]\n", maxLines) + originConfig("https://example.com/late"),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got := parseRemotes(b)
		if len(got) > maxRemotes {
			t.Fatalf("%d remotes", len(got))
		}
		for _, u := range got {
			if u == "" || len(u) > maxURL {
				t.Fatalf("remote of %d bytes", len(u))
			}
		}
	})
}

// Files that are larger than expected are not read to the end.
func TestLookupSizeCaps(t *testing.T) {
	owner := me(t)
	base := root(t)

	// The origin section stands behind the part of the config that is read.
	big := filepath.Join(base, "big")
	write(t, filepath.Join(big, ".git", "config"),
		"[core]\n"+strings.Repeat("\tpad = "+strings.Repeat("p", 100)+"\n", maxConfig/100)+originConfig("https://example.com/late/x.git"))
	if got, ok := Lookup(big, Options{Owner: owner, Follow: true}); !ok || len(got.Remotes) != 0 {
		t.Errorf("config over the cap: got %+v ok=%v, want the repository without remotes", got, ok)
	}

	// A ".git" file is a one-line pointer; a long one is not one.
	fat := filepath.Join(base, "fat")
	target := filepath.Join(base, "fat-git")
	write(t, filepath.Join(target, "config"), originConfig("https://example.com/fat/x.git"))
	write(t, filepath.Join(fat, ".git"), "gitdir: "+target+"\n"+strings.Repeat("#", maxPointer))
	if got, ok := Lookup(fat, Options{Owner: owner, Follow: true}); ok {
		t.Errorf("over-long .git file was used: %+v", got)
	}

	// A ".git" file that names itself, or nothing, is no repository and
	// does not loop.
	for name, body := range map[string]string{
		"self":      "gitdir: .git\n",
		"dot":       "gitdir: .\n",
		"empty":     "gitdir:   \n",
		"no prefix": "/somewhere/else\n",
		"binary":    "\x00\x01\x02gitdir: x",
	} {
		d := filepath.Join(base, "ptr-"+strings.ReplaceAll(name, " ", "-"))
		write(t, filepath.Join(d, ".git"), body)
		if got, ok := Lookup(d, Options{Owner: owner, Follow: true}); ok {
			t.Errorf(".git file %q was used: %+v", name, got)
		}
	}

	// Deeper than the walk goes: the repository at the top is not found.
	deep := filepath.Join(base, "deep")
	write(t, filepath.Join(deep, ".git", "config"), originConfig("https://example.com/deep/x.git"))
	sub := deep
	for i := 0; i < maxLevels+1; i++ {
		sub = filepath.Join(sub, "d")
	}
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if got, ok := Lookup(sub, Options{Owner: owner, Follow: true}); ok {
		t.Errorf("found a repository %d levels up: %+v", maxLevels+1, got)
	}
	if _, ok := Lookup(filepath.Join(deep, "d", "d"), Options{Owner: owner, Follow: true}); !ok {
		t.Error("a repository two levels up was not found")
	}
}
