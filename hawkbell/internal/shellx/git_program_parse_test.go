package shellx

import (
	"slices"
	"strings"
	"testing"
)

// TestGitConfigParamsAsGitWritesThem: GIT_CONFIG_PARAMETERS holds
// single-quoted items, 'key'='value' (git 2.31 and later) or 'key=value',
// with a quote inside written as a shell writes it in single quotes.
func TestGitConfigParamsAsGitWritesThem(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want [][2]string
	}{
		{`'core.pager'='less -R'`, [][2]string{{"core.pager", "less -R"}}},
		{`'core.pager=less -R'`, [][2]string{{"core.pager", "less -R"}}},
		{`'a.b'='1' 'core.editor'='vim'`, [][2]string{{"a.b", "1"}, {"core.editor", "vim"}}},
		{`'alias.x'='!echo '\''hi'\'''`, [][2]string{{"alias.x", "!echo 'hi'"}}},
		{`'core.fsmonitor'=`, [][2]string{{"core.fsmonitor", ""}}},
		{`core.pager=less`, nil},
		{`'unterminated`, nil},
		{``, nil},
	} {
		if got := gitConfigParams(tc.in); !slices.Equal(got, tc.want) {
			t.Errorf("gitConfigParams(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	// The number of items read is bounded.
	if got := gitConfigParams(strings.Repeat(`'a.b'='c' `, 1000)); len(got) != gitRunConfigCap {
		t.Errorf("read %d items, want %d", len(got), gitRunConfigCap)
	}
}

// TestGitPlainCommandsSplitsLikeSh: a value is plain only when sh would
// do nothing to it but split words, drop quotes and backslashes and run a
// pipeline; the result is bounded.
func TestGitPlainCommandsSplitsLikeSh(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want [][]string
	}{
		{`less -R`, [][]string{{"less", "-R"}}},
		{`diff-so-fancy | less --tabs=4 -RFX`, [][]string{{"diff-so-fancy"}, {"less", "--tabs=4", "-RFX"}}},
		{`"C:\Program Files\Notepad++\notepad++.exe" -multiInst`, [][]string{{`C:\Program Files\Notepad++\notepad++.exe`, "-multiInst"}}},
		{`C:/Program\ Files/Git/bin/x.exe get`, [][]string{{"C:/Program Files/Git/bin/x.exe", "get"}}},
		{`'a b'c`, [][]string{{"a bc"}}},
		{`x#y`, [][]string{{"x#y"}}},
	} {
		got, ok := gitPlainCommands(tc.in, false)
		if !ok || !slices.EqualFunc(got, tc.want, slices.Equal[[]string]) {
			t.Errorf("gitPlainCommands(%q) = %q, %v, want %q", tc.in, got, ok, tc.want)
		}
	}
	for _, in := range []string{
		"a; b", "a && b", "a || b", "a > f", "a < f", "a $(b)", "a `b`", "a $HOME", "a *", "a ?", "a [x]",
		"a #c", "a\nb", "a {b}", "a (b)", "| a", `"a`, `'a`, `"a \$b"`, "a\\", "", strings.Repeat("a ", 600),
	} {
		if got, ok := gitPlainCommands(in, false); ok {
			t.Errorf("gitPlainCommands(%q) = %q, want not plain", in, got)
		}
	}
	if _, ok := gitPlainCommands(`meld "$LOCAL" ${REMOTE} $MERGED`, true); !ok {
		t.Error("git's merge tool variables are plain for a tool command")
	}
	if _, ok := gitPlainCommands(`meld "$LOCAL"`, false); ok {
		t.Error("a variable is not plain outside a tool command")
	}
}
