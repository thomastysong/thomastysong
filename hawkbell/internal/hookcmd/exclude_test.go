package hookcmd

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thomastysong/thomastysong/hawkbell/internal/spool"
)

// exclEnv is the hook's process context with the given agent variables and
// no others: the tests may themselves run under an agent whose session id
// and project directory are in the environment.
func exclEnv(vars map[string]string) Env {
	env := OSEnv()
	env.Getenv = func(k string) string {
		if v, ok := vars[k]; ok {
			return v
		}
		for _, m := range markerVars {
			if k == m {
				return ""
			}
		}
		return os.Getenv(k)
	}
	return env
}

// toolPayload is a Claude Code PreToolUse payload; an empty cwd leaves the
// field out.
func toolPayload(session, cwd, command string) []byte {
	m := map[string]any{
		"session_id": session, "hook_event_name": "PreToolUse", "permission_mode": "default",
		"tool_name": "Bash", "tool_input": map[string]any{"command": command}, "tool_use_id": "toolu_" + session,
	}
	if cwd != "" {
		m["cwd"] = cwd
	}
	b, _ := json.Marshal(m)
	return b
}

// realTemp is a temporary directory with links resolved, as an agent
// reports its working directory.
func realTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	mkdirs(t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func gitConfig(url string) string {
	return "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = " + url + "\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
}

func yamlList(items ...string) string {
	q := make([]string, len(items))
	for i, s := range items {
		q[i] = strconv.Quote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// run sends one payload through the worker and returns how many records
// the spool gained.
func (s *sandbox) gained(t *testing.T, env Env, agent string, payload []byte) int {
	t.Helper()
	before := len(s.lines(t))
	r := s.worker(t, env, agent, payload)
	if r.code != 0 || len(r.stderr) != 0 {
		t.Fatalf("exit %d stderr %q", r.code, r.stderr)
	}
	return len(s.lines(t)) - before
}

// privacy.exclude.repos: the hook finds the repository of the session's
// directory by itself. Nothing else tells it; hook payloads name no remote.
func TestExcludedRepository(t *testing.T) {
	base := realTemp(t)
	s := newSandbox(t, cfgObserve+"  exclude:\n    repos: [\"github.com/alice/*\"]\n")

	diary := filepath.Join(base, "src", "diary")
	writeFile(t, filepath.Join(diary, ".git", "config"), gitConfig("https://github.com/alice/diary.git"))
	taxes := filepath.Join(base, "src", "taxes")
	writeFile(t, filepath.Join(taxes, ".git", "config"), gitConfig("git@github.com:alice/taxes-2026.git"))
	forms := filepath.Join(taxes, "2026", "forms")
	// A linked worktree of the second repository, outside its tree.
	wt := filepath.Join(base, "trees", "wt")
	wtGit := filepath.Join(taxes, ".git", "worktrees", "wt")
	writeFile(t, filepath.Join(wtGit, "commondir"), "../..\n")
	writeFile(t, filepath.Join(wt, ".git"), "gitdir: "+filepath.ToSlash(wtGit)+"\n")
	// Neighbours that must stay monitored.
	corp := filepath.Join(base, "src", "corp-app")
	writeFile(t, filepath.Join(corp, ".git", "config"), gitConfig("https://github.com/corp/alice.git"))
	plain := filepath.Join(base, "src", "no-repository")
	other := filepath.Join(base, "elsewhere")
	mkdirs(t, forms, plain, other, filepath.Join(wt, "pkg"))
	// A checkout reached through a link.
	link := filepath.Join(base, "notes")
	if err := os.Symlink(diary, link); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}

	for i, c := range []struct {
		name, cwd, projectDir string
		want                  int
	}{
		{"root of the checkout, https remote", diary, "", 0},
		{"subdirectory, scp-form remote", forms, "", 0},
		{"linked worktree", wt, "", 0},
		{"inside a linked worktree", filepath.Join(wt, "pkg"), "", 0},
		{"checkout behind a link", link, "", 0},
		{"started in the checkout, now elsewhere", other, diary, 0},
		{"repository of another owner", corp, "", 1},
		{"no repository", plain, "", 1},
		{"started in another owner's repository, now elsewhere", other, corp, 1},
	} {
		env := exclEnv(map[string]string{"CLAUDE_PROJECT_DIR": c.projectDir})
		got := s.gained(t, env, "claude-code", toolPayload("s-repo-"+strconv.Itoa(i), c.cwd, "echo hello"))
		if got != c.want {
			t.Errorf("%s: %d records, want %d", c.name, got, c.want)
		}
	}
}

// A repository the hook cannot make sense of excludes nothing and never
// holds the hook: the files are the account's and may be anything.
func TestExcludedRepositoryHostile(t *testing.T) {
	base := realTemp(t)
	s := newSandbox(t, cfgObserve+"  exclude:\n    repos: [\"github.com/alice/*\"]\n")
	cases := map[string]func(dir string){
		"config is a directory": func(dir string) { mkdirs(t, filepath.Join(dir, ".git", "config")) },
		"config is binary": func(dir string) {
			writeFile(t, filepath.Join(dir, ".git", "config"), "\x00\xff[remote \"origin\"\n\x00url")
		},
		"origin behind the part of the config that is read": func(dir string) {
			writeFile(t, filepath.Join(dir, ".git", "config"), "[core]\n"+strings.Repeat("\tpad = "+strings.Repeat("p", 120)+"\n", 5000)+gitConfig("https://github.com/alice/late.git"))
		},
		".git file names itself": func(dir string) { writeFile(t, filepath.Join(dir, ".git"), "gitdir: .git\n") },
		".git file is over-long": func(dir string) {
			writeFile(t, filepath.Join(dir, "elsewhere", "config"), gitConfig("https://github.com/alice/x.git"))
			writeFile(t, filepath.Join(dir, ".git"), "gitdir: elsewhere\n"+strings.Repeat("x", 8192))
		},
		"remote of another host that only ends alike": func(dir string) {
			writeFile(t, filepath.Join(dir, ".git", "config"), gitConfig("https://evilgithub.com/alice/x.git"))
		},
	}
	i := 0
	for name, setup := range cases {
		i++
		dir := filepath.Join(base, "h"+strconv.Itoa(i))
		mkdirs(t, dir)
		setup(dir)
		t0 := time.Now()
		if got := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-hostile-"+strconv.Itoa(i), dir, "echo hello")); got != 1 {
			t.Errorf("%s: %d records, want 1", name, got)
		}
		if d := time.Since(t0); d > 5*time.Second {
			t.Errorf("%s: the hook took %v", name, d)
		}
	}
}

// Once a record of a session is excluded, the session is: later records
// are dropped whatever directory they name, and also when they name none.
func TestExcludedSessionStaysExcluded(t *testing.T) {
	base := realTemp(t)
	tree := filepath.Join(base, "personal")
	diary := filepath.Join(tree, "diary")
	other := filepath.Join(base, "work")
	mkdirs(t, diary, other)
	s := newSandbox(t, cfgObserve+"  exclude:\n    paths: "+yamlList(tree+"/**")+"\n")
	env := exclEnv(nil)
	send := func(agent, session, cwd string) int {
		t.Helper()
		return s.gained(t, env, agent, toolPayload(session, cwd, "echo hello"))
	}

	if n := send("claude-code", "s-1", diary); n != 0 {
		t.Fatalf("a record inside the excluded tree: %d", n)
	}
	if n := send("claude-code", "s-1", other); n != 0 {
		t.Errorf("after the session left the excluded tree: %d records, want 0", n)
	}
	if n := send("claude-code", "s-1", ""); n != 0 {
		t.Errorf("a payload without cwd of the excluded session: %d records, want 0", n)
	}
	// A payload that does not parse still names its session.
	cut := []byte(`{"session_id":"s-1","cwd":` + strconv.Quote(other) + `,"hook_event_name":"PreToolUse","tool_input":{"command":"echo`)
	if n := s.gained(t, env, "claude-code", cut); n != 0 {
		t.Errorf("an unparsable payload of the excluded session: %d records, want 0", n)
	}
	// Neighbours: another session in the same directory, the same session
	// id under another agent, and a session without an id.
	if n := send("claude-code", "s-2", other); n != 1 {
		t.Errorf("another session outside the tree: %d records, want 1", n)
	}
	if n := send("gemini-cli", "s-1", other); n != 1 {
		t.Errorf("the same session id of another agent: %d records, want 1", n)
	}
	if n := send("claude-code", "", diary); n != 0 {
		t.Errorf("a record without a session id inside the tree: %d records, want 0", n)
	}
	if n := send("claude-code", "", other); n != 1 {
		t.Errorf("a record without a session id outside the tree: %d records, want 1", n)
	}

	// What is kept about the excluded session names neither the session
	// nor the directory.
	state, _ := filepath.Glob(filepath.Join(s.spool, "state", "*"))
	for _, f := range state {
		b, _ := os.ReadFile(f)
		if strings.Contains(f, "s-1") || strings.Contains(string(b), "s-1") || strings.Contains(string(b), "personal") {
			t.Errorf("%s names the excluded session or its directory: %q", f, b)
		}
	}
}

// The directory a session started in counts, wherever the agent is now.
func TestExcludedByProjectDir(t *testing.T) {
	base := realTemp(t)
	tree := filepath.Join(base, "personal")
	diary := filepath.Join(tree, "diary")
	other := filepath.Join(base, "work")
	mkdirs(t, diary, other)
	s := newSandbox(t, cfgObserve+"  exclude:\n    paths: "+yamlList(tree+"/**")+"\n")

	in := exclEnv(map[string]string{"CLAUDE_PROJECT_DIR": diary})
	if n := s.gained(t, in, "claude-code", toolPayload("s-p1", other, "echo hello")); n != 0 {
		t.Errorf("started in the excluded tree, cwd outside: %d records, want 0", n)
	}
	// The same session later, from a hook that is not told the project
	// directory.
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-p1", other, "echo hello")); n != 0 {
		t.Errorf("later record of that session: %d records, want 0", n)
	}
	out := exclEnv(map[string]string{"CLAUDE_PROJECT_DIR": other})
	if n := s.gained(t, out, "claude-code", toolPayload("s-p2", other, "echo hello")); n != 1 {
		t.Errorf("started outside the tree: %d records, want 1", n)
	}
	// Cursor names the project in workspace_roots.
	cursor := func(session string, roots ...string) []byte {
		b, _ := json.Marshal(map[string]any{
			"conversation_id": session, "generation_id": "g", "workspace_roots": roots, "cursor_version": "2.4.1",
			"hook_event_name": "beforeShellExecution", "command": "echo hello", "cwd": other,
		})
		return b
	}
	if n := s.gained(t, exclEnv(nil), "cursor", cursor("s-c1", other, diary)); n != 0 {
		t.Errorf("Cursor workspace root inside the excluded tree: %d records, want 0", n)
	}
	if n := s.gained(t, exclEnv(nil), "cursor", cursor("s-c2", other)); n != 1 {
		t.Errorf("Cursor workspace outside the tree: %d records, want 1", n)
	}
	// Another agent's payload is not searched for that field.
	var m map[string]any
	_ = json.Unmarshal(toolPayload("s-p3", other, "echo hello"), &m)
	m["workspace_roots"] = []string{diary}
	forged, _ := json.Marshal(m)
	if n := s.gained(t, exclEnv(nil), "claude-code", forged); n != 1 {
		t.Errorf("workspace_roots in a Claude Code payload: %d records, want 1", n)
	}
}

// Paths are matched as the account's process sees them: a directory
// reached through a link is the directory, and an excluded path that is
// itself a link excludes what it leads to.
func TestExcludedThroughLinks(t *testing.T) {
	base := realTemp(t)
	realDir := filepath.Join(base, "disk2", "personal")
	diary := filepath.Join(realDir, "diary")
	other := filepath.Join(base, "work")
	lookalike := filepath.Join(base, "disk2", "personal-finance-app")
	mkdirs(t, diary, other, lookalike)
	// The operator excluded the name people use; it is a link to another disk.
	named := filepath.Join(base, "home", "personal")
	mkdirs(t, filepath.Dir(named))
	if err := os.Symlink(realDir, named); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	// A second way into the excluded directory.
	notes := filepath.Join(other, "notes")
	if err := os.Symlink(diary, notes); err != nil {
		t.Fatal(err)
	}
	// A link that leads nowhere, and one that leads out of the tree.
	dangling := filepath.Join(other, "dangling")
	_ = os.Symlink(filepath.Join(base, "gone"), dangling)
	outward := filepath.Join(other, "outward")
	_ = os.Symlink(lookalike, outward)

	s := newSandbox(t, cfgObserve+"  exclude:\n    paths: "+yamlList(named+"/**")+"\n")
	for i, c := range []struct {
		name, cwd string
		want      int
	}{
		{"by the excluded name", filepath.Join(named, "diary"), 0},
		{"by the physical path the agent reports", diary, 0},
		{"through another link", notes, 0},
		{"a directory that only starts alike", lookalike, 1},
		{"a link to a directory outside", outward, 1},
		{"a dangling link", dangling, 1},
		{"a directory that does not exist", filepath.Join(other, "gone", "x"), 1},
		{"outside", other, 1},
	} {
		if got := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-link-"+strconv.Itoa(i), c.cwd, "echo hello")); got != c.want {
			t.Errorf("%s: %d records, want %d", c.name, got, c.want)
		}
	}
}

// An excluded session gets no guard decision either, also after it left
// the excluded directory: the hook does not look at its content.
func TestExcludedSessionGetsNoDecision(t *testing.T) {
	base := realTemp(t)
	tree := filepath.Join(base, "personal")
	other := filepath.Join(base, "work")
	mkdirs(t, tree, other)
	s := newSandbox(t, cfgGuard+"privacy:\n  exclude:\n    paths: "+yamlList(tree)+"\n")
	// Control: outside the tree the marker command is blocked.
	if r := s.worker(t, exclEnv(nil), "claude-code", toolPayload("s-g0", other, "hawkbell-test-block x")); !strings.Contains(string(r.stdout), "deny") {
		t.Fatalf("control: no block outside the excluded tree: %s", r.stdout)
	}
	before := len(s.lines(t))
	for _, cwd := range []string{tree, other} {
		r := s.worker(t, exclEnv(nil), "claude-code", toolPayload("s-g1", cwd, "hawkbell-test-block x"))
		if r.code != 0 || len(r.stdout) != 0 || len(r.stderr) != 0 {
			t.Errorf("cwd %s: exit %d reply %q stderr %q, want an empty reply", cwd, r.code, r.stdout, r.stderr)
		}
	}
	if n := len(s.lines(t)) - before; n != 0 {
		t.Errorf("%d records of the excluded session", n)
	}
}

// The note that a session is excluded is refreshed while the session goes
// on, so that it outlives retention.spool as long as the session does.
func TestExcludedSessionNoteIsRefreshed(t *testing.T) {
	base := realTemp(t)
	tree := filepath.Join(base, "personal")
	other := filepath.Join(base, "work")
	mkdirs(t, tree, other)
	s := newSandbox(t, cfgObserve+"  exclude:\n    paths: "+yamlList(tree)+"\n")
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-r1", tree, "echo hello")); n != 0 {
		t.Fatalf("%d records inside the tree", n)
	}
	w, err := spool.OpenWriter(s.spool)
	if err != nil {
		t.Fatal(err)
	}
	b, ok := w.LoadState(excludedStateAgent("claude-code"), "s-r1")
	if !ok {
		t.Fatal("no note for the excluded session")
	}
	written, err := strconv.ParseInt(string(b), 10, 64)
	if err != nil || time.Since(time.Unix(written, 0)) > time.Minute {
		t.Fatalf("note %q is not the time it was written", b)
	}
	// An old note is still honoured, and written again.
	old := strconv.FormatInt(time.Now().Add(-3*time.Hour).Unix(), 10)
	if err := w.SaveState(excludedStateAgent("claude-code"), "s-r1", []byte(old)); err != nil {
		t.Fatal(err)
	}
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-r1", other, "echo hello")); n != 0 {
		t.Errorf("%d records after the note aged", n)
	}
	if b, _ := w.LoadState(excludedStateAgent("claude-code"), "s-r1"); string(b) == old {
		t.Error("an old note was not refreshed")
	}
	// A fresh one is left alone, also by a record that is excluded on its
	// own: no write per hook call.
	fresh := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	if err := w.SaveState(excludedStateAgent("claude-code"), "s-r1", []byte(fresh)); err != nil {
		t.Fatal(err)
	}
	for _, cwd := range []string{other, tree} {
		if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-r1", cwd, "echo hello")); n != 0 {
			t.Errorf("%d records with a fresh note", n)
		}
	}
	if b, _ := w.LoadState(excludedStateAgent("claude-code"), "s-r1"); string(b) != fresh {
		t.Error("a fresh note was rewritten")
	}
	// A note with anything else in it still means "excluded": the file's
	// presence is the fact, its content only the age.
	if err := w.SaveState(excludedStateAgent("claude-code"), "s-r1", []byte("\x00garbage")); err != nil {
		t.Fatal(err)
	}
	if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-r1", other, "echo hello")); n != 0 {
		t.Errorf("%d records with an unreadable note", n)
	}
}

// Without an exclusion that names paths or repositories the hook keeps no
// notes and looks for none.
func TestNoExclusionNoNotes(t *testing.T) {
	base := realTemp(t)
	for _, cfg := range []string{cfgObserve, cfgObserve + "  exclude:\n    users: [someone-else]\n"} {
		s := newSandbox(t, cfg)
		if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-n1", base, "echo hello")); n != 1 {
			t.Fatalf("%d records", n)
		}
		w, err := spool.OpenWriter(s.spool)
		if err != nil {
			t.Fatal(err)
		}
		// Even a note left by an earlier configuration is not honoured.
		if err := w.SaveState(excludedStateAgent("claude-code"), "s-n1", []byte("1")); err != nil {
			t.Fatal(err)
		}
		if n := s.gained(t, exclEnv(nil), "claude-code", toolPayload("s-n1", base, "echo hello")); n != 1 {
			t.Errorf("a stale note excluded a session although nothing is excluded: %d records", n)
		}
	}
}

func TestTopLevelStringList(t *testing.T) {
	long := strings.Repeat("d", maxScanValue+1)
	for _, c := range []struct {
		name, in string
		want     []string
	}{
		{"plain", `{"workspace_roots":["/a","/b"],"cwd":"/c"}`, []string{"/a", "/b"}},
		{"after other values", `{"a":{"workspace_roots":["/no"]},"n":1,"s":"x","l":[1,[2]],"workspace_roots":["/a"]}`, []string{"/a"}},
		{"escapes", `{"workspace_roots":["C:\\Users\\b\\p","/a\u002fb"]}`, []string{`C:\Users\b\p`, "/a/b"}},
		{"byte order mark and blanks", "\xef\xbb\xbf \n{ \"workspace_roots\" : [ \"/a\" , \"/b\" ] }", []string{"/a", "/b"}},
		{"other element types are skipped", `{"workspace_roots":[1,null,{"x":["/no"]},["/no"],true,"/a"]}`, []string{"/a"}},
		{"nested key does not count", `{"x":{"workspace_roots":["/no"]}}`, nil},
		{"a string is not a list", `{"workspace_roots":"/no"}`, nil},
		{"an object is not a list", `{"workspace_roots":{"0":"/no"}}`, nil},
		{"last one wins", `{"workspace_roots":["/first"],"workspace_roots":["/last"]}`, []string{"/last"}},
		{"over-long element", `{"workspace_roots":["` + long + `","/a"]}`, []string{"/a"}},
		{"cut inside the list", `{"workspace_roots":["/a","/b`, []string{"/a"}},
		{"cut after the key", `{"workspace_roots":`, nil},
		{"unterminated list", `{"workspace_roots":["/a",`, []string{"/a"}},
		{"garbage in the list", `{"workspace_roots":[}}}}"/a"]`, nil},
		{"garbage, then an element", `{"workspace_roots":[}}}} , "/a"]`, []string{"/a"}},
		{"not an object", `["workspace_roots",["/no"]]`, nil},
		{"empty", ``, nil},
	} {
		got := topLevelStringList([]byte(c.in), "workspace_roots", 4)
		if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	many := `{"workspace_roots":[` + strings.Repeat(`"/d",`, 1000) + `"/d"]}`
	if got := topLevelStringList([]byte(many), "workspace_roots", 4); len(got) != 4 {
		t.Errorf("%d elements, want the cap of 4", len(got))
	}
	// Deep nesting inside the list is skipped without recursion.
	deep := `{"workspace_roots":[` + strings.Repeat("[", 200000) + strings.Repeat("]", 200000) + `,"/a"]}`
	if got := topLevelStringList([]byte(deep), "workspace_roots", 4); len(got) != 1 || got[0] != "/a" {
		t.Errorf("deep nesting: %q", got)
	}
}

func TestLeadingDir(t *testing.T) {
	sep := string(filepath.Separator)
	// An absolute home on every system: on Windows a path without a drive
	// is not absolute, and a home that is not absolute is no home.
	home := filepath.Join(filepath.VolumeName(os.TempDir())+sep+"data", "homes", "bob")
	cases := []struct {
		glob             string
		lead, rest       string
		tilde, anchoredD bool
	}{
		{"~/personal/**", filepath.Join(home, "personal"), "**", true, true},
		{"~", home, "", true, true},
		{"~/a/b", filepath.Join(home, "a", "b"), "", true, true},
		{"/work/clients/*/secret", filepath.Join(sep+"work", "clients"), "*/secret", false, true},
		{"/work//./x/", filepath.Join(sep+"work", "x"), "", false, true},
		{`\work\x\**`, filepath.Join(sep+"work", "x"), "**", false, true},
		{"/**/x", "", "", false, false},
		{"/", "", "", false, false},
		{"**/x", "", "", false, false},
		{"scratch", "", "", false, false},
		{"/work/../etc", "", "", false, false},
		{"", "", "", false, false},
		{"~other/x", "", "", false, false},
	}
	if runtime.GOOS == "windows" {
		cases = append(cases, struct {
			glob             string
			lead, rest       string
			tilde, anchoredD bool
		}{"C:/x/**", `C:\x`, "**", false, true})
	}
	for _, c := range cases {
		lead, rest, tilde, ok := leadingDir(c.glob, home)
		if ok != c.anchoredD || lead != c.lead || rest != c.rest || tilde != c.tilde {
			t.Errorf("%q: got lead %q rest %q tilde %v ok %v, want %q %q %v %v", c.glob, lead, rest, tilde, ok, c.lead, c.rest, c.tilde, c.anchoredD)
		}
	}
	if _, _, _, ok := leadingDir("~/x", ""); ok {
		t.Error("a ~ pattern without a known home has no leading directory")
	}
	if _, _, _, ok := leadingDir("~/x", "relative/home"); ok {
		t.Error("a relative home is not a home")
	}
}

// A pattern keeps its meaning under the other name: what follows the
// leading directory is carried over, and a directory whose name holds a
// pattern character is not turned into a pattern.
func TestLinkedGlobs(t *testing.T) {
	base := realTemp(t)
	realDir := filepath.Join(base, "disk2", "personal")
	odd := filepath.Join(base, "disk2", "odd[1]")
	mkdirs(t, realDir, odd)
	named := filepath.Join(base, "personal")
	oddLink := filepath.Join(base, "oddlink")
	if err := os.Symlink(realDir, named); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
	if err := os.Symlink(odd, oddLink); err != nil {
		t.Fatal(err)
	}
	in := []string{named + "/*/drafts", oddLink + "/**", filepath.Join(base, "gone") + "/**", "scratch", realDir}
	got := linkedGlobs(in, "")
	want := append(append([]string(nil), in...), realDir+"/*/drafts")
	if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
		t.Errorf("got %q\nwant %q", got, want)
	}
	// The home as the OS reports it, when it is not where the policy
	// would look for it.
	home := filepath.Join(base, "homes", "bob")
	mkdirs(t, home)
	got = linkedGlobs([]string{"~/private/**"}, home)
	if len(got) != 2 || got[1] != home+"/private/**" {
		t.Errorf("home pattern: %q", got)
	}
	// Not without bound.
	many := make([]string, 4*maxLinkedGlobs)
	for i := range many {
		many[i] = named
	}
	if got := linkedGlobs(many, ""); len(got) != len(many)+maxLinkedGlobs {
		t.Errorf("%d patterns from %d", len(got), len(many))
	}
}
