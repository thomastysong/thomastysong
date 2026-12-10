package privacy

import (
	"reflect"
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The directory a session started in decides as much as the directory it
// is in now: an agent that changed directory is still the same session.
func TestExcludedProjectDir(t *testing.T) {
	p := &Policy{Exclude: Exclusions{Paths: []string{"~/personal/**"}}}
	mk := func(cwd, projectDir string) *event.Event {
		e := event.New(event.KindActivity, event.TypeToolPre, event.SourceHook)
		e.Host = &event.Host{OS: "linux"}
		e.User = &event.User{Name: "bob"}
		e.Session = &event.Session{ID: "s", CWD: cwd}
		if projectDir != "" {
			e.Labels = map[string]string{"project_dir": projectDir}
		}
		return e
	}
	for _, c := range []struct {
		name            string
		cwd, projectDir string
		want            bool
	}{
		{"started inside, now outside", "/tmp", "/home/bob/personal/diary", true},
		{"started inside, now in a subdirectory of another tree", "/srv/build/out", "/home/bob/personal", true},
		{"started outside, now inside", "/home/bob/personal/diary", "/home/bob/work/app", true},
		{"both outside", "/tmp", "/home/bob/work/app", false},
		{"another account's tree", "/tmp", "/home/carol/personal/diary", false},
		{"a name that only starts alike", "/tmp", "/home/bob/personal-finance-app", false},
		{"no project directory", "/tmp", "", false},
		{"no working directory", "", "/home/bob/personal/diary", true},
	} {
		e := mk(c.cwd, c.projectDir)
		if got := p.Excluded(e); got != c.want {
			t.Errorf("%s: Excluded = %v, want %v", c.name, got, c.want)
		}
		if _, _, ok := p.Emit(e); ok == c.want {
			t.Errorf("%s: Emit ok = %v, want %v", c.name, ok, !c.want)
		}
	}
	// Other labels are not directories.
	e := mk("/tmp", "")
	e.Labels = map[string]string{"hook_event": "/home/bob/personal/diary", "end_reason": "/home/bob/personal"}
	if p.Excluded(e) {
		t.Error("a label other than project_dir was matched as a directory")
	}
}

func TestSessionDirs(t *testing.T) {
	e := event.New(event.KindActivity, event.TypeToolPre, event.SourceHook)
	if got := SessionDirs(e); len(got) != 0 {
		t.Errorf("no session: %q", got)
	}
	if got := SessionDirs(nil); len(got) != 0 {
		t.Errorf("nil: %q", got)
	}
	e.Session = &event.Session{CWD: "/w/now"}
	e.Labels = map[string]string{"project_dir": "/w/start", "other": "/w/no"}
	if got, want := SessionDirs(e), []string{"/w/now", "/w/start"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	e.Labels["project_dir"] = "/w/now"
	if got, want := SessionDirs(e), []string{"/w/now"}; !reflect.DeepEqual(got, want) {
		t.Errorf("same directory twice: got %q, want %q", got, want)
	}
}

// ExcludedRemote is how a caller that resolved a directory's repository
// asks about it; it must agree with Excluded on a record carrying the
// remote.
func TestExcludedRemote(t *testing.T) {
	p := &Policy{Exclude: Exclusions{Repos: []string{"github.com/alice/*", "solo/repo"}}}
	for _, c := range []struct {
		name    string
		remotes []string
		want    string
	}{
		{"https", []string{"https://github.com/alice/diary.git"}, "https://github.com/alice/diary.git"},
		{"scp form", []string{"git@github.com:alice/taxes-2026.git"}, "git@github.com:alice/taxes-2026.git"},
		// What a URL carries before the host is not part of the answer: the
		// caller puts the answer on a record.
		{"credentials and port", []string{"https://bob:pw@github.com:8443/Alice/Diary"}, "https://github.com:8443/Alice/Diary"},
		{"token as the user", []string{"https://" + strings.Repeat("t", 12) + "@github.com/alice/diary.git"}, "https://github.com/alice/diary.git"},
		{"an at sign in the path only", []string{"https://github.com/alice/a@b.git"}, "https://github.com/alice/a@b.git"},
		{"second of two", []string{"https://example.com/corp/app.git", "git@github.com:alice/app.git"}, "git@github.com:alice/app.git"},
		{"pattern without a host", []string{"ssh://git@git.corp:2222/solo/repo.git"}, "ssh://git.corp:2222/solo/repo.git"},
		{"another owner", []string{"https://github.com/alicia/diary.git"}, ""},
		{"owner as a repository name", []string{"https://github.com/corp/alice.git"}, ""},
		{"another host", []string{"https://gitlab.com/alice/diary.git"}, ""},
		{"host that only ends alike", []string{"https://evilgithub.com/alice/diary.git"}, ""},
		{"none", nil, ""},
		{"empty strings", []string{"", "  "}, ""},
		{"over-long", []string{"https://github.com/alice/" + strings.Repeat("x", 8192)}, ""},
	} {
		got := p.ExcludedRemote(c.remotes)
		if got != c.want {
			t.Errorf("%s: ExcludedRemote = %q, want %q", c.name, got, c.want)
		}
		if got != "" {
			e := event.New(event.KindActivity, event.TypeToolPre, event.SourceTranscript)
			e.Repo = &event.Repo{Remote: got}
			if !p.Excluded(e) {
				t.Errorf("%s: Excluded disagrees about %q", c.name, got)
			}
		}
	}
	var none *Policy
	if none.ExcludedRemote([]string{"https://github.com/alice/diary.git"}) != "" || (&Policy{}).ExcludedRemote([]string{"https://github.com/alice/diary.git"}) != "" {
		t.Error("no policy, or no excluded repository, excludes nothing")
	}
}
