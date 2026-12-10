package privacy

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// URLs lose their userinfo in every profile and in every field: the
// password, and the user name with it (an account name on an internal
// service is personal data, and "user:" beside a redacted password says
// whose password it was).

func TestMaskURLUserinfo(t *testing.T) {
	const pw = "[REDACTED:basic_auth_url:0a1b2c3d]"
	cases := []struct{ name, in, want string }{
		{"user and redacted password", "https://jdoe:" + pw + "@intranet.example.org/reports/q3", "https://" + pw + "@intranet.example.org/reports/q3"},
		{"user alone", "see https://nadia@files.example.net/x.tgz for it", "see https://[REDACTED:basic_auth_url:" + unkeyedFP("nadia") + "]@files.example.net/x.tgz for it"},
		{"undetected password", "postgres://app:app@db.internal/prod", "postgres://[REDACTED:basic_auth_url:" + unkeyedFP("app:app") + "]@db.internal/prod"},
		{"marker only", "https://" + pw + "@h.example/a", "https://" + pw + "@h.example/a"},
		{"keyed marker only", "https://[REDACTED:basic_auth_url:hmac=0a1b2c3d]@h.example/a", "https://[REDACTED:basic_auth_url:hmac=0a1b2c3d]@h.example/a"},
		{"marker without fingerprint", "https://[REDACTED:basic_auth_url]@h.example/a", "https://[REDACTED:basic_auth_url]@h.example/a"},
		{"two urls", "a ftp://u1@h1.example/x b ws://u2:" + pw + "@h2.example c",
			"a ftp://[REDACTED:basic_auth_url:" + unkeyedFP("u1") + "]@h1.example/x b ws://" + pw + "@h2.example c"},
		{"at sign in the password", "https://u:p@ss@h.example/", "https://[REDACTED:basic_auth_url:" + unkeyedFP("u:p@ss") + "]@h.example/"},
		{"ipv6 host", "http://u@[::1]:8080/x", "http://[REDACTED:basic_auth_url:" + unkeyedFP("u") + "]@[::1]:8080/x"},
		{"quoted", `clone "ssh://git@github.com/acme/app.git" now`, `clone "ssh://[REDACTED:basic_auth_url:` + unkeyedFP("git") + `]@github.com/acme/app.git" now`},
		// Left as written.
		{"no userinfo", "https://example.org/a?b=c", "https://example.org/a?b=c"},
		{"at sign in the path", "https://example.org/users/bob@example.org", "https://example.org/users/bob@example.org"},
		{"at sign in the query", "https://example.org/?mail=bob@example.org", "https://example.org/?mail=bob@example.org"},
		{"at sign in the fragment", "https://example.org/#bob@example.org", "https://example.org/#bob@example.org"},
		{"mail address after a url", "see http://localhost:8080 or mail bob@example.org", "see http://localhost:8080 or mail bob@example.org"},
		{"ssh target", "ssh deploy@10.0.0.5 uptime", "ssh deploy@10.0.0.5 uptime"},
		{"scp style remote", "git@github.com:acme/app.git", "git@github.com:acme/app.git"},
		{"variable reference", "https://$GH_TOKEN@github.com/acme/app", "https://$GH_TOKEN@github.com/acme/app"},
		{"braced references", "https://${USER}:${PASS}@h.example/", "https://${USER}:${PASS}@h.example/"},
		{"nothing after the at sign", `re.match("^\w+://[^@]+@", s)`, `re.match("^\w+://[^@]+@", s)`},
		{"no scheme", "://u@h.example", "://u@h.example"},
		{"empty userinfo", "https://@h.example/", "https://@h.example/"},
		{"file url", "file:///home/bob@work/x", "file:///home/bob@work/x"},
		{"empty", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := maskURLUserinfo(c.in)
			if got != c.want {
				t.Errorf("maskURLUserinfo(%q)\n got %q\nwant %q", c.in, got, c.want)
			}
			if again := maskURLUserinfo(got); again != got {
				t.Errorf("not stable: %q -> %q", got, again)
			}
		})
	}
}

func TestMaskURLUserinfoHostile(t *testing.T) {
	for name, in := range map[string]string{
		"many schemes":       strings.Repeat("a://", 200000),
		"many at signs":      "https://" + strings.Repeat("@", 500000) + "h",
		"long userinfo":      "https://" + strings.Repeat("u", 500000) + "@h.example/",
		"unterminated":       "https://u@",
		"only separators":    "://://://@@@",
		"marker in userinfo": "https://u:[REDACTED:x" + strings.Repeat("y", 300) + "@h.example/",
		"bad utf-8":          "https://\xff\xfe@h.example/",
	} {
		t.Run(name, func(t *testing.T) {
			out := maskURLUserinfo(in)
			if again := maskURLUserinfo(out); again != out {
				t.Errorf("not stable (%d -> %d bytes)", len(out), len(again))
			}
		})
	}
	if out := maskURLUserinfo("https://" + strings.Repeat("u", 500000) + "@h.example/"); strings.Contains(out, "uuuu@h.example") && len(out) < 400000 {
		t.Errorf("userinfo cut instead of masked or kept whole: %d bytes", len(out))
	}
}

// userinfoEvent carries one URL with a user name and a password in every
// place a record can hold a URL.
func userinfoEvent(user, pw string) *event.Event {
	u := func(host string) string { return "https://" + user + ":" + pw + "@" + host + "/reports/q3?x=1" }
	e := activity(event.TypeToolPre)
	e.Tool = &event.Tool{Name: "WebFetch", Kind: event.ToolWebFetch}
	e.Target = &event.Target{URL: u("t.example.org"), Command: "curl -s " + u("c.example.org"), Query: "find " + u("q.example.org")}
	e.Repo = &event.Repo{Root: "/home/bob/r", Remote: u("git.example.org")}
	e.Outcome = &event.Outcome{Status: "error", Error: "fatal: unable to access '" + u("err.example.org") + "': 403"}
	e.Labels = map[string]string{"note": "from " + u("label.example.org")}
	e.Prompt = &event.Prompt{Len: 80}
	in := map[string]any{
		"url":    u("in.example.org"),
		"nested": map[string]any{"endpoint": u("nested.example.org"), "list": []any{u("list.example.org"), "x"}},
		"note":   "fetch " + u("note.example.org") + " and summarise",
		"plain":  "https://" + user + "@plain.example.org/a",
	}
	e.Content = &event.Content{ToolInput: in, ToolOutput: "moved to " + u("out.example.org") + "\n",
		PromptText: "open " + u("prompt.example.org") + " please"}
	return e
}

func TestNoURLUserinfoInAnyProfile(t *testing.T) {
	const user, pw = "jdoe-personal-login", "Heronbrook2026x"
	for _, prof := range Profiles {
		for _, key := range [][]byte{nil, testKey} {
			p := &Policy{Profile: prof, Key: key, KeyID: "k1"}
			src := userinfoEvent(user, pw)
			out, _, ok := p.Emit(src)
			if !ok {
				t.Fatalf("%s: dropped", prof)
			}
			outs := []string{line(t, out)}
			outs = append(outs, jsonOf(p.Evidence(src, []string{"target.url", "target.command", "repo.remote", "tool.input", "tool.input.url",
				"tool.input.nested", "tool.output", "prompt.text", "target.query"})))
			for _, c := range p.ContextFor("det-1", []*event.Event{src}, 5) {
				outs = append(outs, line(t, c))
			}
			for _, o := range outs {
				if strings.Contains(o, user) {
					t.Errorf("%s key=%v: URL user name shipped:\n%s", prof, key != nil, o)
				}
				if strings.Contains(o, pw) {
					t.Errorf("%s key=%v: URL password shipped:\n%s", prof, key != nil, o)
				}
				if m := unkeyedMarkerRe.FindString(o); m != "" {
					t.Errorf("%s: unkeyed fingerprint %s:\n%s", prof, m, o)
				}
				if nestedMarkerRe.MatchString(o) {
					t.Errorf("%s: nested marker:\n%s", prof, o)
				}
			}
			if prof != ProfileFull {
				continue
			}
			// The hosts and paths stay readable in full.
			in := out.Tool.Input
			for _, host := range []string{"in.example.org/reports/q3?x=1", "nested.example.org", "list.example.org", "note.example.org", "plain.example.org/a"} {
				if !strings.Contains(jsonOf(in), host) {
					t.Errorf("full: tool.input lost %s: %s", host, jsonOf(in))
				}
			}
			if !strings.Contains(out.Tool.Output, "out.example.org") || !strings.Contains(out.Prompt.Text, "prompt.example.org") {
				t.Errorf("full: text lost its hosts: %q %q", out.Tool.Output, out.Prompt.Text)
			}
		}
	}
}

// What only looks like userinfo stays as written in shipped records.
func TestURLUserinfoBenignNeighbours(t *testing.T) {
	keep := []string{
		"ssh -i ~/.ssh/id_ed25519 deploy@10.0.0.5 uptime",
		"git remote add origin git@github.com:acme/app.git",
		"curl -s https://example.org/users/bob@example.org/profile",
		"curl -s 'https://example.org/search?q=bob@example.org'",
		"git log --author=bob@example.org -- https://example.org/doc",
		`curl -H "Authorization: Bearer $TOKEN" https://api.internal/v1`,
		"docker pull registry.example.net/team/app@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"npm install @acme/widgets@1.4.2 --registry https://registry.example.net/",
	}
	p := &Policy{Profile: ProfileFull, Key: testKey}
	for _, cmd := range keep {
		e := shellEvent(cmd)
		e.Content.PromptText = cmd
		e.Content.ToolOutput = cmd
		e.Prompt = &event.Prompt{}
		out, _, _ := p.Emit(e)
		want := strings.ReplaceAll(cmd, "/home/bob", "~")
		if out.Target.Command != want {
			t.Errorf("command changed:\n in %q\nout %q", cmd, out.Target.Command)
		}
		if out.Tool.Output != want || out.Prompt.Text != want {
			t.Errorf("text changed:\n in %q\nout %q / %q", cmd, out.Tool.Output, out.Prompt.Text)
		}
		if got, _ := out.Tool.Input["command"].(string); got != want {
			t.Errorf("tool input changed:\n in %q\nout %q", cmd, got)
		}
	}
}
