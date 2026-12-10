package privacy

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// A URL inside JSON text has its slashes escaped ("https:\/\/"), and a
// URL inside another URL's query is percent-encoded
// ("https%3A%2F%2Fuser%3Apw%40host"). Both spellings carry the same
// userinfo and lose it like a URL written with a literal "://". The
// scp-style "user@host:path" is not a URL with a password and stays
// (TestMaskURLUserinfo, "scp style remote").

func TestMaskURLUserinfoEscapedSpellings(t *testing.T) {
	fp := func(u string) string { return "[REDACTED:basic_auth_url:" + unkeyedFP(u) + "]" }
	cases := []struct{ name, in, want string }{
		{"json escaped", `{"u":"https:\/\/jdoe:pw-1x@intranet.example.org\/x"}`,
			`{"u":"https:\/\/` + fp("jdoe:pw-1x") + `@intranet.example.org\/x"}`},
		{"json escaped twice", `"{\"u\":\"https:\\/\\/jdoe:pw-1x@h.example\\/x\"}"`,
			`"{\"u\":\"https:\\/\\/` + fp("jdoe:pw-1x") + `@h.example\\/x\"}"`},
		{"json escaped user alone", `https:\/\/jdoe@h.example\/x`, `https:\/\/` + fp("jdoe") + `@h.example\/x`},
		{"percent encoded in a query", "https://app.example.org/login?next=https%3A%2F%2Fjdoe%3Apw-1x%40intranet.example.org%2Fx&y=1",
			"https://app.example.org/login?next=https%3A%2F%2F" + fp("jdoe:pw-1x") + "%40intranet.example.org%2Fx&y=1"},
		{"percent encoded lower case", "next=https%3a%2f%2fjdoe%3apw-1x%40h.example%2fx", "next=https%3a%2f%2f" + fp("jdoe:pw-1x") + "%40h.example%2fx"},
		{"percent encoded with a literal at sign", "next=https%3A%2F%2Fjdoe%3Apw-1x@h.example%2Fx", "next=https%3A%2F%2F" + fp("jdoe:pw-1x") + "@h.example%2Fx"},
		{"percent encoded at the end", "next=ftp%3A%2F%2Fjdoe%40h.example", "next=ftp%3A%2F%2F" + fp("jdoe") + "%40h.example"},
		// Left as written.
		{"json at sign in the path", `https:\/\/example.org\/users\/bob@example.org`, `https:\/\/example.org\/users\/bob@example.org`},
		{"percent at sign in the path", "next=https%3A%2F%2Fexample.org%2Fusers%2Fbob%40example.org", "next=https%3A%2F%2Fexample.org%2Fusers%2Fbob%40example.org"},
		{"percent at sign in the inner query", "next=https%3A%2F%2Fexample.org%3Fmail%3Dbob%40example.org", "next=https%3A%2F%2Fexample.org%3Fmail%3Dbob%40example.org"},
		{"percent at sign after the parameter", "next=https%3A%2F%2Fexample.org&mail=bob%40example.org", "next=https%3A%2F%2Fexample.org&mail=bob%40example.org"},
		{"percent reference", "next=https%3A%2F%2F%24GH_TOKEN%40github.com%2Facme", "next=https%3A%2F%2F%24GH_TOKEN%40github.com%2Facme"},
		{"percent empty userinfo", "next=https%3A%2F%2F%40h.example", "next=https%3A%2F%2F%40h.example"},
		{"percent nothing after the at sign", "next=https%3A%2F%2Fjdoe%40", "next=https%3A%2F%2Fjdoe%40"},
		{"percent no scheme", "x=%3A%2F%2Fjdoe%40h.example", "x=%3A%2F%2Fjdoe%40h.example"},
		{"json no userinfo", `https:\/\/example.org\/a?b=c`, `https:\/\/example.org\/a?b=c`},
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

func TestMaskURLUserinfoEscapedHostile(t *testing.T) {
	for name, in := range map[string]string{
		"many json schemes":     strings.Repeat(`a:\/\/`, 100000),
		"many percent schemes":  strings.Repeat("a%3A%2F%2F", 100000),
		"many percent ats":      "https%3A%2F%2F" + strings.Repeat("%40", 200000) + "h",
		"long percent userinfo": "https%3A%2F%2F" + strings.Repeat("u", 500000) + "%40h.example",
		"bad escapes":           "https%3A%2F%2Fu%ZZ%4%40h.example",
		"truncated":             "https%3A%2F%2Fu%4",
		"only separators":       `:\/\/%3A%2F%2F%40@`,
	} {
		t.Run(name, func(t *testing.T) {
			out := maskURLUserinfo(in)
			if again := maskURLUserinfo(out); again != out {
				t.Errorf("not stable (%d -> %d bytes)", len(out), len(again))
			}
		})
	}
}

// End to end, in every profile and every place the full profile keeps
// text: tool input values and tool output.
func TestNoEscapedURLUserinfoInAnyProfile(t *testing.T) {
	const user = "jdoe-personal-login"
	pw := "Heron" + "brook" + "2026x"
	urls := map[string]string{
		"json escaped": `https:\/\/` + user + ":" + pw + `@intranet.example.org\/x`,
		"percent":      "https://app.example.org/login?next=https%3A%2F%2F" + user + "%3A" + pw + "%40intranet.example.org%2Fx",
	}
	for name, u := range urls {
		for _, prof := range Profiles {
			e := activity(event.TypeToolPost)
			e.Tool = &event.Tool{Name: "mcp__tracker__get", Kind: event.ToolMCP, MCPServer: "tracker", MCPTool: "get"}
			in := map[string]any{"endpoint": u, "body": `{"next":"` + u + `"}`}
			e.Tool.Input = in
			e.Content = &event.Content{ToolInput: in, ToolOutput: `{"result":"fetched ` + u + `"}`}
			p := &Policy{Profile: prof, Key: testKey, KeyID: "k1"}
			out, _, ok := p.Emit(e)
			if !ok {
				t.Fatalf("%s %s: dropped", name, prof)
			}
			l := line(t, out)
			if strings.Contains(l, user) || strings.Contains(l, pw) {
				t.Errorf("%s %s: userinfo shipped:\n%s", name, prof, l)
			}
			if prof == ProfileFull && !strings.Contains(out.Tool.Output, "intranet.example.org") {
				t.Errorf("%s: full lost the host: %q", name, out.Tool.Output)
			}
		}
	}
}
