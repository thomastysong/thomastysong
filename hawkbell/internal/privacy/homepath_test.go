package privacy

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
)

// The state database is read by people who also read the outbox. A path
// stored there must show what the same path shows on a shipped record, or
// pseudonyms are undone by the row beside them.

func startRecord(goos, user, exe string) *event.Event {
	e := activity(event.TypeAgentProcessStart)
	e.Source = event.SourceProcess
	e.Host.OS = goos
	e.User = &event.User{Name: user, ID: "1000"}
	e.Session = nil
	e.Process = &event.Process{PID: 4242, PPID: 1, Name: "claude", Exe: exe, User: user}
	return e
}

func TestHomePathMatchesShippedRecords(t *testing.T) {
	cases := []struct{ goos, user, exe string }{
		{"linux", "cnryacct", "/home/cnryacct/.local/bin/claude"},
		{"linux", "cnryacct", "/usr/local/bin/claude"},
		{"linux", "cnryacct", "/home/cnryacctor/.local/bin/claude"},
		{"linux", "cnryacct", "/home/otheracct/.local/bin/claude"},
		{"linux", "root", "/root/.npm/bin/codex"},
		{"darwin", "CnryAcct", "/Users/cnryacct/Library/Application Support/tool/claude"},
		{"windows", `CORP\cnryacct`, `C:\Users\cnryacct\AppData\Local\Programs\claude\claude.exe`},
		{"linux", "", "/home/cnryacct/.local/bin/claude"},
		{"linux", "cnryacct", ""},
	}
	policies := map[string]*Policy{
		"plain":               {Profile: ProfileStandard},
		"pseudonyms":          {Profile: ProfileStandard, Key: testKey, KeyID: "k1", PseudonymizeUsers: true},
		"pseudonyms, no key":  {Profile: ProfileMinimal, PseudonymizeUsers: true},
		"full":                {Profile: ProfileFull, Key: testKey},
		"home from a lookup":  {Profile: ProfileStandard, HomeOf: func(string) string { return "/srv/people/cnryacct" }},
		"lookup that panics":  {Profile: ProfileStandard, HomeOf: func(string) string { panic("no directory service") }},
		"no policy (default)": nil,
	}
	for name, p := range policies {
		for _, c := range cases {
			got := p.HomePath(c.exe, c.user, c.goos)
			out, _, ok := p.Emit(startRecord(c.goos, c.user, c.exe))
			if !ok || out.Process == nil {
				t.Fatalf("%s: record dropped", name)
			}
			if got != out.Process.Exe {
				t.Errorf("%s %s %q: HomePath = %q, the shipped record has %q", name, c.goos, c.exe, got, out.Process.Exe)
			}
		}
	}
	// The acting account's name is gone from its own home path, and with
	// pseudonyms and a key so is another account's.
	p := policies["pseudonyms"]
	if got := p.HomePath("/home/cnryacct/.local/bin/claude", "cnryacct", "linux"); got != "~/.local/bin/claude" {
		t.Errorf("own home: %q", got)
	}
	if got := p.HomePath("/home/otheracct/bin/claude", "cnryacct", "linux"); strings.Contains(got, "otheracct") {
		t.Errorf("another account's home: %q", got)
	}
	if got := policies["home from a lookup"].HomePath("/srv/people/cnryacct/bin/claude", "cnryacct", "linux"); got != "~/bin/claude" {
		t.Errorf("home from the lookup: %q", got)
	}
}

func TestHomePathHostile(t *testing.T) {
	p := &Policy{Profile: ProfileStandard, Key: testKey, PseudonymizeUsers: true}
	long := "/home/cnryacct/" + strings.Repeat("a/", 1<<16) + "claude"
	if got := p.HomePath(long, "cnryacct", "linux"); len(got) > DefaultMaxField+64 || strings.Contains(got, "cnryacct") {
		t.Errorf("long path: %d bytes", len(got))
	}
	for _, in := range []struct{ path, user, goos string }{
		{"/home/cnryacct/\xff\xfe/claude", "cnryacct", "linux"},
		{"/home/cnryacct/claude", "cnry/../acct", "linux"},
		{"/home/cnryacct/claude", strings.Repeat("u", 1<<16), "linux"},
		{"/home/cnryacct/claude", "cnryacct", "plan9"},
		{"\x00", "\x00", "\x00"},
		{strings.Repeat("/home/", 1<<14), "home", "linux"},
	} {
		_ = p.HomePath(in.path, in.user, in.goos)
		_ = (*Policy)(nil).HomePath(in.path, in.user, in.goos)
	}
}
