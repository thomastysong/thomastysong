package privacy

import (
	"strings"
	"testing"

	"github.com/thomastysong/thomastysong/hawkbell/internal/event"
	"github.com/thomastysong/thomastysong/hawkbell/internal/rules"
)

// With pseudonymize_users on, a posture record carries the owner's
// pseudonym in check.owner. Its text fields (subject, expected, actual)
// are rendered by the sensor, sometimes from the same account name; the
// name must not ship next to its pseudonym.

func postureFor(owner, subject, expected, actual string) *event.Event {
	e := event.New(event.KindPosture, event.TypePostureCheck, event.SourceSensor)
	e.Host = &event.Host{ID: "host-1", OS: "linux"}
	e.Check = &event.Check{ID: "HB-COV-001", Status: "fail", Owner: owner, Subject: subject, Expected: expected, Actual: actual}
	return e
}

func TestCheckTextPseudonymizesOwnAccount(t *testing.T) {
	const name = "cnryacct"
	cases := []struct {
		name                      string
		subject, expected, actual string
		keep                      []string // text that must survive
	}{
		{"rendered from asset.owner", "/home/cnryacct/.local/bin/claude", "", "asset.catalog_id=claude-code; asset.owner=cnryacct; asset.telemetry.hooks=missing",
			[]string{"asset.catalog_id=claude-code", "asset.telemetry.hooks=missing", "~/.local/bin/claude"}},
		{"expected names the account", "/etc/claude-code/managed-settings.json", "owned by root, not cnryacct", "owner=cnryacct mode=0644",
			[]string{"owned by root", "mode=0644", "/etc/claude-code/managed-settings.json"}},
		{"name at the edges", "cnryacct", "cnryacct", "cnryacct", nil},
		{"name inside a longer word stays", "/srv/cnryacctant/x", "", "group=cnryacct2 uid=4242", []string{"/srv/cnryacctant/x", "group=cnryacct2"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := postureFor(name, c.subject, c.expected, c.actual)
			// With a key: the pseudonym replaces the name.
			p := &Policy{Profile: ProfileMinimal, Key: testKey, KeyID: "k1", PseudonymizeUsers: true}
			out, ship, ok := p.Emit(src)
			if !ok || !ship {
				t.Fatalf("posture not shipped: ok=%v ship=%v", ok, ship)
			}
			l := line(t, out)
			pseudo := p.Pseudonym(name)
			if out.Check.Owner != pseudo {
				t.Errorf("check.owner = %q, want %q", out.Check.Owner, pseudo)
			}
			if c.name != "name inside a longer word stays" && strings.Contains(l, name) {
				t.Errorf("account name shipped beside its pseudonym:\n%s", l)
			}
			if c.name == "name inside a longer word stays" && strings.Count(l, name) != 2 {
				t.Errorf("a longer word that only contains the name was changed:\n%s", l)
			}
			for _, k := range c.keep {
				if !strings.Contains(l, jsonEsc(k)) {
					t.Errorf("lost %q:\n%s", k, l)
				}
			}
			// Without a key there is no pseudonym: the name is removed.
			out, _, _ = (&Policy{Profile: ProfileMinimal, PseudonymizeUsers: true}).Emit(src)
			l = line(t, out)
			if out.Check.Owner != "" {
				t.Errorf("no key: check.owner = %q", out.Check.Owner)
			}
			if c.name != "name inside a longer word stays" && strings.Contains(l, name) {
				t.Errorf("no key: account name shipped:\n%s", l)
			}
			// Pseudonyms off: nothing changes.
			out, _, _ = (&Policy{Profile: ProfileMinimal, Key: testKey}).Emit(src)
			if out.Check.Owner != name || out.Check.Actual != strings.ReplaceAll(c.actual, "/home/"+name, "~") {
				t.Errorf("pseudonyms off: owner %q actual %q", out.Check.Owner, out.Check.Actual)
			}
		})
	}
}

// The name is taken from every identity field of the record, not only
// from check.owner.
func TestCheckTextUsesEveryIdentityFieldOfTheRecord(t *testing.T) {
	src := postureFor("", "", "", "user=wrenacct proc=finchacct")
	src.User = &event.User{Name: "wrenacct", ID: "4242"}
	src.Process = &event.Process{User: "finchacct"}
	p := &Policy{Profile: ProfileStandard, Key: testKey, PseudonymizeUsers: true}
	out, _, _ := p.Emit(src)
	l := line(t, out)
	for _, n := range []string{"wrenacct", "finchacct"} {
		if strings.Contains(l, n) {
			t.Errorf("%s shipped:\n%s", n, l)
		}
	}
	if !strings.Contains(out.Check.Actual, "user="+p.Pseudonym("wrenacct")) || !strings.Contains(out.Check.Actual, "proc="+p.Pseudonym("finchacct")) {
		t.Errorf("check.actual = %q", out.Check.Actual)
	}
}

// macOS and Windows account names are not case sensitive.
func TestCheckTextFoldsCaseWhereTheOSDoes(t *testing.T) {
	for _, c := range []struct {
		os   string
		fold bool
	}{{"linux", false}, {"darwin", true}, {"windows", true}} {
		src := postureFor("CnryAcct", "", "", "owner=cnryacct")
		src.Host.OS = c.os
		out, _, _ := (&Policy{Profile: ProfileMinimal, Key: testKey, PseudonymizeUsers: true}).Emit(src)
		if got := !strings.Contains(out.Check.Actual, "cnryacct"); got != c.fold {
			t.Errorf("%s: check.actual = %q", c.os, out.Check.Actual)
		}
	}
}

func TestCheckTextHostileNames(t *testing.T) {
	// A one-letter or regex-looking account name must neither panic nor
	// take the text apart.
	for _, name := range []string{"a", ".*", "u_", strings.Repeat("n", 5000), "\xff\xfe", "[REDACTED:"} {
		src := postureFor(name, "/etc/x", "a b c", "asset.kind=agent; a=1")
		out, _, ok := (&Policy{Profile: ProfileMinimal, Key: testKey, PseudonymizeUsers: true}).Emit(src)
		if !ok || out == nil || out.Check == nil {
			t.Fatalf("%q: dropped", name)
		}
		if !strings.Contains(out.Check.Actual, "asset.kind=agent") {
			t.Errorf("%q: check.actual = %q", name, out.Check.Actual)
		}
	}
}

// End to end for the common record: every installed agent without
// hawkbell's hooks fails the embedded coverage check. With pseudonyms on,
// neither the inventory record nor the posture record the rule engine
// derives from it may carry the account name, in any profile.
func TestCoveragePostureCarriesNoAccountName(t *testing.T) {
	const name = "cnryacct"
	set, err := rules.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	eng := rules.NewEngine(set, rules.Options{OS: "linux"})
	inv := event.New(event.KindInventory, event.TypeInventoryAsset, event.SourceScan)
	inv.Host = &event.Host{ID: "host-1", OS: "linux"}
	inv.Asset = &event.Asset{ID: "a-claude", Kind: event.AssetAgent, Name: "Claude Code", CatalogID: "claude-code",
		Owner: name, Scope: event.ScopeUser, Path: "/home/" + name + "/.local/bin/claude",
		Telemetry: &event.Telemetry{Hooks: "missing"}}
	var posture []*event.Event
	for _, d := range eng.Eval(inv).Detections {
		if d.Check != nil && d.Check.ID == "HB-COV-001" {
			posture = append(posture, d)
		}
	}
	if len(posture) != 1 {
		t.Fatalf("HB-COV-001 records: %d", len(posture))
	}
	for _, prof := range Profiles {
		for _, key := range [][]byte{testKey, nil} {
			p := &Policy{Profile: prof, Key: key, KeyID: "k1", PseudonymizeUsers: true}
			for _, src := range []*event.Event{inv, posture[0]} {
				out, ship, ok := p.Emit(src)
				if !ok || !ship {
					t.Fatalf("%s %s: not shipped", prof, src.Type)
				}
				if l := line(t, out); strings.Contains(l, name) {
					t.Errorf("%s key=%v %s: account name shipped:\n%s", prof, key != nil, src.Type, l)
				}
			}
			out, _, _ := p.Emit(posture[0])
			if !strings.Contains(out.Check.Actual, "asset.telemetry.hooks=missing") || out.Check.Subject != "~/.local/bin/claude" {
				t.Errorf("%s: posture lost its facts: %+v", prof, out.Check)
			}
			if key != nil && out.Check.Owner != p.Pseudonym(name) {
				t.Errorf("%s: check.owner = %q", prof, out.Check.Owner)
			}
		}
	}
}

// An account can be named like a program, a catalog id, an image or a
// directory: "node" in the official Node images, "claude" in agent
// devcontainers, "ubuntu" in cloud images, "app" in many containers. The
// name is replaced only where the text uses it as an account (after
// owner=, user= and their kin, as a home directory, in "owned by"
// sentences, or as the whole field); facts that merely share the name
// ship as written.
func TestCheckTextCommonAccountNames(t *testing.T) {
	keep := []string{
		"mcp server 'files' in /srv/app/.mcp.json",
		"asset.mcp.command=node", "asset.mcp.args=/srv/app/server.js",
		"asset.catalog_id=claude-code", "image=ubuntu:22.04",
		"no stdio server runs node from a writable path",
		"the interpreter is not claude",
	}
	for _, acct := range []string{"node", "claude", "ubuntu", "app"} {
		subject := "mcp server 'files' in /srv/app/.mcp.json"
		expected := "no stdio server runs node from a writable path; the interpreter is not claude; owned by root, not " + acct
		actual := "asset.mcp.command=node; asset.mcp.args=/srv/app/server.js; asset.catalog_id=claude-code; image=ubuntu:22.04; " +
			"asset.owner=" + acct + "; user.name=" + acct + "; owner=" + acct + ":staff; files written by " + acct + "; runs as user " + acct
		// identity positions: the text before the name and after it.
		identity := [][2]string{
			{"owned by root, not ", ""}, {"asset.owner=", ";"}, {"user.name=", ";"},
			{"owner=", ":staff"}, {"files written by ", ";"}, {"runs as user ", ""},
		}
		for _, key := range [][]byte{testKey, nil} {
			p := &Policy{Profile: ProfileStandard, Key: key, KeyID: "k1", PseudonymizeUsers: true}
			out, ship, ok := p.Emit(postureFor(acct, subject, expected, actual))
			if !ok || !ship {
				t.Fatalf("%s: not shipped", acct)
			}
			l := line(t, out)
			for _, k := range keep {
				if !strings.Contains(l, jsonEsc(k)) {
					t.Errorf("%s key=%v: lost %q:\n%s", acct, key != nil, k, l)
				}
			}
			repl := ""
			if key != nil {
				repl = p.Pseudonym(acct)
			}
			text := out.Check.Subject + "\n" + out.Check.Expected + "\n" + out.Check.Actual
			for _, id := range identity {
				if strings.Contains(text, id[0]+acct+id[1]) {
					t.Errorf("%s key=%v: account name shipped in %q:\n%s", acct, key != nil, id[0]+"<name>"+id[1], text)
				}
				if !strings.Contains(text, id[0]+repl+id[1]) {
					t.Errorf("%s key=%v: want %q:\n%s", acct, key != nil, id[0]+repl+id[1], text)
				}
			}
		}
	}
}

// Home directories of the account are identity too, in every spelling
// the home rewriter does not already turn into "~" (another host OS's
// layout, a path without a key to pseudonymize it).
func TestCheckTextHomeSegments(t *testing.T) {
	const acct = "node"
	for _, c := range []struct{ in, kept string }{
		{"path=/Users/node/y", ""},
		{"path=C:\\Users\\node\\z", ""},
		{"path=/var/home/node", ""},
		{"path=/srv/node/x", "/srv/node/x"},
		{"path=/home/node.bak/x", "/home/node.bak/x"},
	} {
		src := postureFor(acct, "", "", c.in)
		src.Host.OS = "linux"
		out, _, _ := (&Policy{Profile: ProfileStandard, PseudonymizeUsers: true}).Emit(src)
		got := out.Check.Actual
		if c.kept != "" {
			if !strings.Contains(got, c.kept) {
				t.Errorf("%q: lost %q: %q", c.in, c.kept, got)
			}
			continue
		}
		if strings.Contains(got, acct) {
			t.Errorf("%q: account name shipped: %q", c.in, got)
		}
	}
}

func TestCheckTextIdentityScanIsBounded(t *testing.T) {
	// Many occurrences, long keys and a long text: linear work, no panic.
	for _, s := range []string{
		strings.Repeat("node ", 20000),
		strings.Repeat("a.", 5000) + "owner=node",
		strings.Repeat("owned by ", 5000) + "node",
		strings.Repeat("/home/", 5000) + "node",
		"=node", ":node", "~node", "node=", "owner=", "owned by",
	} {
		src := postureFor("node", "", "", s)
		out, _, ok := (&Policy{Profile: ProfileStandard, Key: testKey, PseudonymizeUsers: true}).Emit(src)
		if !ok || out == nil || out.Check == nil {
			t.Fatalf("%.40q: dropped", s)
		}
	}
}
