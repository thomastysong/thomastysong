package winacl

import (
	"math/rand"
	"strings"
	"testing"
)

// The strict reading, as internal/hookinstall has always used it.
func TestProblem(t *testing.T) {
	cases := []struct {
		sddl string
		ok   bool
	}{
		{"O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)", true},
		{"O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;BU)", true},
		{"O:S-1-5-21-1-2-3-1001D:PAI(A;;FA;;;SY)", false}, // owned by a user
		{"O:S-1-5-21-1-2-3-500D:PAI(A;;FA;;;SY)", false},  // strict: not the fixed set
		{"O:LAD:PAI(A;;FA;;;SY)", false},                  // strict: not the fixed set
		{"O:BAD:(A;;FA;;;SY)(A;;FW;;;BU)", false},         // users can write
		{"O:BAD:(A;;0x2;;;AU)", false},                    // add file for authenticated users
		{"O:BAD:(A;;GA;;;WD)", false},                     // everyone generic all
		{"O:BAD:(A;OICIIO;GA;;;CO)(A;;FA;;;BA)", true},    // inherit-only creator owner
		{"O:BAD:(D;;FA;;;BU)(A;;FA;;;BA)", true},          // deny grants nothing
		{"O:BAD:(A;;WDWO;;;BU)", false},                   // change the DACL
		{"O:BA", false},                                   // no DACL
		{"O:BAD:P", true},                                 // empty DACL
		{"O:BAD:(A;;ZZ;;;BU)", false},                     // unknown right
		{"O:BAD:(A;;FA)", false},                          // short ACE
		{"garbage", false},
		{"O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)S:AI(AU;SA;FA;;;WD)", true}, // group and SACL sections
		{"O:BAD:NO_ACCESS_CONTROL", false},
		{"O:SYG:SYD:NO_ACCESS_CONTROL", false},
		{"O:BAD:PNO_ACCESS_CONTROL", false},
		{"O:BAD:NO_ACCESS_CONTROLS:AI(AU;SA;FA;;;WD)", false},
		{"O:BAD:", true},                              // empty DACL, no flags
		{"O:BAD:PAIAR(A;;FA;;;SY)", true},             // every known flag
		{"O:BAD:QQ(A;;FA;;;SY)", false},               // unknown flag
		{"O:BAD:(A;;FA;;;SY)junk(A;;FA;;;BA)", false}, // text between entries
		{"O:BAD:(A;;FA;;;SY", false},                  // unterminated entry
		{"O:BAD:(ZA;;FW;;;BU)(A;;FA;;;BA)", false},    // callback object entry
		{"O:BAD:(A;;FA;;;S-1-5-21-1-2-3-1001)", false},
		// What the installers and the daemon set.
		{"O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", true},
		{"O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", true},
		{"O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)", true},
		// A spool directory: its account may modify, which this reading
		// does not allow.
		{"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)", false},
	}
	for _, tc := range cases {
		if got := Problem(tc.sddl); (got == "") != tc.ok {
			t.Errorf("Problem(%q) = %q", tc.sddl, got)
		}
	}
}

// Judge with a classifier: the reading for the data directory,
// hawkbell.yaml and the kill switch, whose owner hawkbell does not set.
func TestJudge(t *testing.T) {
	const (
		user  = "S-1-5-21-11-22-33-1001" // a standard local account
		admin = "S-1-5-21-11-22-33-1002" // a local account in Administrators
		entra = "S-1-12-1-111-222-333-444"
		svc   = "S-1-5-80-1-2-3-4-5"
	)
	classify := func(sid string) Trust {
		switch sid {
		case user:
			return NotAdmin
		case admin:
			return Admin
		}
		return Unknown
	}
	for _, tc := range []struct {
		name, sddl string
		problem    string // substring of Problem; "" for none
		unsure     string // substring of Unsure; "" for none
	}{
		// Hostile.
		{"owned by Users", "O:BUD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "owned by BU", ""},
		{"owned by Everyone", "O:WDD:P(A;OICI;FA;;;SY)", "owned by WD", ""},
		{"owned by a standard user", "O:" + user + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "owned by " + user, ""},
		{"users modify", "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)", "write access to BU", ""},
		{"inherited from ProgramData", "O:SYD:AI(A;OICIIOID;GA;;;CO)(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)", "write access to BU", ""},
		{"authenticated users add file", "O:BAD:P(A;;FA;;;SY)(A;;0x2;;;AU)", "write access to AU", ""},
		{"everyone full", "O:SYD:P(A;OICI;FA;;;WD)", "write access to WD", ""},
		{"interactive write", "O:SYD:P(A;;FW;;;IU)", "write access to IU", ""},
		{"users numeric", "O:SYD:P(A;;FW;;;S-1-5-32-545)", "write access to S-1-5-32-545", ""},
		{"guest account alias", "O:LGD:P(A;;FA;;;SY)", "owned by LG", ""},
		{"standard user writes", "O:BAD:P(A;;FA;;;SY)(A;;0x116;;;" + user + ")", "write access to " + user, ""},
		{"null dacl", "O:SYD:NO_ACCESS_CONTROL", "NULL DACL", ""},
		{"no dacl", "O:SY", "no DACL", ""},
		{"unparseable", "O:SYD:(A;;FA;;;SY", "cannot be parsed", ""},
		{"too long", "O:SYD:P" + strings.Repeat("(A;;FA;;;SY)", 6000), "cannot be parsed", ""},
		// A definite problem wins over an unsure owner.
		{"unknown owner, users write", "O:" + entra + "D:P(A;;FA;;;SY)(A;;FW;;;BU)", "write access to BU", ""},
		// Unsure.
		{"owned by an Entra account", "O:" + entra + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", "", "owned by " + entra},
		{"service writes", "O:BAD:P(A;;FA;;;SY)(A;;FW;;;" + svc + ")", "", "write access to " + svc},
		// Benign.
		{"installer layout", "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)", "", ""},
		{"daemon layout", "O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", "", ""},
		{"owned by SYSTEM, inherited", "O:SYD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)", "", ""},
		{"owned by an administrator account", "O:" + admin + "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)", "", ""},
		{"owned by the built-in Administrator", "O:LAD:P(A;;FA;;;SY)(A;;FA;;;BA)", "", ""},
		{"owned by account 500", "O:S-1-5-21-11-22-33-500D:P(A;;FA;;;SY)(A;;FA;;;BA)", "", ""},
		{"administrator account writes", "O:BAD:P(A;;FA;;;SY)(A;;FA;;;" + admin + ")", "", ""},
		{"users read the configuration", "O:BAD:AI(A;;0x120089;;;BU)(A;ID;FA;;;SY)(A;ID;FA;;;BA)", "", ""},
		{"inherit-only creator owner", "O:BAD:P(A;OICIIO;GA;;;CO)(A;OICI;FA;;;BA)", "", ""},
		{"users denied", "O:BAD:P(D;;FA;;;BU)(A;;FA;;;BA)", "", ""},
		{"trustedinstaller", "O:S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464D:P(A;;FA;;;SY)", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Judge(tc.sddl, classify)
			switch {
			case tc.problem == "" && r.Problem != "":
				t.Errorf("Problem = %q, want none", r.Problem)
			case tc.problem != "" && !strings.Contains(r.Problem, tc.problem):
				t.Errorf("Problem = %q, want %q", r.Problem, tc.problem)
			}
			switch {
			case tc.unsure == "" && r.Unsure != "":
				t.Errorf("Unsure = %q, want none", r.Unsure)
			case tc.unsure != "" && !strings.Contains(r.Unsure, tc.unsure):
				t.Errorf("Unsure = %q, want %q", r.Unsure, tc.unsure)
			}
		})
	}
}

// A classifier is asked only about account SIDs: never about the
// well-known groups, whatever it would answer, and never about an entry
// that grants no write access.
func TestJudgeAsksOnlyAboutAccounts(t *testing.T) {
	var asked []string
	all := func(sid string) Trust { asked = append(asked, sid); return Admin }
	r := Judge("O:BUD:P(A;;FA;;;SY)", all)
	if r.Problem == "" {
		t.Errorf("a classifier that trusts everything let Users own the object: %+v", r)
	}
	r = Judge("O:BAD:P(A;;FW;;;WD)(A;;FW;;;AU)(A;;FA;;;S-1-5-32-545)", all)
	if r.Problem == "" {
		t.Errorf("a classifier that trusts everything let Everyone write: %+v", r)
	}
	if r := Judge("O:BAD:P(A;;FR;;;S-1-5-21-1-2-3-1001)(A;OICIIO;FA;;;S-1-5-21-1-2-3-1002)", all); r != (Result{}) {
		t.Errorf("read and inherit-only entries: %+v", r)
	}
	if len(asked) != 0 {
		t.Errorf("classifier asked about %q", asked)
	}
}

func TestBuiltinAdministrator(t *testing.T) {
	for sid, want := range map[string]bool{
		"LA":                          true,
		"S-1-5-21-1-2-3-500":          true,
		"S-1-5-21-4294967295-0-1-500": true,
		"S-1-5-21-1-2-3-5000":         false,
		"S-1-5-21-1-2-3-1500":         false,
		"S-1-5-21-1-2-500":            false,
		"S-1-5-21-1-2-3-4-500":        false,
		"S-1-5-21-x-2-3-500":          false,
		"S-1-5-21--2-3-500":           false,
		"S-1-5-21-+1-2-3-500":         false,
		"S-1-5-32-500":                false,
		"S-1-12-1-1-2-3-500":          false,
		"LG":                          false,
		"BA":                          false, // in the fixed set, not this account
		"":                            false,
	} {
		if got := BuiltinAdministrator(sid); got != want {
			t.Errorf("BuiltinAdministrator(%q) = %v", sid, got)
		}
	}
}

// Hostile text never panics and never passes unless it parses.
func TestJudgeNoPanic(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	alphabet := []byte("OGDS:()-;AIPBUWYFCXZ0123456789x_ ")
	classify := func(string) Trust { return Unknown }
	for i := 0; i < 20000; i++ {
		b := make([]byte, r.Intn(80))
		for j := range b {
			b[j] = alphabet[r.Intn(len(alphabet))]
		}
		s := string(b)
		strict := Problem(s)
		res := Judge(s, classify)
		if strict == "" && res.Problem != "" {
			t.Fatalf("%q: classifier made the strict pass fail: %+v", s, res)
		}
	}
}
