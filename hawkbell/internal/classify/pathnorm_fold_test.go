package classify

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// Letters whose lower-case form has another byte length than the letter:
// U+0130 and U+212A become the ASCII letters i and k (2 and 3 bytes to 1),
// U+023A and U+023E grow from 2 bytes to 3, U+1E9E shrinks from 3 to 2.
const (
	dotI   = "\u0130"
	kelvin = "\u212A"
)

var foldRunes = []string{dotI, kelvin, "\u023A", "\u023E", "\u1E9E"}

// A Windows volume prefix spelled with such a letter is cut at the length
// the prefix has in the path itself, not at its length in a lower-cased
// copy: the rest starts at the hive or the drive letter, as it does for
// the plain spelling.
func TestWindowsVolumeFoldedPrefix(t *testing.T) {
	for _, c := range []struct {
		in   string
		vol  string
		segs []string
	}{
		{`Registry::HKLM\Software\Run`, volRegistry, []string{"HKLM", "Software", "Run"}},
		{"Reg" + dotI + `stry::HKLM\Software\Run`, volRegistry, []string{"HKLM", "Software", "Run"}},
		{"REG" + dotI + `STRY::HKEY_LOCAL_MACHINE\Software\Run`, volRegistry, []string{"HKEY_LOCAL_MACHINE", "Software", "Run"}},
		{"M" + dotI + `crosoft.PowerShell.Core\Reg` + dotI + `stry::HKCU\Software\Run`, volRegistry, []string{"HKCU", "Software", "Run"}},
		{`Microsoft.PowerShell.Core\Registry::HKCU\Software\Run`, volRegistry, []string{"HKCU", "Software", "Run"}},
		{"H" + kelvin + `LM:\Software\Run`, volRegistry, []string{"H" + kelvin + "LM:", "Software", "Run"}},
		{"h" + kelvin + `ey_local_mach` + dotI + `ne\Software\Run`, volRegistry, []string{"h" + kelvin + "ey_local_mach" + dotI + "ne", "Software", "Run"}},
		{"/cygdr" + dotI + "ve/c/Users/dev/x", "c:", []string{"Users", "dev", "x"}},
		{"/cygdrive/c/Users/dev/" + dotI + kelvin, "c:", []string{"Users", "dev", dotI + kelvin}},
		{"/CYGDRIVE/D/x", "d:", []string{"x"}},
		{"/mnt/c/Users/" + kelvin, "c:", []string{"Users", kelvin}},
		{`\\?\UNC\server\share\` + dotI, "//server/share", []string{dotI}},
		{`\\?\unc\s` + dotI + `rver\share\x`, "//s" + strings.ToLower(dotI) + "rver/share", []string{"x"}},
		{`\\?\C:\Users\` + kelvin, "c:", []string{"Users", kelvin}},
		{`\\.\C:\Users\` + dotI, "c:", []string{"Users", dotI}},
		// Not a prefix: the letter that would complete it is another one.
		{"Reg\u0131stry::HKLM\\Software", "", []string{"Reg\u0131stry", "Software"}},
		{"/cygdr\u00efve/c/x", "", []string{"cygdr\u00efve", "c", "x"}},
	} {
		p := lex(c.in, "windows", nil)
		if p.vol != c.vol || !reflect.DeepEqual(p.segs, c.segs) {
			t.Errorf("lex(%q): vol %q segs %q, want %q %q", c.in, p.vol, p.segs, c.vol, c.segs)
		}
	}
	// The classes follow: the Run key is a startup item under each spelling
	// that is one today.
	ctx := PathCtx{OS: "windows", Home: `C:\Users\dev`, CWD: `C:\Users\dev\proj`}
	for _, in := range []string{
		`Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run`,
		"Reg" + dotI + `stry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run`,
		"M" + dotI + `crosoft.PowerShell.Core\Reg` + dotI + `stry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run`,
		"H" + kelvin + `LM:\Software\Microsoft\Windows\CurrentVersion\Run`,
	} {
		if got := PathClasses(in, ctx); !reflect.DeepEqual(got, []string{"startup_item"}) {
			t.Errorf("PathClasses(%q) = %v", in, got)
		}
	}
}

func TestFoldedPrefix(t *testing.T) {
	for _, c := range []struct {
		s, pre string
		want   int
	}{
		{"registry::x", "registry::", 10},
		{"REGISTRY::x", "registry::", 10},
		{"reg" + dotI + "stry::x", "registry::", 11},
		{"h" + kelvin + "lm:", "hklm:", 7},
		{"regi", "registry::", -1},
		{"", "registry::", -1},
		{"", "", 0},
		{"x", "", 0},
		{"reg\xffstry::", "registry::", -1},
		{"reg\xc4", "regi", -1}, // a cut-off U+0130
		{"\u023Abc", "\u2c65bc", -1},
		{"/cygdr" + dotI + "ve/c", "/cygdrive/", 11},
	} {
		if got := foldedPrefix(c.s, c.pre); got != c.want {
			t.Errorf("foldedPrefix(%q, %q) = %d, want %d", c.s, c.pre, got, c.want)
		}
	}
	// It agrees with a lower-cased copy on whether the prefix is there, and
	// what it counts is a prefix of s that lower-cases to it.
	rng := rand.New(rand.NewSource(5))
	alphabet := append([]string{"r", "e", "g", "i", "I", "s", "t", "y", ":", "h", "k", "K", "l", "m", "/", "\xff", "\xc4"}, foldRunes...)
	for i := 0; i < 20000; i++ {
		var sb strings.Builder
		for j, n := 0, rng.Intn(14); j < n; j++ {
			sb.WriteString(alphabet[rng.Intn(len(alphabet))])
		}
		s := sb.String()
		for _, pre := range []string{"registry::", "hklm:", "hk", "i", "k", "/"} {
			n := foldedPrefix(s, pre)
			if has := strings.HasPrefix(strings.ToLower(s), pre); has != (n >= 0) {
				t.Fatalf("foldedPrefix(%q, %q) = %d, lower-cased copy says %v", s, pre, n, has)
			}
			if n >= 0 && (n > len(s) || strings.ToLower(s[:n]) != pre) {
				t.Fatalf("foldedPrefix(%q, %q) = %d: %q is not the prefix", s, pre, n, s[:n])
			}
		}
	}
}

// Whatever letters a Windows path is spelled with, the volume split never
// cuts inside a character and never drops or invents bytes: what it
// returns is the end of the path it was given.
func TestWindowsVolumeSplitProperty(t *testing.T) {
	heads := []string{"registry::", "microsoft.powershell.core/registry::", "hklm:", "hkcu/", "hkey_local_machine", "hkey_users",
		"//?/unc/", "//?/", "/??/", "//./", "/cygdrive/", "/mnt/", "/", "c:", "//server/share/", ""}
	spell := func(rng *rand.Rand, s string) string {
		var sb strings.Builder
		for _, r := range s {
			switch {
			case r == 'i' && rng.Intn(3) == 0:
				sb.WriteString(dotI)
			case r == 'k' && rng.Intn(3) == 0:
				sb.WriteString(kelvin)
			case rng.Intn(2) == 0:
				sb.WriteString(strings.ToUpper(string(r)))
			default:
				sb.WriteRune(r)
			}
		}
		return sb.String()
	}
	tails := append([]string{"c", "C:", "/", "x", "HKLM", "Software", ":", "::", "..", ".", " ", "\xff", "\xe2\x84"}, foldRunes...)
	rng := rand.New(rand.NewSource(3))
	for i := 0; i < 50000; i++ {
		var sb strings.Builder
		for j, n := 0, 1+rng.Intn(3); j < n; j++ {
			sb.WriteString(spell(rng, heads[rng.Intn(len(heads))]))
		}
		for j, n := 0, rng.Intn(6); j < n; j++ {
			sb.WriteString(tails[rng.Intn(len(tails))])
		}
		in := sb.String()
		p := &lexPath{}
		rest := p.splitWindowsVolume(in)
		if p.vol == volDevice && strings.HasPrefix(in, "//./"+rest) {
			// The raw volume \\.\C: is returned without the separator
			// that may follow it.
			rest = in[4:]
		}
		if !strings.HasSuffix(in, rest) {
			t.Fatalf("splitWindowsVolume(%q) = %q, not the end of the input", in, rest)
		}
		if cut := len(in) - len(rest); !utf8.RuneStart(append([]byte(in), 'x')[cut]) {
			t.Fatalf("splitWindowsVolume(%q) cuts inside a character at byte %d", in, cut)
		}
		if utf8.ValidString(in) {
			for _, seg := range lex(in, "windows", nil).segs {
				if !utf8.ValidString(seg) {
					t.Fatalf("lex(%q): segment %q is not valid UTF-8", in, seg)
				}
			}
		}
		// The same path spelled in ASCII splits at the same place.
		plain := strings.NewReplacer(dotI, "i", kelvin, "k").Replace(in)
		pp := &lexPath{}
		prest := pp.splitWindowsVolume(plain)
		if pp.vol == volDevice && strings.HasPrefix(plain, "//./"+prest) {
			prest = plain[4:]
		}
		if got := strings.NewReplacer(dotI, "i", kelvin, "k").Replace(rest); got != prest && p.vol == pp.vol {
			t.Fatalf("splitWindowsVolume(%q) = %q, the ASCII spelling gives %q", in, rest, prest)
		}
	}
}
