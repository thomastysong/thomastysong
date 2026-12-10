package gitremote

import (
	"reflect"
	"testing"
)

// git skips a UTF-8 byte order mark at the start of a config file (some
// Windows editors and PowerShell 5.1 write one), and only there.
func TestParseRemotesByteOrderMark(t *testing.T) {
	const bom = "\xef\xbb\xbf"
	for _, c := range []struct {
		name, in string
		want     []string
	}{
		{"mark at the start", bom + "[remote \"origin\"]\n\turl = https://example.com/alice/diary.git\n", []string{"https://example.com/alice/diary.git"}},
		{"mark at the start, CRLF", bom + "[core]\r\n\tbare = false\r\n[remote \"origin\"]\r\n\turl = https://example.com/a/b.git\r\n", []string{"https://example.com/a/b.git"}},
		{"mark before a variable on the header line", bom + "[remote \"origin\"] url = https://example.com/a/b\n", []string{"https://example.com/a/b"}},
		{"no mark", "[remote \"origin\"]\n\turl = https://example.com/a/b.git\n", []string{"https://example.com/a/b.git"}},
		// Anywhere else the mark is text, as for git: the header is not one.
		{"mark on a later line", "[core]\n" + bom + "[remote \"origin\"]\n\turl = https://example.com/a/b.git\n", nil},
		{"two marks", bom + bom + "[remote \"origin\"]\n\turl = https://example.com/a/b.git\n", nil},
		{"half a mark", "\xef\xbb[remote \"origin\"]\n\turl = https://example.com/a/b.git\n", nil},
		{"only the mark", bom, nil},
	} {
		if got := parseRemotes([]byte(c.in)); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}
