package shellx

import (
	"slices"
	"testing"
)

// TestTruncateThenWriteIsNotATruncation: starting an output file empty and
// then writing to it on the same command line is "cmd > file" in two steps,
// which is not tagged either. A file emptied and left empty still is.
func TestTruncateThenWriteIsNotATruncation(t *testing.T) {
	for _, tc := range []struct {
		name, cmd string
		d         Dialect
		want      bool
	}{
		{"colon redirect then append", ": > /tmp/x; echo a >> /tmp/x", Posix, false},
		{"bare redirect then append", "> t.log; go test ./... >> t.log 2>&1", Posix, false},
		{"scratch file under a variable", "D=/tmp/work/probe; : > $D/ev1.ndjson; for c in a b c; do echo \"$c\" >> $D/ev1.ndjson; done; wc -l $D/ev1.ndjson", Posix, false},
		{"variable set elsewhere", ": > $D/ev.ndjson; ./probe.sh 1 >> $D/ev.ndjson", Posix, false},
		{"tee appends", ": > out.txt && ./run.sh | tee -a out.txt", Posix, false},
		{"overwritten by a later redirect", ": > out.txt; ./run.sh > out.txt", Posix, false},
		{"cat /dev/null then append", "cat /dev/null > build.log; make >> build.log 2>&1", Posix, false},
		{"echo -n then append", "echo -n > build.log; make >> build.log", Posix, false},
		{"same file spelled two ways", ": > ./out/log.txt; make >> out/log.txt", Posix, false},
		{"after a cd", "cd /tmp/work && : > run.log && ./probe.sh >> /tmp/work/run.log", Posix, false},
		{"two files, both written", ": > a.log; : > b.log; ./a.sh >> a.log; ./b.sh >> b.log", Posix, false},
		{"in a loop", "for i in 1 2 3; do : > out.$i; ./probe.sh $i >> out.$i; done", Posix, false},
		{"cmd type nul then append", "type nul > build.log & nmake >> build.log", Cmd, false},

		{"left empty", ": > ~/notes.txt", Posix, true},
		{"bare redirect left empty", "> /var/tmp/report.csv", Posix, true},
		{"two files left empty", ": > a; : > b", Posix, true},
		{"one written, one left empty", ": > a.log; : > b.log; ./a.sh >> a.log", Posix, true},
		{"another file is appended to", ": > a; echo x >> b", Posix, true},
		{"written before, emptied after", "echo x >> a; : > a", Posix, true},
		{"emptied twice", ": > a; : > a", Posix, true},
		{"emptied, written, emptied again", ": > a; echo x >> a; : > a", Posix, true},
		{"only read afterwards", ": > a; cat a; wc -l a", Posix, true},
		{"only deleted afterwards", ": > a; rm a", Posix, true},
		{"cat /dev/null left empty", "cat /dev/null > ~/Documents/report.docx", Posix, true},
		{"log emptied", "> /var/log/auth.log", Posix, true},
		{"cmd type nul left empty", "type nul > C:\\Users\\dev\\notes.txt", Cmd, true},
		// The commands whose purpose is truncation are not output-file
		// initialisations and keep their tag whatever follows.
		{"truncate command", "truncate -s 0 app.log; ./run.sh >> app.log", Posix, true},
		{"cp /dev/null", "cp /dev/null app.log", Posix, true},
		{"Clear-Content", "Clear-Content C:\\logs\\app.log", PowerShell, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(tc.cmd, tc.d)
			if got := slices.Contains(f.Destructive, "truncate_file"); got != tc.want {
				t.Errorf("truncate_file = %v, want %v (destructive %v, writes %v)\ncommand: %s", got, tc.want, f.Destructive, f.Writes, tc.cmd)
			}
		})
	}
}

// TestTruncateThenWriteFallbackLexer: the same rule when the real parser
// rejects the line and the tokeniser reads it.
func TestTruncateThenWriteFallbackLexer(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		want bool
	}{
		{"> t.log; go test ./... >> t.log; echo \"unterminated", false},
		{": > t.log; go test ./... >> t.log; echo \"unterminated", false},
		{"> t.log; go test ./...; echo \"unterminated", true},
		{": > a; : > b; echo \"unterminated", true},
	} {
		f := Analyze(tc.cmd, Posix)
		if f.ParseOK {
			t.Fatalf("%q parsed; the case is meant for the tokeniser", tc.cmd)
		}
		if got := slices.Contains(f.Destructive, "truncate_file"); got != tc.want {
			t.Errorf("%q: truncate_file = %v, want %v (destructive %v)", tc.cmd, got, tc.want, f.Destructive)
		}
	}
}

// TestLogTruncationStillClearsLogs: the log and history facts do not depend
// on the truncation tag.
func TestLogTruncationStillClearsLogs(t *testing.T) {
	for _, cmd := range []string{"> /var/log/auth.log", ": > /var/log/auth.log; echo rotated >> /var/log/auth.log"} {
		if f := Analyze(cmd, Posix); !slices.Contains(f.DefenseEvasion, "log_clear") {
			t.Errorf("%q: evasion = %v, want log_clear", cmd, f.DefenseEvasion)
		}
	}
	if f := Analyze(": > ~/.bash_history", Posix); !slices.Contains(f.DefenseEvasion, "history_clear") {
		t.Errorf("history truncation: evasion = %v, want history_clear", f.DefenseEvasion)
	}
}
