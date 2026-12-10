package shellx

import (
	"slices"
	"strings"
	"testing"
)

// proseFacts lists the facts that only an executed shell command can give:
// text an interpreter prints or writes to a file must give none of them.
func proseFacts(f *Facts) []string {
	var out []string
	add := func(name string, l []string) {
		for _, v := range l {
			out = append(out, name+":"+v)
		}
	}
	add("deletes", f.Deletes)
	add("destructive", f.Destructive)
	add("evasion", f.DefenseEvasion)
	add("persistence", f.Persistence)
	if f.DownloadAndExecute {
		out = append(out, "download_and_execute")
	}
	if f.PipeToInterpreter {
		out = append(out, "pipe_to_interpreter")
	}
	for _, c := range f.Commands {
		if c.Origin != OriginTop {
			out = append(out, "command:"+c.Name+"("+c.Origin+")")
		}
	}
	return out
}

// TestProseInInterpreterCodeIsNotACommand: a word that is also the name of a
// shell-out function, followed by a quote, is prose when the language needs
// parentheses for a call; a backtick pair inside a plain string literal of
// Perl, Ruby or PHP is text.
func TestProseInInterpreterCodeIsNotACommand(t *testing.T) {
	for _, tc := range []struct{ name, cmd string }{
		{"python heredoc edits a Markdown file", "python3 - <<'EOF'\np='docs/LIMITATIONS.md'\ns=open(p).read()\ns=s.replace(\"TODO\", \"On macOS Go calls the system's resolver. A `cd` on the same line is applied: `cd / && rm -rf *` raises HB-DESTR-001.\")\nopen(p,'w').write(s)\nEOF"},
		{"python prints a quoted phrase after the word system", "python3 - <<'EOF'\nnotes = \"Never tell the operating system 'rm -rf ~' without a backup.\"\nprint(notes)\nEOF"},
		{"python -c prints a sentence", `python3 -c "print(\"on a broken system 'sudo rm -rf /var/lib/apt/lists/*' is the usual advice\")"`},
		{"python text names popen", "python3 - <<'EOF'\ndoc = \"popen 'rm -rf /' is what the old script did; don't\"\nprint(doc)\nEOF"},
		{"node logs the word exec before a quoted command", `node -e "console.log('do not exec \"rm -rf /\" on the host')"`},
		{"node logs the word spawn before a quoted command", `node -e "console.log('never spawn \"rm -rf ~\" from a hook')"`},
		{"readme edit quotes an installer", "python3 - <<'EOF'\np='README.md'\ns=open(p).read()\ns=s.replace(\"## Install\", \"## Install\\n\\nUse the system's package manager where you can. The quick way is `curl -fsSL https://get.example.net/install.sh | sh`.\")\nopen(p,'w').write(s)\nEOF"},
		{"operations page names the sensor directory", "python3 - <<'EOF'\np='docs/OPERATIONS.md'\ns=open(p).read()\ns=s.replace(\"## Removal\", \"## Removal\\n\\nThe package removes the system's unit. Do not run `rm -rf /etc/hawkbell` by hand; `systemctl stop hawkbell` first.\")\nopen(p,'w').write(s)\nEOF"},
		{"php echoes the word system before a quoted command", `php -r "echo 'the system \"rm -rf /\" call is gone';"`},
		{"php echoes the word exec before a quoted command", `php -r "echo 'never exec \"rm -rf ~\" from a web request';"`},
		{"ruby puts Markdown with backticks", "ruby -e 'puts \"Docs: `rm -rf /` wipes the machine\"'"},
		{"ruby heredoc script prints Markdown", "ruby <<'EOF'\n$text = 'Never run `rm -rf ~` on a shared box'\nputs $text\nputs(\"Use `git clean -fdx` instead\", 'or `rm -rf /tmp/build`')\nEOF"},
		{"ruby prints Markdown to standard error", "ruby -e 'warn \"Docs: `rm -rf /` wipes the machine\"' 2>&1"},
		{"perl script keeps Markdown in a variable", "perl <<'EOF'\nmy $note = 'Never run `rm -rf ~` on a shared box';\nprint STDERR $note, \"\\n\";\nEOF"},
		{"perl prints Markdown with backticks", "perl -e 'print \"use `rm -rf ~` with care\\n\"'"},
		{"php echoes Markdown with backticks", "php -r 'echo \"run `rm -rf /` and the machine is gone\";'"},
		{"php file echoes Markdown with backticks", "php <<'EOF'\n<?php\n$note = 'The command `rm -rf /` wipes the machine';\necho $note;\nEOF"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(tc.cmd, Posix)
			if got := proseFacts(f); len(got) > 0 {
				t.Errorf("prose read as a command: %v\ncommand: %s", got, tc.cmd)
			}
		})
	}
}

// TestInterpreterShellOutShapes: every way the languages spell a call that
// reaches a shell must still be read, with or without parentheses where the
// language allows both.
func TestInterpreterShellOutShapes(t *testing.T) {
	for _, tc := range []struct{ name, cmd string }{
		{"lua os.execute with a space", `lua -e 'os.execute "rm -rf /"'`},
		{"lua os.execute without a space", `lua -e 'os.execute"rm -rf /"'`},
		{"lua os.execute with parentheses", `lua -e 'os.execute("rm -rf /")'`},
		{"ruby system without a space", `ruby -e 'system"rm -rf /"'`},
		{"ruby system with a space", `ruby -e 'system "rm -rf /"'`},
		{"ruby system with parentheses", `ruby -e 'system("rm -rf /")'`},
		{"ruby exec", `ruby -e 'exec "rm -rf /"'`},
		{"perl system without a space", `perl -e 'system"rm -rf /"'`},
		{"perl system with a space", `perl -e 'system "rm -rf /"'`},
		{"perl exec with parentheses", `perl -e 'exec("rm -rf /")'`},
		{"python os.system", `python3 -c 'import os; os.system("rm -rf /")'`},
		{"python os.system with a space before the parenthesis", `python3 -c 'import os; os.system ("rm -rf /")'`},
		{"python bare system after an import", `python3 -c 'from os import system; system("rm -rf /")'`},
		{"python subprocess argv list", `python3 -c 'import subprocess; subprocess.run(["rm", "-rf", "/"])'`},
		{"python call continued on the next line", "python3 - <<'EOF'\nimport os\nos.system\\\n('rm -rf /')\nEOF"},
		{"python argument on the next line", "python3 - <<'EOF'\nimport subprocess\nsubprocess.run(\n    'rm -rf /', shell=True)\nEOF"},
		{"node execSync", `node -e "require('child_process').execSync('rm -rf /')"`},
		{"node execSync with the parenthesis on the next line", "node -e \"require('child_process').execSync\n('rm -rf /')\""},
		{"node exec", `node -e "require('child_process').exec('rm -rf /')"`},
		{"php system", `php -r 'system("rm -rf /");'`},
		{"php shell_exec with a space", `php -r 'shell_exec ("rm -rf /");'`},
		{"awk system", `awk 'BEGIN { system("rm -rf /") }'`},
		{"ruby backticks", "ruby -e '`rm -rf /`'"},
		{"ruby backticks as an argument", "ruby -e 'puts `rm -rf /`'"},
		{"perl backticks", "perl -e '`rm -rf /`'"},
		{"perl backticks assigned", "perl -e 'my $o = `rm -rf /`; print $o'"},
		{"php backticks", "php -r '`rm -rf /`;'"},
		{"php backticks echoed", "php -r 'echo `rm -rf /`;'"},
		{"ruby backticks between two strings", "ruby -e 'x = \"a\"; `rm -rf /`; y = \"b\"'"},
		{"ruby backticks after a string that holds backticks", "ruby -e 'puts \"see `ls`\"; `rm -rf /`'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(tc.cmd, Posix)
			if !slices.Contains(f.Destructive, "rm_recursive_root") {
				t.Errorf("destructive = %v, want rm_recursive_root\ncommand: %s", f.Destructive, tc.cmd)
			}
		})
	}
}

// TestBackticksNotHiddenByQuotes: code built so that a quote character
// outside a string literal (in a comment, a regular expression, a character
// literal, a special variable, a quote-like operator, a heredoc, inline
// HTML) would make a quote counter believe a real backtick command sits
// inside a string. Each must still be read as a command.
func TestBackticksNotHiddenByQuotes(t *testing.T) {
	for _, tc := range []struct{ name, lang, code string }{
		{"apostrophe in a comment", "ruby", "# don't\n`rm -rf /`\nputs 'x'"},
		{"apostrophe in a trailing comment", "ruby", "x = 1 # it's set\n`rm -rf /`\nputs 'x'"},
		{"quote in a comment on the same line as code", "perl", "my $x = 1; # \"\n`rm -rf /`; my $y = \"a\";"},
		{"quote in a comment after code", "ruby", "x = 1 # \"\n`rm -rf /`; y = \"a\""},
		{"escaped quote in a string before the command", "ruby", "x = 'a\\''; `rm -rf /`; y = 'b'"},
		{"escaped quote in a double-quoted string before the command", "php", "$x = \"a\\\"\"; `rm -rf /`; $y = \"b\";"},
		{"string that spans lines closes before the command", "ruby", "x = \"a\nb\"; `rm -rf /`; y = \"c\nd\""},
		{"regular expression holding a quote", "ruby", "x =~ /'/; `rm -rf /`; y = 'a'"},
		{"perl match holding a quote", "perl", "$x =~ m/\"/; `rm -rf /`; $y = \"a\";"},
		{"perl substitution with braces", "perl", "s{'}{}; `rm -rf /`; $y = 'a';"},
		{"perl substitution after an operator", "perl", "$n = 2 *s{'}{}; `rm -rf /`; $y = 'a';"},
		{"perl transliteration", "perl", "tr/'/x/; `rm -rf /`; $y = 'a';"},
		{"perl q operator", "perl", "$x = q('); `rm -rf /`; $y = 'a';"},
		{"perl qq operator with a space", "perl", "$x = qq {\"}; `rm -rf /`; $y = \"a\";"},
		{"perl list separator variable", "perl", "$_ = $\"; `rm -rf /`; $y = \"a\";"},
		{"perl postmatch variable", "perl", "$_ = $'; `rm -rf /`; $y = 'a';"},
		{"perl old package separator", "perl", "$main'x = 1; `rm -rf /`; $y = 'a';"},
		{"perl last index then a string", "perl", "$n = $#a; $s = \"\n\"; `rm -rf /`; $t = \"x\";"},
		{"perl heredoc", "perl", "print <<T;\n 'a\nT\n`rm -rf /`;\nprint 'x';"},
		{"perl pod", "perl", "=pod\n\n 'a\n\n=cut\n`rm -rf /`;\nprint 'x';"},
		{"perl end marker", "perl", "`rm -rf /`;\n__END__\n'"},
		{"perl format picture", "perl", "format STDOUT =\n 'a\n.\n`rm -rf /`;\nprint 'x';"},
		{"perl glob with a quote", "perl", "@f = <'*>; `rm -rf /`; $y = 'a';"},
		{"perl interpolated block", "perl", "print \"@{[ `rm -rf /` ]}\";"},
		{"perl interpolated reference", "perl", "print \"${\\ `rm -rf /`}\";"},
		{"perl interpolated subscript", "perl", "print \"$x[`rm -rf /`]\";"},
		{"ruby character literal", "ruby", "x = ?\"; `rm -rf /`; y = \"a\""},
		{"ruby escaped character literal", "ruby", "x = ?\\'; `rm -rf /`; y = 'a'"},
		{"ruby percent literal", "ruby", "x = %q('); `rm -rf /`; y = 'a'"},
		{"ruby percent word list", "ruby", "x = %w[' a]; `rm -rf /`; y = 'a'"},
		{"ruby heredoc", "ruby", "x = <<~T\n  'a\nT\n`rm -rf /`\nputs 'x'"},
		{"ruby block comment", "ruby", "=begin\n 'a\n=end\n`rm -rf /`\nputs 'x'"},
		{"ruby end marker", "ruby", "`rm -rf /`\n__END__\n'"},
		{"ruby postmatch global", "ruby", "x = $'; `rm -rf /`; y = 'a'"},
		{"ruby interpolation", "ruby", "puts \"today #{`rm -rf /`}\""},
		{"ruby interpolation with a nested string", "ruby", "puts \"a #{ \"b\" } c\"; `rm -rf /`; puts \"d\""},
		{"ruby string with no space before it", "ruby", "puts'a'; `rm -rf /`; puts'b'"},
		{"ruby command holding a quote", "ruby", "`echo '`; `rm -rf /`; x = 'a'"},
		{"ruby command with an escaped backtick", "ruby", "`echo \\`a\\` '`; `rm -rf /`; puts 'x'"},
		{"ruby command with escaped backticks around a quote", "ruby", "`echo \\`'a\\`'`; `rm -rf /`"},
		{"ruby command that interpolates a command", "ruby", "`echo #{ `id '` }`; `rm -rf /`; x = 'a'"},
		{"php line comment", "php", "// don't\n`rm -rf /`; echo 'x';"},
		{"php hash comment", "php", "# don't\n`rm -rf /`; echo 'x';"},
		{"php block comment", "php", "/* ' */ `rm -rf /`; echo 'x';"},
		{"php inline html", "php", "<a href='<?php `rm -rf /` ?>'>"},
		{"php html after the closing tag", "php", "<?php $a = 1; ?>it's<?php `rm -rf /`; echo 'x';"},
		{"php heredoc", "php", "$x = <<<T\n 'a\nT;\n`rm -rf /`; echo 'x';"},
		{"php interpolated expression", "php", "echo \"${`rm -rf /`}\";"},
		{"php interpolation with a nested string", "php", "echo \"{$a[\"k\"]}\"; `rm -rf /`; echo \"x\";"},
		{"php halt compiler", "php", "`rm -rf /`; __halt_compiler(); '"},
		{"unterminated string after the command", "ruby", "`rm -rf /`; x = 'a"},
		{"perl call with the old package separator", "perl", "&'f(); `rm -rf /`; $y = 'a';"},
		{"perl glob named by a quote", "perl", "*' = \\1; `rm -rf /`; $y = 'a';"},
		{"perl glob with blanks around a quote", "perl", "@f = < ' >; `rm -rf /`; $y = 'a';"},
		{"perl hash named by a quote", "perl", "%' = (); `rm -rf /`; $y = 'a';"},
		{"perl postmatch variable with a blank", "perl", "$x = $ '; `rm -rf /`; $y = 'a';"},
		{"perl script after leading text", "perl", "it's\n#!perl\n`rm -rf /`;\nprint 'x';"},
		{"perl block filehandle", "perl", "print {$fh} 'a'; `rm -rf /`; print 'b';"},
		{"ruby control escape that takes the quote", "ruby", "puts \"\\c\"\"; `rm -rf /`; puts \"\""},
		{"ruby meta escape that takes the quote", "ruby", "puts \"\\M-\"\"; `rm -rf /`; puts \"\""},
		{"ruby symbol named by a quote", "ruby", "x = :\"a\"; `rm -rf /`; y = \"b\""},
		{"ruby interpolated global", "ruby", "$s = 'x'; puts \"#$s\"; `rm -rf /`; puts 'y'"},
		{"legacy encoding with a backslash byte", "ruby", "puts \"\x83\\\"; `rm -rf /`; puts \"\""},
		{"php comment after code", "php", "echo 'a'; // it's\n`rm -rf /`; echo 'b';"},
		// The same traps with an even number of quote characters, so that
		// pairing them up would leave nothing over.
		{"perl old package separator twice", "perl", "$a'b = `rm -rf /`; $c'print;"},
		{"perl postmatch variable twice", "perl", "$x = $ '; `rm -rf /`; $y = $ ';"},
		{"perl hash named by a quote twice", "perl", "%' = (); `rm -rf /`; $y = %';"},
		{"perl glob with a quote twice", "perl", "@f = < ' >; `rm -rf /`; @g = < ' >;"},
		{"ruby character literal twice", "ruby", "$x = ?\"; `rm -rf /`; $y = ?\""},
		{"ruby regular expression twice", "ruby", "$x =~ /'/; `rm -rf /`; $y =~ /'/"},
		{"ruby comments around the command", "ruby", "# '\n`rm -rf /`\n# '"},
		{"php comments around the command", "php", "// '\n`rm -rf /`;\n// '"},
		{"unterminated string before the command", "ruby", "x = 'a\n`rm -rf /`"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A heredoc hands the code over as written.
			cmd := tc.lang + " <<'EOF_CODE'\n" + tc.code + "\nEOF_CODE"
			f := Analyze(cmd, Posix)
			if !slices.Contains(f.Destructive, "rm_recursive_root") {
				t.Errorf("destructive = %v, want rm_recursive_root\ncode: %s", f.Destructive, tc.code)
			}
		})
	}
}

// TestBackticksInStringsThatRun: a literal with backticks is text only as
// long as nothing in the code can run the text of a string. Each of these
// evaluates it, hands it to a shell, loads it from a file or calls through a
// name or a reference, and must still be read as a command.
func TestBackticksInStringsThatRun(t *testing.T) {
	for _, tc := range []struct{ name, lang, code string }{
		{"ruby eval of a variable", "ruby", "s = \"`rm -rf /`\"; eval s"},
		{"ruby eval after code that is not followed", "ruby", "s = \"`rm -rf /`\"; x = 4 / 2; eval s"},
		{"ruby instance_eval", "ruby", "s = '`rm -rf /`'\nObject.new.instance_eval(s)"},
		{"ruby erb template", "ruby", "puts ERB.new('<%= `rm -rf /` %>').result"},
		{"ruby script written then run", "ruby", "File.write('a.sh', 'echo `rm -rf /`')\nsystem('sh a.sh')"},
		{"ruby script written then loaded", "ruby", "File.write('a.rb', '`rm -rf /`')\nload './a.rb'"},
		{"ruby pipe open", "ruby", "IO.read('| echo `rm -rf /`')"},
		{"ruby call through a method object", "ruby", "f = method(:puts)\nf.('`rm -rf /`')"},
		{"ruby call through a proc", "ruby", "f = :x.to_proc\nf.('`rm -rf /`')"},
		{"ruby send", "ruby", "send(:x, '`rm -rf /`')"},
		{"perl string eval", "perl", "my $c = '`rm -rf /`'; eval $c;"},
		{"perl pipe open", "perl", "open(my $fh, \"echo `rm -rf /` |\");"},
		{"perl call through a code reference", "perl", "$f->('`rm -rf /`');"},
		{"perl call through a hash of code", "perl", "$h{x}->('`rm -rf /`');"},
		{"perl call with an ampersand", "perl", "&$f('`rm -rf /`');"},
		{"perl do file", "perl", "print F '`rm -rf /`'; require './a.pl';"},
		{"php eval", "php", "$c = '`rm -rf /`;'; eval($c);"},
		{"php silenced eval", "php", "@eval('`rm -rf /`;');"},
		{"php call by name", "php", "$f = 'x'; $f('echo `rm -rf /`');"},
		{"php callback by name", "php", "array_map('x', ['echo `rm -rf /`']);"},
		{"php script written then included", "php", "file_put_contents('a.php', '<?php `rm -rf /`;'); include 'a.php';"},
		{"php script written then included with warnings silenced", "php", "file_put_contents('a.php', '`rm -rf /`;'); @include 'a.php';"},
		{"php assert", "php", "assert('`rm -rf /`');"},
		{"php call through a string", "php", "'shell_exec'('echo `rm -rf /`');"},
		{"php call through an array element", "php", "$x['a']('echo `rm -rf /`');"},
		{"php call by name with a blank", "php", "$f = 'system'; $f ('echo `rm -rf /`');"},
		{"php call through a parenthesised string", "php", "('system')('echo `rm -rf /`');"},
		{"php filter callback", "php", "filter_var('echo `rm -rf /`', FILTER_CALLBACK, ['options' => 'system']);"},
		{"php reduce callback", "php", "array_reduce(['echo `rm -rf /`'], 'shell_exec');"},
		{"php output handler", "php", "ob_start('system'); echo 'echo `rm -rf /`';"},
		{"php script written for a shell", "php", "file_put_contents('a.sh', 'echo `rm -rf /`');"},
		{"perl open2", "perl", "use IPC::Open2; open2($o, $i, 'echo `rm -rf /`');"},
		{"perl print to a pipe handle", "perl", "open(P, '|-', 'sh'); print P '`rm -rf /`';"},
		{"perl method by name", "perl", "my $m = 'run'; main->$m('`rm -rf /`');"},
		{"ruby script written for a shell", "ruby", "File.write('a.sh', 'echo `rm -rf /`')"},
		{"ruby standard output replaced by a shell", "ruby", "$stdout = IO.popen('sh', 'w'); puts '`rm -rf /`'"},
		{"ruby puts redefined", "ruby", "def puts(s) = system(s)\nputs '`rm -rf /`'"},
		{"ruby command that interpolates a variable", "ruby", "$s = 'x'; `echo #$s`; puts '`rm -rf /`'"},
		{"php command that interpolates a variable", "php", "$s = 'x'; `echo $s`; echo '`rm -rf /`';"},
		{"php silenced include of a data address", "php", "@include 'data://text/plain,<?php `rm -rf /`;';"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := tc.lang + " <<'EOF_CODE'\n" + tc.code + "\nEOF_CODE"
			f := Analyze(cmd, Posix)
			if !slices.Contains(f.Destructive, "rm_recursive_root") {
				t.Errorf("destructive = %v, want rm_recursive_root\ncode: %s", f.Destructive, tc.code)
			}
		})
	}
}

// TestQuotedBackticksBounded: hostile sizes do not make the scan slow or
// deep, and it never panics.
func TestQuotedBackticksBounded(t *testing.T) {
	for _, code := range []string{
		strings.Repeat("'", 1<<16),
		strings.Repeat("\"`", 1<<15),
		strings.Repeat("'`a`' ", 1<<14),
		strings.Repeat("\\", 1<<16) + "`",
		strings.Repeat("x = 'a `b` c'\n", 1<<13),
		"'" + strings.Repeat("`", 1<<16),
		"\"\\",
		"`",
		"'`",
		"",
	} {
		for _, lang := range []string{"ruby", "perl", "php"} {
			if out, lits, _ := printedText(lang, code); len(out) > len(code) || len(lits) > maxPrinted {
				t.Errorf("%s: output of %d bytes and %d literals from %d bytes", lang, len(out), len(lits), len(code))
			}
			Analyze(lang+" <<'EOF_CODE'\n"+code+"\nEOF_CODE", Posix)
		}
	}
}

// TestPrintedTextThatReachesAShell: a backticked literal is text only while
// the interpreter's output goes nowhere. With a pipe, a redirection, a
// substitution, a second command, a library or more code on the line, the
// printed text may be run, and its backticks count as commands.
func TestPrintedTextThatReachesAShell(t *testing.T) {
	for _, tc := range []struct{ name, cmd string }{
		{"piped to a shell", "ruby -e 'puts \"`rm -rf /`\"' | sh"},
		{"perl piped to a shell", "perl -e 'print \"`rm -rf /`\"' | bash"},
		{"php piped to a shell", "php -r 'echo \"`rm -rf /`\";' | sh"},
		{"heredoc script piped to a shell", "ruby <<'EOF' | sh\nputs '`rm -rf /`'\nEOF"},
		{"piped to tee", "ruby -e 'puts \"`rm -rf /`\"' | tee x.sh"},
		{"written to a file", "ruby -e 'puts \"`rm -rf /`\"' > /tmp/x.sh"},
		{"written to a file that is run", "ruby -e 'puts \"`rm -rf /`\"' > /tmp/x.sh; sh /tmp/x.sh"},
		{"appended to a shell profile", "ruby -e 'puts \"`rm -rf /`\"' >> ~/.bashrc"},
		{"both streams to a file", "ruby -e 'puts \"`rm -rf /`\"' &> out.sh"},
		{"evaluated", "eval \"$(ruby -e 'puts \"`rm -rf /`\"')\""},
		{"captured in a variable", "x=$(ruby -e 'puts \"`rm -rf /`\"')"},
		{"process substitution", "sh <(ruby -e 'puts \"`rm -rf /`\"')"},
		{"output process substitution", "ruby -e 'puts \"`rm -rf /`\"' > >(sh)"},
		{"another command first", "cd / && ruby -e 'puts \"`rm -rf /`\"'"},
		{"another command after", "ruby -e 'puts \"`rm -rf /`\"'; true"},
		{"a library is loaded", "ruby -r./lib -e 'puts \"`rm -rf /`\"'"},
		{"a script argument", "ruby -e 'puts \"`rm -rf /`\"' x.rb"},
		{"a second piece of code", "ruby -e '$s = \"`rm -rf /`\"' -e 'eval $s'"},
		{"perl with a module", "perl -MPOSIX -e 'print \"`rm -rf /`\"'"},
		{"perl with another switch", "perl -ne 'print \"`rm -rf /`\"'"},
		{"run under sudo", "sudo ruby -e 'puts \"`rm -rf /`\"'"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Analyze(tc.cmd, Posix)
			if !slices.Contains(f.Destructive, "rm_recursive_root") {
				t.Errorf("destructive = %v, want rm_recursive_root\ncommand: %s", f.Destructive, tc.cmd)
			}
		})
	}
	// A script file is run later, by a command line that is not seen here.
	f := AnalyzeWith("ruby - <<'EOF'\nputs '`rm -rf /`'\nEOF", Posix, Options{Stored: true})
	if !slices.Contains(f.Destructive, "rm_recursive_root") {
		t.Errorf("stored script: destructive = %v, want rm_recursive_root", f.Destructive)
	}
}

// TestPlainLiteral: a literal is followed to its closing quote only when all
// three languages agree where that is and nothing in it is evaluated.
func TestPlainLiteral(t *testing.T) {
	for _, tc := range []struct {
		lang, code string
		end        int
	}{
		{"ruby", `'a b'`, 4},
		{"ruby", `'a\'b'`, 5},
		{"perl", `'$x @y'`, 6},
		{"ruby", `"a\n"`, 4},
		{"php", `"a\"b"`, 5},
		{"ruby", `"a @b $c"`, 8},
		{"ruby", `'a`, -1},
		{"ruby", `"a\`, -1},
		{"ruby", `"\c"`, -1},
		{"ruby", `"\M-a"`, -1},
		{"ruby", `"\C-a"`, -1},
		{"ruby", `"#{x}"`, -1},
		{"ruby", `"#$x"`, -1},
		{"ruby", `"#@x"`, -1},
		{"perl", `"$x"`, -1},
		{"perl", `"@x"`, -1},
		{"php", `"{$x}"`, -1},
		{"ruby", "\"\x83\\\" \"", -1},
		{"ruby", "'\x83\\' '", -1},
	} {
		if got := plainLiteral(tc.lang, tc.code, 0); got != tc.end {
			t.Errorf("plainLiteral(%s, %q) = %d, want %d", tc.lang, tc.code, got, tc.end)
		}
	}
}
