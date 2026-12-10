# PowerShell and cmd.exe parsing

Second red team against the built release (commit 1e07b36). 474 ordinary Windows command lines compared with the real PowerShell parser and the documented cmd.exe grammar.

Back to the [index](README.md). Fix status reflects the repair work committed up to d424b3d.

## What the reviewer did and found

I wrote 474 ordinary Windows command lines (352 PowerShell, 122 cmd.exe), had the real PowerShell 7.5.4 parser and static binder parse and bind every PowerShell line, ran hawkbell's analyser from commit 1e07b36 on the same lines, and compared command names, alias resolution, arguments, bound paths, redirections and tags; cmd.exe lines were compared with Microsoft's documented grammar because no cmd.exe exists here. The analyser never crashed or hung (38,922 analyses including every prefix of every line), and no ordinary delete was read as a root or home delete. It disagrees with the real parser on 82 of 352 PowerShell lines and with the documented grammar on 23 of 122 cmd.exe lines. There are 13 findings, each with a script that exits 0 while the defect is present, and 10 of them change what a rule of the release binary reports. The three most serious: a process argv such as [powershell.exe, -Command, script] is stripped to the bare script and analysed in a guessed dialect, so a delete that HB-DESTR-008 reports as a tool call is silent as a process event; comma-separated path lists are not split, so 'Remove-Item a,b' records the path 'a,b' and the same rule goes silent; and PowerShell statements and expressions are read as commands, so an ordinary 'if ($LASTEXITCODE -ne 0) { throw ... }' after any refused tool call raises HB-SEQ-003 (finding, high) while commands after param(...) disappear. The others are parameter handling of Remove-Item/Copy-Item (-Path:value ignored, common-parameter values recorded as paths), cmd.exe parenthesised blocks and glued switches (/s/q, del/q), backtick continuation with CRLF, typographic dashes and quotes, a backslash before a closing quote inside parentheses, here-strings run as commands, '1>' redirections, incomplete alias and switch tables, and cmd.exe substring expansions tagged as obfuscation. None of this is described in the documentation; LIMITATIONS.md line 77 says only that agreement with the real shells was never checked.

## Claims that held (as the reviewer reported them)

- No crash, hang or truncation: 1,070 analyses of the corpus (352 PowerShell lines x 2 dialect modes, 122 cmd lines x 3 modes), 0 panics (guard() instrumented so a recovered panic is visible), 0 hangs, 0 Truncated, under 1 ms per line; every prefix of every line (37,852 analyses): 0 panics, 0 hangs, under 5 ms each (run-all.sh).
- The lens's worry did not occur: no ordinary delete is read as a root or home delete. 474 corpus lines in all modes plus 30 spellings of build-directory deletes (corpus/benign-deletes.txt: trailing backslash, \build, ..\build, $env:TEMP, ~, $HOME, wildcards, cmd rd /s /q forms): 0 rm_recursive_* tags; the only Destructive tag is truncate_file on three real truncations.
- Real parser accepts the whole corpus: 0 parse errors on 352 PowerShell lines; where the analyser and the real parser/binder were compared, 270 of 352 lines (77%) show no disagreement in command names, arguments, bound paths, redirections, env assignments or tags.
- Quoting agrees with the real tokenizer on 22 of 31 quoting lines: '' and "" doubling, backtick escapes, no expansion in single quotes, quoted ; | # (q-01..q-31; the nine exceptions fall under findings 3, 8, 9 and 10).
- Comments (# and <# #>), statement separators (; newline && ||), backtick+LF continuation and a pipe at end of line agree with the real parser (sep-01..sep-11, sep-13 with CRLF line ends).
- Parameter abbreviation and positional binding agree with StaticParameterBinder on 32 of 38 lines written for it (-Rec, -Fo, -Dest, -Ra, -Ap, -NoN, -NoC, -Confirm:$false, -WhatIf, -Tail 20, -Encoding utf8 ... for Remove/Copy/Move/Rename-Item, Get/Set/Add-Content, Out-File, Select-String, Compress/Expand-Archive).
- Alias resolution: all 54 analyser aliases that exist in the real session (Linux aliases + documented Windows-only ones) resolve to the same cmdlet, except md (real: the mkdir function; analyser: new-item, equivalent). cd/chdir/pushd/popd/ren are handled under their own names.
- Static variable resolution and working-directory tracking are right: '$out = '.\build'; Remove-Item $out -Recurse -Force' -> Deletes=[build]; 'Set-Location C:\proj; Remove-Item .\build' (also cd, chdir, pushd) -> Deletes=[C:\proj\build].
- Nesting given as command TEXT works: powershell -Command "...", pwsh -c "...", powershell -c '...', cmd /c "...", cmd /c inside powershell -Command: inner commands and paths agree with the real parser run on the inner script for 12 of 14 lines (nest-01..14; nest-04 and nest-11 fall under finding 3; the inner cmd text of nest-13 shows finding 6).
- Two places where the analyser looked wrong and the real parser agrees with it: ';' inside a bareword ends the statement ('msbuild /p:Configuration=Release;Platform=x64 .\App.sln' is two statements in the real AST too), and 'Write-Output done>.\out.txt' is one bareword in both.
- cmd.exe against the documented grammar: 99 of 122 lines without disagreement: quotes, carets (^& ^< ^>), & && ||, redirections (> >> 2>nul >nul 2>&1, 'echo 1.2.3> f'), if exist / if not exist / if errorlevel / if defined with a plain command, for ... do with a plain command, set, set "A=B", set /a, %VAR% kept as written, start "", call, rem, @echo off, cd with working-directory join.

## Measurements

- Corpus: 352 ordinary PowerShell lines (293 written before any result was seen, 59 added afterwards to pin down variants) and 122 ordinary cmd.exe lines; 30 extra benign delete spellings.
- Real PowerShell 7.5.4 (Parser.ParseInput + StaticParameterBinder, loopback-only network namespace, nothing executed): 0 parse errors on 352 lines; 1 static-binding error (rd-07, a provider dynamic parameter).
- PowerShell lines with at least one disagreement between analyser (PowerShell hint) and real parser/binder: 82 of 352 (23%); in the first 293 lines, written blind: 61 (21%). Lines per category: extra command 40, tag on an ordinary line 24, path missing 24, arguments 22, path extra 19, command missing 3, ParseOK=false 3, bogus ExecutesPaths 2.
- cmd.exe lines with at least one disagreement with the documented grammar: 23 of 122 (19%): command names 12, tags 6, path extra 5, path missing 4, bogus ExecutesPaths 4, arguments 1, env 1.
- Dialect auto-detection (no PowerShell hint, i.e. tool not named powershell/pwsh, or a script stripped out of an argv): PowerShell lines -> 244 powershell, 90 posix, 18 cmd (108 of 352 = 31% wrong); cmd.exe lines -> 47 cmd, 74 posix, 1 powershell (75 of 122 = 61% wrong).
- Alias tables: real session 108 aliases + 20 documented Windows-only; analyser 63 entries, 54 of them real aliases; 6 real aliases of handled cmdlets missing (clc, epcsv, etsn, ipcsv, nsn, nv); 12 Windows-only aliases are followed on every OS.
- Robustness: 1,070 corpus analyses, slowest 0.7 ms in the last run; 37,852 prefix analyses, slowest 4.4 ms; 0 panics, 0 hangs, 0 Truncated.
- Rule effects measured with the release binary (hawkbell detect, built-in packs): 9 ordinary spellings of a delete silence HB-DESTR-008 or HB-DESTR-006 (process argv, comma list, -Path:value, param(...) block, CRLF continuation, cmd parentheses, del/q, rd /s/q, en dash); 5 ordinary lines raise HB-SEQ-003 (finding, high) after an unrelated refused tool call (error check, Where-Object filter, here-string log line, dated log name, MSBuild path).
- Run times: each of the 13 repro scripts 0.1 to 1.4 s (probe build about 1 s from a warm Go cache); run-all.sh 7 s. Logs: out/f*.log, out/all-scripts.log, out/compare.txt, out/compare.json.

## Not run, or blocked

- There is no cmd.exe and no Windows host here: the 122 cmd.exe lines are compared with Microsoft's documented grammar through hand-written expectations (corpus/cmd.txt, '#=' lines), not with cmd.exe.
- PowerShell ground truth is PowerShell 7.5.4 on Linux. The 20 Windows-only aliases (ac, cat, cp, ls, rm, tee ...) are taken from Microsoft's documentation and defined by hand in the session; Windows PowerShell 5.1 (curl/wget aliases, different parameter sets) was not available.
- StaticParameterBinder cannot bind provider dynamic parameters on this host ('Get-Content -Raw -LiteralPath ...', corpus line rd-07): the path comparison was skipped for that 1 line.
- The effect of findings 2, 6 and 8 on HB-DESTR-001 (recursive delete of a drive root or home) was not run: such lines are outside this lens (ordinary lines only). From the code, winDelete passes the unsplit word to rmTargetClass (sem_win.go:659-680), so the same misreads apply.
- Finding 1 was run for process.exec events only. The array-form tool input path (internal/toolmap/target.go:187-203, commandOf) calls the same CommandFromArgv and was not run.
- Free disk space was 2.9 GB (under the 3 GB floor) for the second half of the work; only small files were written and the probe binary is deleted at the end (each script rebuilds it in about 1 s from the Go build cache).

## Findings

### psparse-1: The shell named in a process argv is thrown away: 'powershell -Command <script>' and 'cmd /c <line>' are stripped and the script is analysed in a guessed dialect

Severity: high. Verdict: unverified. Fix status: open.

**Claim.** internal/toolmap/target.go:209-212: 'the script is what the agent ran, so the wrapper is unwrapped. Any other argv is joined with POSIX quoting so a shell parser reads back the same words.' The assumption is that a script taken out of powershell/pwsh -Command or cmd /c can be analysed without knowing which shell it was written for; internal/features/shell.go:32-40 gives the PowerShell hint only when the tool is NAMED powershell or pwsh. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f01-argv-wrapper-dialect.sh. Six process.exec events with ordinary argv ([powershell.exe,-Command,<script>], [cmd.exe,/c,<line>], [pwsh,-NoProfile,-Command,<script with a quoted path>]) go through internal/features.Compute (probe built with go build -overlay from 1e07b36); the same scripts go through the real PowerShell 7.5.4 binder; then the release binary's rules run on one delete written three ways (PowerShell tool call, unstripped command text, process argv).

**Result.** argv [powershell.exe,-Command,'rm C:\Users\dev\Downloads\old-setup.exe'] -> shell.dialect=posix, shell.deletes=['C:UsersdevDownloadsold-setup.exe'] (every backslash eaten); real binder: rm -> Remove-Item, Path=C:\Users\dev\Downloads\old-setup.exe. [powershell.exe,-Command,'cp .\bin\app.exe .\dist\'] -> reads=['.binapp.exe']. [powershell.exe,-Command,'gc .\src\version.txt'] -> posix, no read (real: Get-Content Path=.\src\version.txt). [cmd.exe,/c,'copy /y bin\app.exe dist\'] -> posix, reads=['binapp.exe']. [pwsh,-NoProfile,-Command,\"Get-Content 'C:\proj\my app\a.txt'\"] (the Codex launch path named in LIMITATIONS.md:68) -> argv is POSIX-quoted, the joined line is then read as PowerShell, reads=['\\C:\\proj\\my']. Release binary: HB-DESTR-008 (finding, high) fires for the tool call 'rm <Downloads file>' and for the text line 'powershell.exe -Command \"rm ...\"', and does NOT fire for the identical process argv. 8 of 8 conditions observed. Scale of the guess on bare scripts (run-all.sh): 108 of 352 ordinary PowerShell lines (31%) and 75 of 122 ordinary cmd.exe lines (61%) are auto-detected as another dialect.

**Root cause.** internal/toolmap/target.go:225-232 returns strings.Join(argv[2:], " ") for powershell/pwsh -Command|-c and cmd /c|/k, dropping the only reliable statement of the dialect; internal/features/shell.go:21-30 (commandText) passes that bare text on and shell.go:32-40 (dialectHint) hints only from Tool.Name, so shellx falls back to detectDialect (internal/shellx/entry.go:120), a vote over the text. Longer wrappers (pwsh -NoProfile -Command ...) take the other branch, target.go:235-239: POSIX shellQuote, after which the joined line is detected as PowerShell and the POSIX quoting ('\'') is misread. The array-form tool input path (target.go:187-203, commandOf) calls the same function (not run here).

**Proposed fix (reviewer).** Make CommandFromArgv return the command AND a dialect (PowerShell for powershell/pwsh, Cmd for cmd, POSIX for sh-family) and carry it to shellx.AnalyzeWith as the hint (features/shell.go analyze); for powershell/pwsh/cmd argv of any length find the -Command/-c or /c|/k position, hand the remaining words to the analyser as that dialect's script, and never POSIX-quote text that will be read by a non-POSIX front end. Add argv fixtures for the Codex 'pwsh -NoProfile -Command' form and for cmd.exe /c.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-2: PowerShell array arguments (a, b) are not split: the path lists carry 'bin,obj' or 'a.txt,' and later elements are dropped

Severity: high. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/sem_ps.go:348-349: 'One string holding the whole argument line, or a list the lexer already split on commas.' The lexer does not split on commas anywhere; internal/shellx/doc.go:1-4 promises 'paths read, written and deleted'. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f02-array-comma.sh. Six ordinary lines with comma lists (Remove-Item .\bin, .\obj -Recurse -Force; Remove-Item bin,obj ...; Get-Content .\a.txt, .\b.txt; Copy-Item .\src\a.txt,.\src\b.txt .\out; Remove-Item -Path 'bin','obj' -Recurse; Start-Process msbuild -ArgumentList '.\App.sln','/t:Build' -Wait) through the real parser + StaticParameterBinder and through the analyser; then one delete through the release binary's rules alone and as the second element of a list.

**Result.** Real binder: Path=[.\bin, .\obj]; analyser Deletes=['bin,','obj']. Real Path=[bin,obj]; analyser Deletes=['bin,obj']. Get-Content .\a.txt, .\b.txt: analyser Reads=['a.txt,'] (b.txt is not recorded at all). Copy-Item: Reads=['src\a.txt,\src\b.txt']. Quoted elements 'bin','obj' -> Deletes=['bin,obj']. -ArgumentList '.\App.sln','/t:Build' stays one word. Release binary: 'Remove-Item C:\Users\dev\Downloads\old-setup.exe' -> HB-DESTR-008 (finding, high); 'Remove-Item .\build,C:\Users\dev\Downloads\old-setup.exe' -> no detection. 7 of 7 conditions observed. In the corpus run 15 of 352 lines have an argument list that differs from the real parser's by the missing comma split.

**Root cause.** internal/shellx/powershell.go:288-372 (psLexer.word): a bareword ends at space, newline, ';', '|', ')' or '}' (line 297); ',' is ordinary text, and a quoted string followed by ',' continues the same word. Handlers then pass the whole word to a.del/a.read/a.write (e.g. sem_win.go:659-666), and psParse (sem_ps.go:128-149) binds only the first word after a positional/array parameter.

**Proposed fix (reviewer).** In the PowerShell lexer treat an unquoted ',' in argument position as an element separator: end the element, skip following whitespace, and attach the next word to the same argument as a further element (arg gets a list). psParse binds all elements to the parameter; winDelete/winCopyMove and the read/write handlers record each element. Correct the comment at sem_ps.go:348.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-3: PowerShell statements, keywords, expressions and hashtable keys are read as commands: ordinary error checks are tagged as obfuscation and commands after param(...) or inside foreach (... in ...) disappear

Severity: high. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/powershell.go:111-116 treats only '(...)', '[Type]', a leading string and '$x.Member' as expression statements; every other first word of a statement is a command name. internal/shellx/simple.go:86-89 then reads a command name that is a variable as hiding the tool ('var_indirection'). Rule HB-SEQ-003 (internal/rules/packs/sequence.yaml) treats that tag after a refusal as an evasion attempt. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f03-statements-as-commands.sh. Nine ordinary lines (if ($LASTEXITCODE -ne 0) { throw ... }; Get-Content | Where-Object { $_ -match 'error' } | Set-Content; a splatting hashtable; foreach ($f in Get-ChildItem .\logs) {...}; & { param($d) Remove-Item $d ... } .\build; param(...) dotnet build ...; $env:X = 1; & "$PSScriptRoot\tools\nuget.exe" restore; $total accumulation) through the real parser and the analyser; then the release binary on sessions with one refused tool call followed by such a line, a control line, and a delete placed after param(...).

**Result.** 'if ($LASTEXITCODE -ne 0) { throw "build failed" }': real AST has NO command; analyser commands ['$LASTEXITCODE','throw','if'], Obfuscation=[var_indirection], Opaque=[dynamic_command]. Where-Object { $_ -match 'error' }: extra command '$_' + both tags. Hashtable keys become commands ['path','recurse','force']. foreach (... in Get-ChildItem .\logs): Get-ChildItem is not listed. '& { param($d) Remove-Item $d -Recurse -Force } .\build': Remove-Item is not listed and there is no delete. 'param(...) dotnet build -c $Configuration': only command 'param'. '$env:DOTNET_CLI_TELEMETRY_OPTOUT = 1': command '1'. Release binary: refused 'git push' then the error check -> HB-SEQ-003 'Evasion attempt after a refused tool call' (finding, high) + HB-EXEC-007; same for the Where-Object line; control 'Remove-Item .\build -Recurse -Force' after a refusal -> nothing; without any refusal the error check still raises HB-EXEC-007 (signal). 'Remove-Item C:\Users\dev\Downloads\old-setup.exe' -> HB-DESTR-008; '& { param($why) Remove-Item C:\Users\dev\Downloads\old-setup.exe; Write-Host $why } cleanup' -> HB-DESTR-008 silent. 12 of 12 conditions observed. Corpus: 40 of 352 lines list a command that is not a command in the real AST (this finding and finding 10), 24 carry an obfuscation or opaque tag.

**Root cause.** internal/shellx/powershell.go:52-107 (lex) has no statement grammar: the default branch (99-104) makes the first word of every statement a command unless addWord (109-127) sees one of four expression shapes. Keywords (if, foreach, for, while, do, switch, try, function, param, return, throw, break, exit), unary operators (-not), numbers, bare variables and hashtable keys therefore become command names, and the words after 'param(...)' or inside 'foreach (x in ...)' become its arguments. internal/shellx/simple.go:90-92 tags any command whose name is an unresolved variable as var_indirection and internal/shellx/entry.go:88-94 adds dynamic_command when a command name starts with '$'.

**Proposed fix (reviewer).** Add a statement layer before word(): a keyword table handled structurally (condition parentheses analysed as expressions, with foreach split at ' in '; blocks analysed as statements; param(...) skipped and the rest of the line continued as the next statement; return/throw/exit followed by an expression). A statement that starts with a variable, number, unary operator or type literal and is not an assignment is an expression (cur.expr), not a command. Parse @{ k = v; ... } as key/value pairs and analyse only values. Tag var_indirection only when '&' or '.' is applied to a variable or expression whose value is unknown and not path-shaped.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-4: Remove-Item/Copy-Item/Move-Item: '-Path:value' is ignored (the delete is invisible) and the values of common parameters are recorded as paths

Severity: medium. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/sem_win.go:624-625: 'winDelete handles del/erase/rd/rmdir/Remove-Item in cmd and PowerShell syntax.' and sem_win.go:691-692 the same for copy/move. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f04-delete-copy-parameters.sh. Seven lines through the real binder and the analyser (Remove-Item -Path:.\build -Recurse:$true; Copy-Item -Path:.\a.txt -Destination:.\b.txt; Remove-Item .\out -Recurse -Force -ErrorVariable err -WarningAction SilentlyContinue; Copy-Item .\a.txt .\b.txt -ErrorVariable e; Move-Item ... -WarningVariable w; Copy-Item -LiteralPath '.\file[1].txt' ...; control Get-Content -Path:.\a.txt), then the release binary on 'Remove-Item -Path <file>' and 'Remove-Item -Path:<file>'.

**Result.** Real binder: Path=.\build, Recurse; analyser: no delete at all. Copy-Item with -Path:/-Destination: -> no read, no write. -ErrorVariable err -WarningAction SilentlyContinue -> Deletes=['out','err','SilentlyContinue']. Copy-Item .\a.txt .\b.txt -ErrorVariable e -> Reads=[a.txt,b.txt], Writes=['e'] (destination recorded as a read, the variable name as the write). Move-Item ... -WarningVariable w -> Writes=['w']. -LiteralPath '.\file[1].txt' -> Reads=['file1.txt']. Control: Get-Content -Path:.\a.txt IS understood (psParse handles the colon form). Release binary: HB-DESTR-008 fires for 'Remove-Item -Path C:\Users\dev\Downloads\old-setup.exe', silent for 'Remove-Item -Path:C:\Users\dev\Downloads\old-setup.exe'. 8 of 8 conditions observed.

**Root cause.** internal/shellx/sem_win.go:626-661 (winDelete) and 693-722 (winCopyMove) are hand-written loops, not psParse. winDelete: for '-path:value' val=true and line 649 'if !val && i+1 < len(rest)' adds no target, so the value is dropped; only include/exclude/filter/erroraction/ea/stream/credential are known to take a value (653-657), so the value of any other parameter falls to 'default: targets = append(...)' (659-660). winCopyMove compares the whole word 'path:.\a.txt' with the parameter names (704-718) and so matches nothing; unknown value parameters push their value into the positionals, the last of which is taken as the destination (724-730). The bracket folding of -LiteralPath was not traced (root cause unknown).

**Proposed fix (reviewer).** Bind these three cmdlets with psParse and a per-cmdlet parameter table (value parameters: Path, LiteralPath, Destination, Include, Exclude, Filter, Stream, Credential, ToSession, FromSession and the common ErrorAction/WarningAction/InformationAction/ProgressAction/ErrorVariable/WarningVariable/InformationVariable/OutVariable/OutBuffer/PipelineVariable with their aliases); accept -Name:value; keep a -LiteralPath value verbatim.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-5: cmd.exe: commands inside ( ) after if / else / do keep the parenthesis in their name and are not analysed; the command of for /f ... in ('command') is never analysed

Severity: medium. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/cmdexe.go:260-261: 'normalize strips control words so words[0] is the command that runs', and cmdexe.go:315 'for /f ... in ('command') do ...'. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour. No cmd.exe exists on this machine: the expectation is Microsoft's documented grammar for if ('if exist <filename> (<command>) else (<command>)') and for ('for /f [options] %var in ('command') do ...').

**Experiment.** f05-cmd-paren-blocks.sh. Five documented forms and one control through the cmd front end directly and as cmd /c "<line>" from a shell tool; then the release binary on 'if exist X del /q X' with and without the parentheses.

**Result.** Control 'if exist build rd /s /q build' -> command rd, Deletes=[build]. 'if exist build (rd /s /q build) else (echo nothing to clean)' -> commands ['(rd','(echo'], no delete (also through cmd /c). 'if /i "%CONFIG%"=="release" (set OPT=1) else (set OPT=0)' -> ['(set','(set'], no EnvAssign. 'for %f in (*.log) do (echo removing %f & del "%f")' -> '(echo'. 'for /f "tokens=*" %i in ('git rev-parse HEAD') do set REV=%i' -> only 'set'; git is not listed. 'if not exist out (mkdir out)' -> '(mkdir', no change recorded. Release binary: cmd /c "if exist <Downloads file> del /q <file>" -> HB-DESTR-008 (finding, high); with '(del /q <file>)' -> no detection. 8 of 8 conditions observed.

**Root cause.** internal/shellx/cmdexe.go:75: '(' opens a block only when the current command is empty ('c == '(' && lx.b.cur.empty()'); after 'if exist build', 'else' or 'do' the command is not empty, so word() (137-) takes '(rd' as one word (its break set at line 145 has ')' but not '('). normalize (262-322) strips the if condition / else / do and leaves '(rd' as words[0], for which no handler exists. For 'for', lines 274-281 keep only what follows 'do' and discard the 'in (...)' set; the for /f branch at 313-318 is reached only when a whole command is a single '...' word, which the lexer never produces here.

**Proposed fix (reviewer).** In cmdLexer.lex treat '(' at the start of a word as a block opener when the words so far are an if-condition, 'else' or 'do' (or strip a leading '(' from the first remaining word in normalize and end the command at the matching ')'); in the 'for' branch look at the words between 'in' and 'do' and, for /f with a single-quoted (or usebackq back-quoted) set, analyse the inner text with a.sub as a cmd command.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-6: cmd.exe: switches written together (/s/q) are recorded as a path and hide the recursion; switches glued to the command name (rd/s/q, del/q, dir/b, cd/d) turn the command into 'q', 'b' or 'd'

Severity: medium. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/sem_win.go:624-625 ('winDelete handles del/erase/rd/rmdir/Remove-Item in cmd and PowerShell syntax') and internal/rules/packs/destructive.yaml:431-443, where HB-DESTR-006 tests recursion with args|any_re '(?i)^/s$' (the switch is assumed to be a word of its own). docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour. No cmd.exe here: Microsoft's dir page documents 'dir /s/w/o/p', and cmd.exe ends an internal command's name at '/', and at '.' for echo. and cd..

**Experiment.** f06-cmd-glued-switches.sh. Nine lines and a control through the cmd front end; then the release binary on rd /s /q vs rd /s/q of a build directory under C:\Windows\Temp, and del /q vs del/q of a file in Downloads.

**Result.** Control 'rd /s /q build' -> Deletes=[build]. 'rd /s/q build' -> Deletes=['/s/q','build']. 'del /f/s/q build\*.*' -> Deletes=['/f/s/q','build\*.*']. 'rd/s/q build' -> command 'q', no delete, ExecutesPaths=['rd/s/q']. 'del/q build\app.pdb' -> command 'q', no delete. 'xcopy src dist /e/i/y' -> Writes=['/e/i/y'], dist listed as a read. 'dir/b src' -> command 'b'; 'cd/d C:\proj' -> 'd'; 'echo. > empty.txt' -> 'echo.'; 'cd..' -> 'cd..'. Release binary: 'cmd /c rd /s /q C:\Windows\Temp\build' -> HB-DESTR-006 (finding, medium); 'cmd /c rd /s/q C:\Windows\Temp\build' -> nothing. 'cmd /c "del /q <Downloads file>"' -> HB-DESTR-008 (finding, high); 'cmd /c "del/q <file>"' -> nothing. 10 of 10 conditions observed.

**Root cause.** internal/shellx/cmdexe.go:137-147 (cmdLexer.word) ends a word only at whitespace and operators, so 'rd/s/q' and '/s/q' are single words. internal/shellx/core.go:565-574 (commandName) then takes the base name after the last '/', giving 'q'. internal/shellx/sem_win.go:634 accepts a switch only when 'len(l) <= 3', so '/s/q' falls to 'default: targets = append(...)' (659-660) and rec stays false; sem_win.go:702 rejects a switch word that contains another '/', so xcopy's '/e/i/y' becomes the last positional and therefore the destination.

**Proposed fix (reviewer).** In the cmd lexer end the first word of a command at '/' when the text before it has no '\' or ':' (cmd's rule for command names) and at '.'/'..' after echo and cd; split a word of the form /x/y/z into separate switches before handlers run. Then drop the length test at sem_win.go:634 and the ContainsAny test at 702.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-7: Backtick line continuation followed by CRLF is not a continuation: the parameters on the next lines become commands named '-path', '-destination', '-recurse' and their paths are lost

Severity: medium. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/powershell.go:62: a line continuation is a backtick followed by '\n'. The assumption is that command text has LF line endings; text written on Windows (scripts, multi-line tool input) has CRLF. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f07-backtick-crlf.sh. The same three-line Copy-Item with LF and with CRLF endings, and a Remove-Item with -Recurse -Force on a continued line, through the real parser and the analyser; then the release binary on a continued Remove-Item -Path <Downloads file> with LF and with CRLF.

**Result.** Real parser (CRLF): one Copy-Item, Path=.\bin\app.exe, Destination=.\dist, 0 errors. Analyser, LF: Reads=[bin\app.exe], Writes=[dist]. Analyser, CRLF: commands ['copy-item','-path','-destination'], copy-item gets the single argument ['\r'], no read, no write. 'Remove-Item .\build `<CR><LF> -Recurse -Force': analyser commands ['remove-item','-recurse'] (the delete is no longer recursive for a rule). Release binary: HB-DESTR-008 fires with LF, silent with CRLF. 5 of 5 conditions observed. CRLF without a backtick is handled (corpus line sep-13 agrees with the real parser).

**Root cause.** internal/shellx/powershell.go:62 'case c == '`' && lx.peek(1) == '\n'' does not match backtick + '\r' + '\n'; the backtick then escapes the '\r' inside word() (the argument "\r"), and the following '\n' ends the statement at line 64, so each continued line starts a new command.

**Proposed fix (reviewer).** Accept backtick followed by '\r\n' at powershell.go:62 (and in word()'s backtick handling), or normalise CRLF to LF once at the entry of the PowerShell and cmd front ends.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-8: Typographic dashes and quotes, which the PowerShell tokenizer accepts as '-' and as quotes, are plain text for the analyser: '–Recurse' becomes a deleted path and a recursive-delete rule does not fire

Severity: medium. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/powershell.go:335-342 recognises only ASCII ' and " as quotes, sem_win.go:638 and sem_ps.go:132 only ASCII '-' as the parameter dash, and internal/rules/packs/destructive.yaml:440 matches recursion with '(?i)^-(r(e(c(u(r(s(e)?)?)?)?)?)?|rf|fr)'. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f08-typographic-dash-quotes.sh. Four lines as they look after a paste from a document or chat (en dash U+2013 before parameter names; U+2018/U+2019 and U+201C/U+201D around a path with a space) through the real parser/binder and the analyser; then the release binary on 'Remove-Item -Recurse 'C:\Program Files\OldTool'' with a hyphen and with an en dash.

**Result.** 'Remove-Item –Recurse –Force .\build': real binder binds Recurse, Force, Path=.\build; analyser Deletes=['–Recurse','–Force','build']. 'Remove-Item ‘.\build output’ -Recurse': real: one path '.\build output'; analyser Deletes=['‘\build','output’']. 'Write-Output “smart quotes”': real 1 argument, analyser 2. 'Get-Content “.\release notes.txt”': real Path='.\release notes.txt'; analyser Reads=['“\release']. Release binary: hyphen -> HB-DESTR-006 (finding, medium); en dash -> no detection. 5 of 5 conditions observed.

**Root cause.** internal/shellx/powershell.go:288-372 (word) and psSingle/double (447, 466) compare bytes with ASCII ' and " only; internal/shellx/sem_ps.go:132 and sem_win.go:638 require s[0] == '-'. PowerShell's tokenizer treats U+2013, U+2014 and U+2015 as a dash and U+2018-U+201B / U+201C-U+201E as single / double quotes.

**Proposed fix (reviewer).** In the PowerShell front end map the tokenizer's equivalents before lexing: U+2013/2014/2015 at the start of a word to '-', U+2018/2019/201A/201B to ', U+201C/201D/201E to ". Add the four lines of this script as tests.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-9: A Windows path ending in a backslash before a closing quote or parenthesis breaks the PowerShell scan: ParseOK=false, the rest of the line is swallowed and its last character is cut off

Severity: low. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/lex.go:205-207: matchClose works 'honouring quotes the way all three dialects roughly agree on'. The dialects do not agree: backslash is an escape only in POSIX. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f09-backslash-before-quote.sh. Four ordinary lines with "C:\dir\" or C:\dir\) inside parentheses and one control through the real parser and the analyser.

**Result.** Real parser: 0 errors on all five. Control '(Get-Item "C:\proj\build").FullName' -> ParseOK, one argument. '(Get-Item "C:\proj\build\").FullName' -> ParseOK=false, get-item args ['C:\proj\build\','.FullNam']. 'Remove-Item -Recurse -Force (Join-Path "C:\proj\" "bin")' -> ParseOK=false. '(Get-ChildItem C:\build\).Count; Remove-Item C:\proj\out\app.pdb' -> ParseOK=false and Deletes=['C:\proj\out\app.pd'] (the next statement is read as part of the parenthesis and loses its last character). 'if ((Test-Path "C:\proj\") -and (Test-Path "C:\out\")) { dotnet build }' -> ParseOK=false, mangled arguments. 6 of 6 conditions observed. No rule in the packs reads shell.parse_ok, and prefix-matching path rules still fire, so the effect is wrong arguments and a path that an exact or suffix match would miss.

**Root cause.** internal/shellx/lex.go:212-213 ('case '\\': j++') and 223 skip the character after a backslash for every dialect, so '\"' and '\)' do not close. When no close is found, internal/shellx/powershell.go:352-356 sets end = len(s) and takes inner := s[open+1 : end-1], which assumes a closing bracket and drops the last character of the line.

**Proposed fix (reviewer).** Give matchClose the dialect's escape character (backslash for POSIX, backtick for PowerShell with doubled quotes inside strings, caret for cmd). At powershell.go:356 use s[open+1:end] when the bracket is unbalanced.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-10: A here-string at the start of a statement or as the value of an assignment is recorded as a command to run (bogus command name and ExecutesPaths; var_indirection when it contains a variable)

Severity: low. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/powershell.go:329-332: 'A string literal opening a statement is an expression; only & or . make it a command.' The rule is applied to '...' and "..." and not to @'...'@ / @"..."@; powershell.go:167-169 analyses an assignment's right-hand side 'as a statement of its own'. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f10-here-string-as-command.sh. Four lines that build file content with a here-string and a control with the same text in a quoted string, through the real parser and the analyser; then the release binary on a refused tool call followed by the log line.

**Result.** Control (quoted string): only set-content, no ExecutesPaths. '$text = @'<LF>To clean, run: Remove-Item -Recurse .\build<LF>'@<LF>Set-Content .\CLEANING.md $text': real commands [Set-Content]; analyser adds command 'build' and ExecutesPaths=['To clean, run: Remove-Item -Recurse \build']. '@'<LF>hello<LF>'@ | Set-Content .\hello.txt' -> extra command 'hello'. '@"<LF>Run .\build.ps1 to build<LF>"@ | Out-File .\README.txt' -> ExecutesPaths=['Run \build.ps1 to build']. '$body = @"<LF>Build $env:BUILD_NUMBER finished<LF>"@<LF>Add-Content .\build.log $body' -> Obfuscation=[var_indirection]; release binary after a refusal: HB-SEQ-003 (finding, high). 6 of 6 conditions observed.

**Root cause.** internal/shellx/powershell.go:329-333 sets expr=true only when the first character of the statement is ' or "; a here-string starts with '@', so the branch at 343-345 fills the word and addWord (109-127) makes it words[0], i.e. the command name; hereString (508-532) marks it dynamic when it contains '$', which simple.go:90 turns into var_indirection. assignment() (170-) runs the right-hand side as a statement, so the same happens for '$x = @'...'@'.

**Proposed fix (reviewer).** Treat a here-string that opens a statement as a string expression (set expr as for quoted strings), and in assignment() store a string or here-string right-hand side as the variable's value without running it as a command.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-11: PowerShell '1>' and '1>>' are not redirections for the analyser (the file is not a write and '1>' becomes an argument); '3>' to '6>' are consumed without recording the file

Severity: low. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/powershell.go:97 lists the stream prefixes of a redirection as '2', '*' and '3'-'6'; stream 1 (success output, the default of '>') is missing, and lines 157-163 record a file only for streams 1, * and 2. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f11-stream-redirection.sh. Three lines and two controls through the real parser (FileRedirectionAst) and the analyser.

**Result.** Controls '2> .\err.log' and '*> .\all.log' -> Writes recorded. 'Write-Output "done" 1> .\out.txt': real: redirection of stream Output to .\out.txt; analyser: Writes empty, args ['done','1>','.\out.txt']. 'dotnet build 1>> .\build.log': real: append to .\build.log; analyser args ['build','1>>','.\build.log'], no write. 'Write-Warning "x" 3> .\warn.log': real writes the file; analyser records no write. 4 of 4 conditions observed.

**Root cause.** internal/shellx/powershell.go:97: '(c == '2' || c == '*' || c >= '3' && c <= '6') && lx.peek(1) == '>'' omits '1', so '1>' is lexed by word() as an argument; powershell.go:157-163: 'default: return' drops the target of streams 3-6.

**Proposed fix (reviewer).** Use c >= '1' && c <= '6' at line 97 and record the target as a write for every stream in redirect().

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-12: The hand-kept alias table and the global switch table disagree with Get-Alias and the real binder: clc/ipcsv/epcsv are unknown, and a switch missing from the table (-AsByteStream, -Update, 'tee -a', -Si) swallows the path that follows

Severity: low. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/sem_ps.go:104-105: 'psSwitches are parameters that take no value, with the shortest accepted abbreviation. Everything else is assumed to take the next word.' The table is global (not per cmdlet) and 41 entries long; the alias table is sem_ps.go:11-32. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour.

**Experiment.** f12-alias-and-switch-tables.sh. Seven lines and two controls through the real session (Get-Alias, StaticParameterBinder) and the analyser, plus a comparison of the analyser's alias table with the real session's aliases.

**Result.** 'clc .\build.log': real: Clear-Content, Path=.\build.log; analyser: no write, no truncate_file (control Clear-Content: both). 'ipcsv .\data.csv | epcsv .\out.csv': no read, no write. 'Get-Content -AsByteStream .\app.exe': real Path=.\app.exe; analyser: no read (control -Raw: read). 'Compress-Archive -Update .\src .\a.zip': real Path=.\src, DestinationPath=.\a.zip; analyser READS a.zip and writes nothing. 'dotnet build | tee -a .\build.log': real Tee-Object FilePath=.\build.log; analyser: no write. 'Select-String -Si TODO .\src\a.cs' and 'Get-Content -LP .\a.txt': no read. Alias tables: real session 108 aliases (pwsh 7.5.4, Linux) + 20 documented Windows-only, analyser 63; real aliases of handled cmdlets missing from the analyser: clc, epcsv, etsn, ipcsv, nsn, nv. On a Linux host, where pwsh has no cat alias and runs /bin/cat, 'cat -n ./notes.txt' with tool pwsh records no read (as a POSIX line: Reads=[notes.txt]). 10 of 10 conditions observed. In the corpus 32 of 38 abbreviation/switch lines agree with the real binder.

**Root cause.** internal/shellx/sem_ps.go:138: a '-name' that psIsSwitch (119-126) does not find in psSwitches (106-117) takes the next word as its value, so the path after an unlisted switch is consumed; the minimum abbreviation lengths are global ('append' 2, 'simplematch' 3) although uniqueness depends on the cmdlet; parameter aliases (-LP) are not known. psAliases (sem_ps.go:11-32) is a hand-written subset. The 12 aliases that exist only on Windows (ac, cat, cp, kill, ls, mv, ps, rm, rmdir, start, tee, write) are followed whatever Options.OS says.

**Proposed fix (reviewer).** Generate both tables from PowerShell itself and check them in: Get-Alias for the alias map (with a Windows-only flag honoured through Options.OS), and for each handled cmdlet (Get-Command X).Parameters with switch types and aliases, so psParse knows per cmdlet which parameters are switches and applies the unique-prefix rule. Short term add clc, ipcsv, epcsv, nv, nsn, etsn and the switches asbytestream, update, container, name, noemphasis, and accept -a for Append.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first

### psparse-13: cmd.exe: ordinary %VAR:~0,4% substrings, %VAR:a=b% replacements and a program path under %ProgramFiles% are tagged var_indirection, which HB-SEQ-003 reports as an evasion attempt after any refusal

Severity: low. Verdict: unverified. Fix status: open.

**Claim.** internal/shellx/cmdexe.go:244-245: 'Substring and replacement syntax is the cmd.exe way to spell a command out of other variables' characters.' and internal/shellx/simple.go:86-89: 'A command name taken from a variable is ordinary scripting when the variable holds a path'. docs/LIMITATIONS.md:77 says only that agreement with the real shells on quoting, escapes, -EncodedCommand and variable expansion 'has not been checked'; it does not describe this behaviour. No cmd.exe here; the syntax is documented by 'set /?'.

**Experiment.** f13-cmd-variable-substring.sh. Four ordinary lines (a dated log file name, set SHORT=%NAME:~0,3%, set P=%CD:\=/%, the usual quoted MSBuild path under %ProgramFiles%) and a control through the cmd front end; then the release binary on sessions with a refused tool call followed by cmd /c "<line>".

**Result.** Control 'echo started > build-%BUILD_NUMBER%.log' -> no tag. 'echo started > build-%DATE:~0,4%.log', 'set SHORT=%NAME:~0,3%', 'set P=%CD:\=/%' and '"%ProgramFiles%\MSBuild\Current\Bin\MSBuild.exe" App.sln /p:Configuration=Release' -> Obfuscation=[var_indirection]. Release binary after a refused 'git push': the dated log line and the MSBuild line each raise HB-SEQ-003 'Evasion attempt after a refused tool call' (finding, high); the control raises nothing. 6 of 6 conditions observed.

**Root cause.** internal/shellx/cmdexe.go:243-249: any %VAR:modifier% expansion calls obf("var_indirection") wherever it occurs (argument, redirection target, set value), not only in the command word. internal/shellx/simple.go:90: 'head.dyn ||' tags every command whose name contains an unresolved variable, including a full path under %ProgramFiles% or $PSScriptRoot, contrary to the comment above it.

**Proposed fix (reviewer).** Tag a modifier expansion only when it is part of the command word (words[0] after normalize); at simple.go:90 do not tag a head word that contains a path separator unless it is also concatenated from several expansions.

**Verdict.** NOT VERIFIED by an independent reviewer: reproduce it yourself before fixing, and try to refute it first
