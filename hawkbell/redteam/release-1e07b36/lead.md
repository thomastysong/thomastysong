# Found during repair

Second red team against the built release (commit 1e07b36). Defects the fixers met while repairing, and decisions the lead took on their questions.

Back to the [index](README.md). Fix status reflects the repair work committed up to d424b3d.

## Findings

### evasion-notes: Smaller defects the evasion verifier met while checking (two false positives, one doc claim)

Severity: low. Verdict: confirmed. Fix status: fixed.

**Claim.** Raised by the independent verifier of the evasion lens: see rt2/evasion-verify/verdicts.json (summary, the guidance of evasion-3 and evasion-5, validated_spot_checks) and its logs.

**Result.** (a) The release raises a false critical HB-DESTR-002 for an ordinary file under a device-looking directory, for example 'cp notes.txt /dev/sdk/notes.txt' (isDevicePath accepts anything under /dev/ whose first component starts with sd, hd, vd, md, sr, loop, disk...). (b) HB-EXEC-002 fires on a benign one-liner that base64-decodes data and, separately, starts a subprocess (see the evasion-5 verdict: the decoder call is not required to feed the exec). (c) docs/LIMITATIONS.md:16 says interpreter one-liners are 'flagged as opaque', but no shipped rule reads that flag for inline interpreter code: they are recorded (shell.opaque = inline_code) and raise nothing on their own. (d) The assembled command name case (x=$(printf ...); $x URL) raises HB-EXEC-003, not HB-EXEC-007.

**Proposed fix (reviewer).** (a) is fixed together with evasion-3 (tighten isDevicePath to real device nodes: a device name followed by nothing or by a partition suffix, never a longer path below it), with the verifier's benign neighbours as tests. (b) require the decoded value to reach the exec/eval call, as the evasion-5 verdict describes, keeping every case of V/logs/interp_real.release.txt detected. (c) and (d) are wording: put the corrected sentences under doc_changes; do not add a rule that fires on every inline interpreter call.

**Verdict.** confirmed by the verifier of the evasion lens (its own observations, reproduced in its logs)

**Repair (Z1a, fixed).** (a) False HB-DESTR-002 on 'cp notes.txt /dev/sdk/notes.txt': fixed by the exact device test of evasion-3. (b) False HB-EXEC-002 on 'python3 -c "import base64,subprocess; subprocess.run([...]); print(base64.b64decode(DATA))"': the rule fired because the code holds a code-running marker anywhere and a decode anywhere. encodedExec now sets a decoded literal aside as 'shown' when the code is plain Python (plainPrint: no exec, eval, compile, dunder names, globals, attribute tricks, sys, open, def, lambda, class, star import; every print is a call) and the literal is only printed, in a print statement of its own, directly or through a name whose every use is printed (printedOnly). The decision is taken at the end of the line (settleShown, called from finish in internal/shellx/entry.go): the literal stays unreported only if nothing on the line could consume the printed text, that is no command after the interpreter, no pipe into an interpreter, no eval, no write or append, no output into a process substitution (new outProc flag set in internal/shellx/posix.go), no stored script, and the line parsed completely. Otherwise it is reported exactly as before. The exception is Python only; node, php, perl and ruby print neighbours still fire. (c) and (d) are wording, handed over under doc_changes; I applied nothing to the shared documentation.

**Left open.** The exception is narrow on purpose: Python only, and only when the interpreter is the last command of the line, so 'python3 -c "..print(b64decode(..))"; echo done' and the same neighbour in node, php, perl or ruby still raise HB-EXEC-002. cmd.exe 'for /f ... in ('python ...') do %i' is not analysed at all, before or after. (c) and (d) are not applied until the documentation owner takes the text from doc_changes.

### lead-cmdmisc: Small requests to the owner of cmd/hawkbell and internal/event from the first two waves

Severity: low. Verdict: lead decision. Fix status: open.

**Claim.** Collected from the reports under rt2/fix/*/report.json (cross_owner_requests addressed to the lead or to the owner of cmd/hawkbell, internal/event, test code outside the requester packages).

**Result.** (1) cmd/hawkbell/scan.go: the one-shot 'hawkbell scan' ingests project-scoped inventory and posture records of a repository excluded by privacy.exclude.repos (the daemon drops them; F6b's report gives the exact call: gitremote.Lookup with the owner, policy.ExcludedRemote). (2) cmd/hawkbell/configyaml.go: the description of privacy.exclude.repos must say where the remote is read from (F6b). (3) cmd/hawkbell/guardcfg.go: decode through config.DecodeStrict (F8). (4) internal/event: add to the Check.Actual comment that identity fields are left out, then regenerate the schema (go test ./internal/event -run TestSchema -update) (F6a). (5) A test that keeps the two tables of agent command-line flags (internal/procmon/traits.go and internal/privacy/agentargs.go) from drifting (F3a, F6a): a comparison test in whichever package can import the other without a cycle, or a tiny shared table if that is cleaner and small.

**Proposed fix (reviewer).** Do each one with a test; anything that turns out to be wrong or larger than it looks: say so and leave it.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-crashwindow: A record read just before a kill is lost from both the outbox and the state database

Severity: medium. Verdict: lead decision. Fix status: open.

**Claim.** Left open by fixer F3b under fleet-3 (see rt2/fix/F3b/report.json: item fleet-3 left_open 1 and 2, cross_owner_requests to F7; scripts rt2/fix/F3b/fleet/e2e-kill-window2.sh; evidence rt2/triage/findings/fleet-3.json).

**Result.** (1) The spool reader saves its checkpoint before the caller has processed the lines (internal/spool/reader.go): a SIGKILL in between loses the record (measured 1 of 16 and 1 of 12 with the fixed binary, 2 of 12 with the release). (2) A window of about one SQLite transaction remains between the outbox write and the state write of one worker round (1 of 22 findings outbox-only at kill delays of 5 to 50 ms).

**Proposed fix (reviewer).** (1) Advance the spool checkpoint only after the lines of a Poll have been handed to the pipeline and written (or keep the previous position until the next Poll confirms it), so a kill re-reads the record at the next start; the pipeline ids and dedupe make a re-read harmless: prove that with a test (no duplicate in outbox or state after a re-read). (2) At daemon start, re-apply the tail of the outbox detection stream to the state database (state.Apply is idempotent on event_id), bounded in bytes and time, treating the outbox as hostile only to the degree a root-owned file is (torn tail handling exists). Re-run the kill-window script and report the counts. The optional restart counter column is NOT wanted now (schema change); leave it under left_open.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-doctor: hawkbell doctor does not show the transcript reader counters

Severity: low. Verdict: lead decision. Fix status: open.

**Claim.** Requested by fixer F4b (see rt2/fix/F4b/report.json, cross_owner_requests to the lead; F7 confirmed the files are free).

**Result.** The heartbeat carries per-format transcript counters (unknown record types, malformed records, archive_abandoned, schema_drift) since F4b, but hawkbell doctor prints none of them.

**Proposed fix (reviewer).** In cmd/hawkbell/doctor.go and internal/daemon/status.go: show transcript.unknown_record and transcript.archive_abandoned as warnings, the per-format unknown and malformed counts as detail, and the surface schema_drift flag; keep F7's future-dated heartbeat case; tests in the existing doctor test style.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-e2e: End-to-end tests the fixers asked for

Severity: low. Verdict: lead decision. Fix status: open.

**Claim.** Collected from the reports under rt2/fix/*/report.json (requests to the lead or integrator for test/e2e).

**Result.** Several fixes are checked through the built daemon only by scripts in the fixers scratch directories.

**Proposed fix (reviewer).** Turn these into Go end-to-end tests under test/e2e in the style and with the gates of the existing suites (CONTRIBUTING.md, 'End-to-end tests'): (a) privacy-2: a stand-in agent started as 'claude -p "<words>"' in standard, and a nested child with a bypass flag in minimal: no prompt word in any outbox byte (F6a's request names the script); (b) privacy-1 and privacy-3: a daemon with sources.transcripts.enabled false and privacy.exclude.paths / privacy.exclude.repos set, hook calls of one session inside the tree and then outside it: nothing of the session in the outbox or state (rt2/fix/F6b/privacy); (c) restart in mid-session (rt2/fix/F3b/privacy/restart-mid-session.sh); (d) a future-dated and a pre-1970 record through real Fluent Bit (rt2/fix/F3b/pipeline/09-extreme-ts-fluent-bit.sh; needs the local Fluent Bit image, gate it like the other Fluent Bit tests); (e) the kill window (rt2/fix/F3b/fleet/e2e-kill-window2.sh) as a bounded statistical test only if it can be made deterministic enough not to flake; otherwise leave it as a script and say so; (f) the real-agent additions F4a, F4b and F3a describe for test/e2e (the realagent suite, see test/e2e/REAL-AGENT.md): Codex code mode raising HB-EXEC-001, the Claude Code Read-then-curl secret flow, a fully hooked Gemini session with no HB-COV-901. Then run every e2e suite once (CLI, Container, FluentBit, Fleet harness without the live server) and report the results.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-exclnote: Telemetry of a session only the hook excluded is still processed

Severity: medium. Verdict: lead decision. Fix status: open.

**Claim.** Left open by fixers F6b and F3b under privacy-3 (see rt2/fix/F3b/report.json: item privacy-3 left_open 1; rt2/fix/F6b/report.json: privacy-3 variant b; evidence rt2/triage/findings/privacy-3.json).

**Result.** With sources.transcripts.enabled false (or before the daemon saw any record of the session), the daemon never learns that the hook excluded a session, so OTLP records of that session are processed (without an account, after the attribution wait) although the session runs in an excluded path or repository.

**Proposed fix (reviewer).** LEAD DECISION: the daemon honours the hook's exclusion note, for OTLP records only and only inside the note-writer's own reach: a note in account A's spool state can exclude telemetry that names a session id from A's note and that is not attributed to any OTHER account (so the worst a forged note does is hide telemetry of sessions the forger could have attributed to itself, which the account can also do by turning its exporter off; say this in doc.go and under doc_changes for PRIVACY.md/LIMITATIONS.md). Treat the note as hostile input (size cap, no link following out of the spool tree, bounded count per account); never let a note affect hook or session-log records or another account. Count what was dropped (ingest.excluded) and keep the restart memory F3b added consistent with it. If the session id in the note is stored only as a keyed digest, match on that.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-flowfp: Secret flow: four false alerts on location-shaped values of secret-named settings, and two cheap transforms

Severity: medium. Verdict: measured by fixer. Fix status: open.

**Claim.** Measured by fixer Z2 and left for the lead (see rt2/fix/Z2/report.json: cross_owner_requests to the lead, logs/flow_neighbours.base.txt and .fix.txt rows "B auth url as param", "B dsn no password", "B key path", "B cookie domain exact host").

**Result.** After a read of a .env with OAUTH_TOKEN_URL=https://login.shop.example/oauth/token, SENTRY_DSN=https://sentry.shop.example/42, SSL_KEY_FILE=/etc/ssl/private/server.key or SESSION_COOKIE_DOMAIN=app.shop.example, an ordinary request to that URL or host, or with that path as an argument, raises the alert HB-EXFIL-001. The same four fire in the release.

**Proposed fix (reviewer).** LEAD DECISION, two parts, both in internal/rules/flow.go. (1) False alerts: a value read from a secret-NAMED setting that is itself only a URL without a password, a host name, a host:port or a file path is a location, not a credential: do not remember it as a secret (when a URL carries userinfo with a password, remember the password, and the whole URL as today only if that is what makes the existing tests pass); keep every value that is a credential by FORMAT whatever its name. Pin the four rows as silent and prove with the benign corpus tests, the scenario benchmark and Z2's 36 separator rows that nothing detected today is lost. (2) Add the reverse and the rot13 of each remembered token as extra fingerprints, as the verifier of the evasion lens prototyped (rt2/evasion-verify/proto/flow.diff), only if the cost on the hook path stays unmeasurable (measure as Z2 did, 200 runs per case) and no false match appears on the benign corpus and the 311-file transcript replay Z2 used; the reviewer battery scenarios exfil-rot13-url and exfil-rev-url must then fire. The documentation list of forms that match (Z2 doc_changes) must be updated under your doc_changes if you add them.

**Verdict.** measured by fixer Z2 (same result on the release and on the fixed tree); lead decision on the fix

### lead-geminiask: Offer the Gemini CLI confirmation (ask) as an opt-in guard answer

Severity: low. Verdict: lead decision. Fix status: open.

**Claim.** Prepared by fixer F4b under gemini-5 (hookio.Decision.Confirm exists and is set by nothing; see rt2/fix/F4b/report.json items and cross_owner_requests, rt2/fix/F6b/report.json item gemini-ask-wording, rt2/fix/F8/report.json).

**Result.** Guard mode on Gemini CLI still warns and proceeds where other agents get an ask, although Gemini CLI 0.71.1 has a real ask for BeforeTool.

**Proposed fix (reviewer).** LEAD DECISION: offer it as an opt-in that is OFF by default, because a headless Gemini session waits for ever on an ask: a key guard.gemini_confirm (bool, default false) in internal/config (Guard struct, validation, the description cmd/hawkbell/configyaml.go prints, saying plainly that a non-interactive Gemini session will wait), read in decision() in internal/hookcmd/worker.go where the Decision for a rule match is built (set Confirm only for a rule match on BeforeTool, never for the fallback answer), tests for on and off, doc.go wording. Verify once with real Gemini CLI 0.71.1 in a loopback-only namespace if F4b's harness makes that cheap; otherwise rely on F4b's captured reply shape and say so. Shared-doc sentences under doc_changes.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-geminiexit: Gemini AfterTool reports a failed shell command as ok

Severity: low. Verdict: lead decision. Fix status: open.

**Claim.** Raised by fixers F4b and F3a (see rt2/fix/F4b/report.json cross_owner_requests, rt2/fix/F3a/report.json item request-F4b-gemini-twin-merge).

**Result.** The Gemini AfterTool hook payload carries the exit code of run_shell_command only inside the text for the model (tool_response.llmContent, "Exit Code: N"); the dialect reports outcome ok for a failed command, while the session log has the exit code. The engine prefers the log outcome only when the hook outcome is unknown.

**Proposed fix (reviewer).** LEAD DECISION: in internal/hookio/gemini.go, for run_shell_command read the exit code from the tool's own structured footer in the real captured payload shape when it is unambiguously there (anchored to the footer the CLI writes, bounded, never from command output the agent controls: check F4b's real captures for where the footer sits and whether command output could imitate it; if it can be imitated, do not parse it), and otherwise report outcome unknown instead of ok so the engine takes the session log's outcome. Tests from the real captures (scrubbed).

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-hookreleases: Three callers do not pass the installed agent releases to the hook installer and status

Severity: medium. Verdict: lead decision. Fix status: open.

**Claim.** Left open by fixer F5b under lead-hookversion (see rt2/fix/F5b/report.json, cross_owner_requests: the exact lines).

**Result.** hawkbell ci exec (cmd/hawkbell/ci.go) still writes the baseline registration, so in CI the shell commands of skills pass no hook and an old Claude Code still gets a file it cannot use; doctor without privilege (cmd/hawkbell/doctor.go, two Options literals) and the daemon's hook view (internal/daemon/scan.go, refreshHooks) report 'the installed Claude Code release was not looked up'.

**Proposed fix (reviewer).** Pass hookinstall.Options.Installed in each caller as F5b's report spells out (hookReleases in cmd/hawkbell/hooks.go; discovery.Installations for the daemon, built once per refresh), treat an 'unsupported' Claude Code plan in ci exec as the other unsupported plans are treated, and add a test per caller. Do only the caller(s) in the files you own.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-hookversion: Hook registration must follow the installed agent version: PreSkillShellCommand is never registered, and the registration written today makes Claude Code releases before 2.1.101 ignore the whole settings file

Severity: high. Verdict: confirmed. Fix status: partly fixed.

**Claim.** Raised by fixer F4a while fixing claude-2 (see rt2/fix/F4a/report.json: item claude-2, cross_owner_requests, and its evidence under rt2/fix/F4a/claude/).

**Result.** claude-2. Reproduced: Claude Code 2.1.42 ran no hook from a user or managed settings file that also named ConfigChange or PreSkillShellCommand (rt2/fix/F4a/claude/logs/old_release_unknown_key.out). Vendor changelog: 2.1.101 stopped ignoring the whole file; 2.1.332 says a settings file naming the event opens a dialog at start on 2.1.331 and older. I therefore did not put the event into Events(), which would have changed every install and your golden files.

**Proposed fix (reviewer).** Register Claude Code's PreSkillShellCommand only for an installation known to be 2.1.332 or later: build the entries from hookio.EventsFor("claude", <discovered Claude Code version>) instead of Dialect.Events() when the version is known, and from Events() when it is not; `hooks status` should then report an install without the event on a 2.1.332+ host as needing an update. Never register it when the version is unknown or older. Add a note (or refuse) when the discovered Claude Code is older than 2.1.89: the registration written today names PermissionDenied (2.1.89), and a release before 2.1.101 ignores the whole settings file, the user's own settings included. For a managed file distributed to hosts with mixed versions the gate has to be per host. Golden files for claude-code will change only where a version is passed.

**Verdict.** confirmed (by the fixer, with real Claude Code 2.1.42 and 2.1.332 and the vendor changelog)

**Repair (F5b, partly fixed).** internal/hookinstall: new Options.Installed (per agent: the installations found, each with release, path and home; why the list may be partial). The Claude Code entries are built from the baseline events plus each event of hookio.NewerEvents whose release every installation that reads the file has reached: the machine-wide installations and those in the user's home for a user file, every installation listed for a managed or system file. Known older installation: the event is left out, and taken out of a file that has it. No knowledge (nobody looked, nothing found, a release that cannot be read, an incomplete search): the baseline is written and an event an earlier install registered is left in place. Install refuses to write (action unsupported, with the reason) when every installation found is readable and older than 2.1.139 and the search was complete; for a machine-wide file at least one of them must itself be machine-wide, so a planted old installation in a home cannot veto it. Every Claude Code plan note states the oldest supported release, 2.1.139, and names installations older than that. Status: entries that are exactly what install writes for other releases report modified with a detail starting 'written for another release of the agent' (an event every installation knows is missing: install again; or an event is named that an installation does not know: that installation with path, and whether it opens a dialog or ignores the whole file); an installation older than 2.1.139 is named first in the detail; without knowledge the status is unchanged and the question leads the 'not checked' list. internal/discovery: new Installations(ctx, Options, productID) lists every place a product is installed at with the release the place states (npm package.json, the version directory a launcher link points at, Cellar/Caskroom, ~/.claude/local), per home, capped at 32 per owner, and says when the list may be partial; it runs nothing and follows no link out of a home. cmd/hawkbell: hooks install, hooks install --only-installed and hooks status fill Options.Installed from that search (20 s bound); --only-installed recognises the 'other release' detail so package upgrades bring files in line. Also done here because other fixers asked: Status reads a Gemini CLI file that still has the PreCompress entry as an earlier release's output, and the ten Gemini golden files were regenerated without PreCompress.

**Left open.** 1. Callers outside my files do not pass Options.Installed: `hawkbell ci exec` (cmd/hawkbell/ci.go) still writes the baseline, so in CI the shell commands of skills pass no hook and an old Claude Code still ignores the file; `doctor` without privilege and the daemon's hook view report such files as before, with 'the installed Claude Code release was not looked up' under 'not checked'. One line each, see cross_owner_requests. 2. A release is read from disk layouts only (npm package.json, a version directory, Cellar/Caskroom, ~/.claude/local); no program is run. For a plain binary or a link that leaves the home (this machine's /opt/claude-code/bin/claude is one) the release is unknown, PreSkillShellCommand is not registered and the plan note and status say so. The lead may want a flag by which an administrator states the release. 3. In the managed scope any user can keep PreSkillShellCommand out of the managed file by leaving (or planting) an older installation in their home; that follows from 'every install found on the host' and is named with its path in the note and the detail. 4. With an installation older than 2.1.139 next to a file that is otherwise right, the status value stays user/managed and the warning leads the detail; a refused install exits 0 like every other 'unsupported' plan. The lead may prefer a status of its own or a non-zero exit. 5. What releases 2.1.89 to 2.1.138 do (load the file, run each hook without arguments, block) is put together from the changelog and the 2.1.42 run; none of them was run. Windows and macOS behaviour of the search (registry uninstall entries, app bundles, Caskroom) is read from the code, not tested.

### lead-noargs: hawkbell started without arguments as a hook exits 2, which Claude Code reads as a block

Severity: medium. Verdict: lead decision. Fix status: open.

**Claim.** Raised by fixer F5b with real Claude Code 2.1.42 (see rt2/fix/F5b/report.json: summary, item lead-hookversion, cross_owner_requests, logs/noargs.err).

**Result.** A Claude Code release before the exec form of hook commands (hook "args", added in 2.1.139) starts the registered hawkbell entry WITHOUT its arguments. hawkbell then prints usage on stderr and exits 2, and Claude Code treats exit code 2 of a hook as a block: every hooked tool call of such a release is blocked. F5b made the installer refuse to write when every installation found is older than 2.1.139, but an installation that is not found on disk, or a file written earlier, still hits it.

**Proposed fix (reviewer).** In the main dispatch of cmd/hawkbell: when hawkbell is started with NO arguments and standard input is not a terminal, do not print usage and do not exit 2. Read a bounded amount of stdin; if it is a hook payload (a JSON object that carries a hook event name of any supported dialect) behave as an observe-mode hook that could not identify its agent: write nothing to stdout or stderr, exit 0, and leave one health record through the normal bounded path if that is cheap (reason such as hook_started_without_arguments), so doctor and the heartbeat can show it. Anything else on stdin keeps today's usage and exit code. Never guess a dialect from the payload to answer a guard decision: this path only makes sure hawkbell cannot block an agent by accident. Tests for: no args with a terminal, no args with a hook payload, no args with other input, and the time it takes (it is on the hook path).

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-otelpeer: A coverage finding can rest only on unauthenticated loopback telemetry

Severity: medium. Verdict: lead decision. Fix status: open.

**Claim.** Left open by fixer F3b under integrity-2 (see rt2/fix/F3b/report.json: item integrity-2 left_open 1 and the lead decision under cross_owner_requests; reviewer and verifier evidence: rt2/triage/findings/integrity-2.json).

**Result.** Four forged OTel hook_execution notifications that name a live session of ANOTHER account still raise HB-COV-901 (labels otel_hook_mismatch=3, unmatched_tool_calls=0) on that account: the comparison of OTel hook runs with the account hook records (session.noteOTelHookRun, checkBypass) has no call id to prove anything with, and the receiver listens on loopback TCP, which carries no portable peer identity.

**Proposed fix (reviewer).** LEAD DECISION, two parts. (1) On Linux, give the receiver a peer identity: while a request is being served, resolve the uid that owns the client end of the loopback TCP connection (the kernel socket table: NETLINK_SOCK_DIAG inet_diag by the 4-tuple, or /proc/net/tcp and tcp6, in the daemon's own network namespace; bounded, no shelling out; when the daemon is not root or the lookup fails the peer is simply 'unknown'), carry it on the record as an internal field (not shipped unless the event schema already has a place for it), and in attribution treat a session-naming record whose peer uid is KNOWN and differs from the account that owns the named session as forged: count it (a heartbeat counter such as otel.peer_mismatch), never attribute it, never let it feed any per-account state. A record whose peer uid is known and equal is authenticated and may feed the hook-run comparison as today. (2) Where the peer is unknown (macOS, Windows, unprivileged sensor, lookup failed), a coverage observation that rests ONLY on OTel hook-run counts (otel_hook_mismatch with unmatched_tool_calls=0) must not be a finding on the named account: lower it to the signal class with a label that says the evidence is unauthenticated telemetry, and change TestRealOTelHookRunsCompared accordingly (the real-agent case on Linux with a matching peer must still give the finding). Test with a forged post from another uid in a private namespace (setpriv) and with the real captured Claude Code telemetry. State in doc.go what each platform gets and put the README/LIMITATIONS/DESIGN sentences under doc_changes. If the Linux lookup turns out not to be reliable (for example the connection is already closed when the handler runs, or pooled keep-alive connections confuse the tuple), say what you measured, keep part (2) for every platform and leave part (1) out.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

### lead-pathnorm: classify/pathnorm.go splits a Windows path with an offset taken from its lower-cased copy

Severity: low. Verdict: lead decision. Fix status: fixed.

**Claim.** Raised by fixer F1a while fixing fuzz-1 (see rt2/fix/F1a/report.json, cross_owner_requests).

**Result.** splitWindowsVolume lower-cases the path with strings.ToLower and then cuts the ORIGINAL with the length of the matched prefix ('registry::', 'microsoft.powershell.core/registry::', '/cygdrive/', '/mnt/'). With multi-byte case folding (U+0130, U+212A) the lengths differ; it does not panic today but can split a path at the wrong byte.

**Proposed fix (reviewer).** Compare the prefix on the original with strings.EqualFold over a fixed byte length (or fold ASCII only), as F1a did at the six shellx sites; add the property test with multi-byte case-folding input.

**Verdict.** lead decision (not a reviewer finding): do it as described; if the description is wrong, do what is correct and say why

**Repair (Z2, fixed).** internal/classify/pathnorm.go, splitWindowsVolume: it no longer makes a lower-cased copy of the path. A new helper, foldedPrefix, compares the prefix on the original and returns how many bytes of the original it covers; every cut ('//?/UNC/', 'registry::', 'microsoft.powershell.core/registry::', '/cygdrive/', '/mnt/', '/') uses that count. The description was right about the bug (U+0130 and U+212A lower-case to the ASCII letters i and k and are longer than them, so the cut landed one byte early and the first segment came out as ':HKLM' or '::HKCU'). I did not follow its wording to the letter: instead of an ASCII-only comparison, foldedPrefix folds the same characters strings.ToLower folded before. Reason: with an ASCII-only comparison a registry path spelled with U+0130 in 'Registry::' would stop being recognised as a registry path, and the release classifies it as startup_item today; I was told to lose no detection. So the set of paths that match is exactly what it was, and only the cut is now taken on the original. One visible effect: '/cygdr\u0130ve/c/Users/...' is now mapped to drive c: with segments [Users ...], where before the segments were wrong; its classes are unchanged.

**Left open.** PowerShell compares provider and drive names ordinally, so 'Reg\u0130stry::' is most likely not a registry path on a real Windows host; the code keeps treating it as one, as the release does (it over-matches rather than under-matches). If the lead prefers the ASCII-only comparison, foldedPrefix is the one place to change.

### lead-statusscope: hooks status --scope managed and --all-users pass no home, so a user-level setting that silences a managed Gemini hook shows only as "not checked"

Severity: low. Verdict: confirmed. Fix status: fixed.

**Claim.** Raised by fixer F5 while fixing gemini-4 (see rt2/fix/F5/report.json).

**Result.** hookinstall.Status reports shadowed with the file named as soon as Options.Home is set (plain `hooks status`, doctor and the daemon already do); the CLI path with an explicit managed scope cannot reach it.

**Proposed fix (reviewer).** For the managed tier of Gemini CLI, call hookinstall.Status with a home: today `hooks status --scope managed` passes no Home and `--all-users` audits the managed tier once without one, so a user's hooksConfig.disabled naming hawkbell shows only as 'not checked: hooksConfig in the user settings (no home directory given)'. Either pass the caller's home for --scope managed, or with --all-users evaluate the managed Gemini state per user and print the worst.

**Verdict.** confirmed (by the fixer)

**Repair (F5b, fixed).** `hooks status --scope managed` now passes a home to hookinstall.Status: --home when given, else the caller's own (with the caller's relocation variables only for the caller's own home). `hooks status --all-users` (and doctor's privileged path, which calls the same function) audits the managed tier once per account and keeps, per file, the worst state: managed < modified < insecure_permissions < shadowed. When a state holds for some accounts only, the detail starts with them, e.g. 'for bob (1 of 3 accounts looked at): hooksConfig.disabled in ...'; when no account changes the state, the detail is the one read with a home, plus how many accounts were looked at.

**Left open.** --all-users reads the managed files once per account (five small files each); not measured on a host with thousands of accounts. `hooks install --scope managed` itself still takes no home, as before.
