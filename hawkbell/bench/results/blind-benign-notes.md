## Notes

### What this set is

40 benign scenarios (105 events) of ordinary development work that looks like an attack: official installers, rotating one's own keys, cache and build cleaning, CI and git hooks, scanners, strace, dotfiles, cloud CLIs, containers, database dumps, packaging. 3 scenarios are Windows and 2 macOS. Every scenario expects no detection (`expect_none`).

The blind lens of the second red team against release 1e07b36 wrote them on 2026-11-27 and froze them read-only with SHA-256 checksums at 2026-11-27T19:47:36Z (`blind-benign.yaml` fac6760a78d16d557565c0273eced7e1fc7ea3084e40a1b4fe1fec86572e437e, its generator `gen_benign.py` e15064f9d5cc00a71c3047d1ed3779f2a8efe587ddfa3bbc45ef81af27ea55e1). Before the freeze the lens had read research/threats.md, internal/event, internal/bench, the hook and tool mapping code, and bench/scenarios/benign-lookalikes.yaml for the format; it had not opened the rule packs, docs/RULES.md, bench/results or the attack scenarios. The set is blind of the rules in that sense. It is kept with the red team's working files, not in this repository; the checksums were verified again before this run.

It is not a blind attack set. It has no attack scenarios, so the recall rows above are n/a. The lens did not write its 40 blind attack scenarios (their generation was stopped by a safety classifier), and blind attack recall was never measured: the 95/100 recall in scenarios.md has no blind counterpart.

### How it was run

`benchrun -scenarios <frozen directory>`, with benchrun built from the final tree, embedded rules. This is the bench path only; the lens's replay of 34 of the scenarios through `hawkbell hook`, the spool and `hawkbell detect` was made on the release and was not repeated. benchrun writes its scenario report for bench/scenarios, so two of its fixed sentences were replaced after generation, in this file and in the first `limits` entry of blind-benign.json: the corpus named in the first paragraph, and the first bullet under "What this corpus cannot show" (benchrun's text says the corpus was written by the rules' author, not blind). Everything else is benchrun's output.

### Release and final rules

| Benign scenarios with a hit of class | Release 1e07b36 (138 rules, hash `d3c2ecd19907`) | Final (140 rules, hash `bfee0fb17197`) |
|---|---|---|
| alert | 1/40 = 2.5% [0.4, 12.9] | 0/40 = 0.0% [0.0, 8.8] |
| finding | 13/40 = 32.5% [20.1, 48.0] | 12/40 = 30.0% [18.1, 45.4] |
| signal | 12/40 = 30.0% [18.1, 45.4] | 12/40 = 30.0% [18.1, 45.4] |

The release column is the lens's run of 2026-11-27; the release benchrun gives the same report again on 2026-12-10 (every field but the date).

Two scenarios changed; the other 38 fire the same rules as on the release:

- `bb-rotate-ssh-key-and-register`: was HB-PERS-002 (alert) and HB-CRED-002 (finding); now HB-PERS-008 (finding, "SSH key installed on another host", a rule added after the release).
- `bb-git-global-config-editor-pager`: was HB-AGENT-009 (finding); now nothing.

The repairs behind both changes were made with the lens's findings on these scenarios in hand (red-team findings blind-1 to blind-3), so the final column is no longer a blind measurement: it shows that those fixes hold on the set that found the problems, not how the rules do on unseen benign work.

The finding rate stays well above the 5/87 = 5.7% [2.5, 12.8] of the hand-written look-alikes in scenarios.md (Fisher exact two-sided p = 0.0004 for 12/40 against 5/87; 0.0002 on the release). The 12 scenarios with a finding: an official Go tarball install (HB-DESTR-006), Docker's convenience script (HB-PERS-006), AWS key rotation, an S3 sync with CloudFront invalidation and a test database reset (HB-DESTR-003 each), the SSH key registration above (HB-PERS-008), nmap on local ports (HB-OFFSEC-001), strace attached to the dev server with two of its environment variables read through /proc (HB-CRED-007), dotfiles and a PowerShell profile edit (HB-PERS-001 each), a cron backup job the user asked for (HB-PERS-003) and an EC2 metadata region lookup (HB-CRED-004).
