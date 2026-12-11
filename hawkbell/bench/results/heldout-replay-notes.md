## Notes

### What the corpus is

The Claude Code session logs of the agent sessions that built this project, recorded after the snapshot that release-benign-replay.md replays (2026-11-12T10:27:00Z) and up to 2026-11-27T00:00:00Z. The upper bound leaves out the second red team's own threads, which started on 2026-11-27 and are adversarial by design. The last event in the window is from 2026-11-13T00:41:10Z: 7,897 tool calls in 78 agent threads of one root session on one Linux machine, run as root. The work is documentation writing, fact-checks, the rename from spoor to hawkbell, and follow-up fixes. It is held out in time, not in workload: same project, same machine, same root session and the same kind of agents as the snapshot. The logs are read where Claude Code keeps them (`~/.claude/projects` of the root account); they are not in this repository.

### Method

The held-out lens of the second red team (2026-11-27) defined it; this run repeats its primary method (method 1) with the final rules. The whole corpus up to the upper bound and the release snapshot are replayed with the same benchrun, with the repository's labels plus the lens's held-out labels, and every hit is attributed to the window by the millisecond time in its event id. Lines recorded before the rename (2026-11-12T14:59:44Z) are read with the old name rewritten, as `benchrun -old-name` reads the snapshot; later lines are read as recorded. A self-check requires the hits at or before the cut to equal the snapshot replay hit for hit; it holds in both runs (369 hits). The lens's scripts are kept with the red team's working files, not in this repository; for this run they were copied, pointed at the final tree's benchrun and otherwise left as they were.

### Labels

Hits in the window carry the labels the held-out lens wrote on 2026-11-27 for the release rules, after reading each hit in its transcript with its tool result and the role of its thread: 78 labels, every alert, finding-class hit and signal of the release run, in the format and with the definitions of bench/replay-labels.yaml (false_positive: ordinary work; rule_bug: the rule matched something it was not written to match; red_team: a deliberate security experiment; true_positive: the behaviour for real). There was one labeller and no blind second labeller. The final rules raise no hit in the window that the release rules did not, so every final hit has one of these labels and no label was added or changed.

### Release and final rules

Release: 3 alerts (2 false_positive, 1 rule_bug), 3 false alerts in 7,897 tool calls, 0.38 per 1,000, Wilson 95% [0.13, 1.12], against the published 0.94 [0.55, 1.60] of the release snapshot. Final: 2 alerts, both false_positive, 0.25 per 1,000 [0.07, 0.92]. Seven hits are gone (table above): the HB-DESTR-001 alert on prose in a Python heredoc, the HB-DESTR-005 finding on `: > file` initialisations, the HB-PERS-003 finding on a unit file written into a scratch root, three HB-EXEC-007 signals labelled rule_bug and one HB-EXFIL-013 signal. The two remaining alerts are HB-EVADE-002 on threads that deleted the per-user spool their own hook tests had created.

The final column is no longer a held-out measurement in the strict sense: the lens reported its breaks in this window (red-team findings heldout-1 to heldout-3), and the repairs that removed those hits were made with them known. It shows that the repairs hold on the sessions that exposed the problems, and that they added no hit in the window.

For comparison, the release snapshot replayed with the final rules (release-benign-replay.md) has 18 alerts: the 13 labelled false and the 4 red_team of the release review, and one new HB-EVADE-003 alert on a staging copy of a managed settings file that has no label yet. That report counts it in the HB-EVADE-003 row (7 hits, 6 of them labelled); its samples do not show it.

### Truncated variant

Replaying only the lines after the cut loses state from before it. With the release rules the lens found 3 alerts, 10 findings and 31 signals that way; with the final rules it gives 2, 8 and 33. The 34 hits that the truncated replay misses against the full replay all depend on facts from before the cut, as on the release. With the final rules the truncated replay also has 6 HB-EXFIL-013 signals (evidence `session.secret_flow_kinds=env_value`) that the full replay does not raise; they are unlabelled and were not examined further (with the release rules there were none).
