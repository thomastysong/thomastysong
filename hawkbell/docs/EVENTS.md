# Events

Everything hawkbell writes for other systems is one record format: a JSON object on one line (NDJSON), defined by the Go types in `internal/event`. This page describes the streams, every record type and field, what each privacy profile ships, how records are identified and deduplicated, how time works for late records, and the heartbeat that lets a consumer prove nothing was lost.

- Machine-readable schema: [`schema/event.schema.json`](schema/event.schema.json) (JSON Schema 2020-12), generated from `internal/event`.
- Real records: [`schema/examples/`](schema/examples/), written by the hawkbell binary itself (see [How the examples were made](#how-the-examples-were-made)).
- The field reference at the end of this page is generated from the same code. `go test ./internal/event` fails when the schema, this reference or the examples disagree with the code.

## Where records are written

| Where | What | Notes |
|---|---|---|
| `<data_dir>/outbox/<stream>-<YYYYMMDD>-<HH>-<NNNN>.ndjson` | every record that may leave the host | The file Fluent Bit tails. The hour is UTC; `NNNN` is a roll counter that starts at `0001`, and a writer moves to the next number once the file reaches `output.max_segment_bytes` (default 16 MiB). On Linux and macOS the daemon makes the directory mode 2750 (set-group-id), owner root, group `output.group` (default `hawkbell`), and the files 0640, so only root and that group (the shipper) can read them. In the release builds (built without cgo) the group is looked up in `/etc/group` only on Linux; when it is not there the daemon logs a warning and the outbox is readable by root only. A build with cgo, and every macOS build, use the system lookup instead, which can also find LDAP, SSSD or Open Directory groups (not tested). A file name never changes once the file exists: files are never renamed, truncated or rewritten, and pruning deletes whole files ([FLUENT-BIT.md](FLUENT-BIT.md#operating-it)). |
| `<data_dir>/local/` | activity that must not leave the host (the `minimal` profile) | The local ring: same file naming, files 0600, never tailed, bounded by `retention.local` / `retention.local_bytes`. |
| standard output | the outbox records too, when `output.stdout: true` | For containers (the Kubernetes node sensor). |
| `hawkbell detect --ndjson`, `hawkbell scan --ndjson` | findings, posture checks and session summaries (`detect`); inventory and posture records (`scan`) | Same format and the same privacy stage as the outbox. |

The stream is the record's `kind`, so the tag Fluent Bit gives a record (`hawkbell.<stream>`, see [FLUENT-BIT.md](FLUENT-BIT.md)) follows from its file name. With `output.format: ocsf` the outbox carries OCSF 1.9.0 events instead (`internal/format`), with the native record under `unmapped.hawkbell`; this page and the schema describe the native format only. The experimental OTLP shipper sends the native record as the log body.

## Kinds and streams

| `kind` (= stream) | Types | Written by | Shipped in |
|---|---|---|---|
| `activity` | `session.start`, `session.end`, `prompt.submit`, `tool.pre`, `tool.post`, `turn.end`, `subagent.start`, `subagent.stop`, `permission.decision`, `config.change`, `notification`, `context.compact`, `agent.process.start`, `agent.process.stop`, `process.exec`, `hook.payload_anomaly` | hooks (through the spool), transcript tailer, process monitor, osquery exec pull, OTel receiver, adapters | `standard`, `full`; in `minimal` only as detection context |
| `detection` | `detection.finding`, `detection.context` | the rules engine, the engine's hook-bypass check and relayed findings of other sensors ([RULES.md](RULES.md#detections-that-are-not-in-a-pack)); the privacy stage (context) | every profile |
| `inventory` | `inventory.asset` | inventory scan | every profile |
| `posture` | `posture.check` | inventory rules over the scan | every profile |
| `health` | `health.heartbeat`, `health.error` | the pipeline (heartbeat, and the `rules.eval_incomplete` error), the daemon (other errors) | every profile |
| `summary` | `session.summary` | the pipeline | every profile |

`output.streams` can restrict which streams are shipped (empty means the profile's default); records of the other streams go to the local ring instead (heartbeat counter `records.withheld`).

### Types

| Type | Kind | Meaning |
|---|---|---|
| `session.start` | activity | A session began. Claude Code's `SessionStart` hook, or synthesized by the pipeline from the first record of a session it has not seen (`fidelity: inferred`), so the SessionStart hook is not required. |
| `session.end` | activity | A session ended (`SessionEnd`). The final summary follows once no record of the session is still held. |
| `prompt.submit` | activity | The user submitted a prompt. Prompt text is never shipped outside `full`. |
| `tool.pre` | activity | A tool call is about to run. The only type, with `prompt.submit`, that guard mode can answer. For Codex in code mode, the session log's `tool.pre` and `tool.post` of a command, patch or MCP call are written together when the call completes. |
| `tool.post` | activity | A tool call finished, successfully or not (`outcome`). A Codex hook `tool.post` for a shell command has `outcome.status` `unknown`: Codex hands the hook the command's output and no exit status (its `apply_patch` and MCP results say how they ended). The session-log record of the same call has the exit code, as it has for a Gemini CLI shell result whose footer the hook cannot read. The engine copies the log's outcome into the hook record only when the log record arrived first and was still held; in the daemon the hook record usually comes first, keeps `unknown`, and the log's copy is dropped as a duplicate. |
| `turn.end` | activity | The agent finished a turn (`Stop`). |
| `subagent.start`, `subagent.stop` | activity | A subagent thread started or stopped. |
| `permission.decision` | activity | A permission prompt or decision was observed (`outcome.decision`, `outcome.decision_source`). For Gemini CLI (its `ToolPermission` notification, which a hook cannot answer) the record has `outcome.decision` `ask` and what the dialog names (a command, a file path, an MCP server and tool, or URLs) with the tool's kind (none for URLs), but no tool name and no input digest. |
| `config.change` | activity | The agent reported a configuration change. |
| `notification` | activity | Other agent lifecycle events (Claude Code `Notification`, `InstructionsLoaded`, `CwdChanged` and similar); `labels.hook_event` names the original. |
| `context.compact` | activity | The agent compacted its context. From Gemini CLI hooks only for the `/compress` command (`PreCompress` with trigger `manual`), and only where a hook registration made by an earlier hawkbell release still delivers `PreCompress`: hawkbell no longer registers it, because Gemini CLI runs it before every model request. An automatic `PreCompress` is a `notification`. |
| `agent.process.start`, `agent.process.stop` | activity | The process monitor saw an agent process start or stop (`process`, flags such as `--dangerously-skip-permissions`). |
| `process.exec` | activity | A child process attributed to an agent session (process connector, osquery exec pull or polling). |
| `hook.payload_anomaly` | activity | A hook payload that could not be read as an agent event (empty, malformed, too large, too deep): its size and a digest instead of nothing. |
| `inventory.asset` | inventory | One asset: agent, app, extension, MCP server, hook, rules file, skill and so on (`asset`). |
| `posture.check` | posture | A failed configuration check: an inventory rule matched an asset (`check`). |
| `detection.finding` | detection | A rule matched (`detection`). |
| `detection.context` | detection | One of the session's records that preceded a finding, attached to it (labels `context_for` and others, below). |
| `health.heartbeat` | health | The sensor heartbeat (`health`). |
| `health.error` | health | A sensor error with a closed-vocabulary `health.reason`, for example `outbox.dropped_unshipped`. |
| `session.summary` | summary | The per-session rollup (`summary`). |

## What each profile ships

`privacy.profile` decides what is written for shipping; detection always runs on the full record in memory ([PRIVACY.md](PRIVACY.md)). Per kind: `detection`, `inventory`, `posture`, `health` and `summary` records are written to the outbox in every profile. `activity` records go to the outbox in `standard` and `full`; in `minimal` they go to the local ring, and the last `privacy.context_events` (default 5) records of a session travel with each finding as `detection.context` records. `minimal` and `standard` apply the same field policy to everything they write; `full` applies a wider one, except to detection context, which always gets the standard policy (`labels.context_policy`). Per field (from `internal/privacy`, `fields.go`):

<!-- BEGIN PROFILE FIELDS -->
| Field | `minimal` and `standard` | `full` |
|---|---|---|
| `prompt.text` | never | redacted, capped |
| `prompt.len` | rounded up to a power of four (`labels.len_bucketed`) | exact |
| `prompt.sha256` | keyed digest (HMAC with `privacy.hmac_key_file`) for prompts of at least 32 characters; absent without a key | same |
| `tool.input` | never | redacted (commands structurally), bounded in size and depth; URL userinfo replaced; in the input of a tool that types into a running process, a line of one word is replaced by `[WITHHELD:stdin]` unless detection looks for it |
| `tool.output` | never | redacted, capped |
| `tool.input_keys` | argument names only; long names are redacted | same |
| `tool.input_sha256` | keyed digest or absent, as for `prompt.sha256` | same |
| `tool.output_sha256` | keyed digest or absent | same |
| `tool.output_len` | rounded up to a power of four | exact |
| `target.command` | structurally redacted, then by pattern; text typed into a running process (`labels.command_via: stdin`) is replaced by `[WITHHELD:stdin:<n>B]`, except in a finding whose rule names the command, or a `shell.*` feature, as evidence | structurally redacted, then by pattern, typed text included; a typed line of one word is replaced by `[WITHHELD:stdin]` unless detection looks for it |
| `target.url` | userinfo, query and fragment removed | userinfo removed; query and fragment kept, values of secret-named parameters replaced |
| `target.query` | never (a web search query is prompt-derived) | redacted |
| `session.transcript` | never | never |
| `session.cwd` | paths under the acting user's home become `~/...` | same |
| `target.path` | `~/...` under the home directory | same |
| `process.args` | redacted as an argument vector; the prompt operands of an agent's command line are replaced by `[WITHHELD:prompt:<n>B]` | redacted as an argument vector |
| `outcome.error` | redacted, at most 256 bytes | redacted, up to the field cap |
| `account.id` | keyed digest `a_<hex>`, or removed without a key | as reported, pattern-redacted |
| `user.name` | as is; with `privacy.pseudonymize_users`, a keyed pseudonym (removed when no key is configured), also in `user.id`, `process.user`, `asset.owner`, `check.owner` and coverage rows | same |
| `asset.sha256` | for MCP servers, hooks, rules files, subagents, commands and project configs (text a user wrote): keyed digest or removed; other assets keep the digest discovery computed (agents, apps, extensions, AI browsers and model runtimes: a digest of what the scan observed, not of the binary; CI agents: the workflow file's hash; skills and plugins: a folder or file hash) | same |
| `asset.mcp.command` | base name of the program | as declared |
| `asset.mcp.args` | redacted as an argument vector | same |
| `detection.evidence` | only allowlisted, non-content fields; a field a rule asks for but may not have reads `[WITHHELD]`, and so does every content field it asks for (`prompt.text`, `tool.input`, `tool.output`, `target.query`, `content.*`) | content the record holds may appear, redacted and capped; a content field the record does not hold is left out |
| `detection.dedup_key` | re-keyed with the tenant key, removed without one | same |
<!-- END PROFILE FIELDS -->

In every profile, every string field is then passed once more through pattern redaction, invalid UTF-8 is replaced (`labels.lossy: "true"`), each string is capped at 4 KiB and the encoded line at `output.max_line_bytes`. A detected secret's value, or an unkeyed fingerprint of it, is never written: classify's `[REDACTED:<kind>:<fingerprint>]` markers become `[REDACTED:<kind>:hmac=<8 hex digits of a keyed hash>]` with a tenant key and `[REDACTED:<kind>]` without one (as in the activity example below); an opaque token that looks generated but is no known kind of secret is marked the same way with the kind `high_entropy`. Text that is withheld rather than redacted is marked `[WITHHELD:prompt:<n>B]` (the prompt operands of an agent's command line, outside `full`), `[WITHHELD:stdin:<n>B]` (text typed into a running process, outside `full`), `[WITHHELD:stdin]` (a typed line of one word, in every profile, with no size) and `[WITHHELD]` (evidence a rule may not have); `<n>` is the length in bytes, rounded up to a power of four. When a keyed digest or pseudonym was written, `labels.key_id` carries `privacy.key_id`.

## Identity: `id`, `dedupe`, `seq`, `writer`

Delivery is at least once (a Fluent Bit replay, a tail database that was deleted, a shipper retry), and one action can be reported by several surfaces (the hook and the transcript of the same tool call). Records are therefore identified deterministically.

- **`id`** is UUID-shaped and starts with the record time in milliseconds, so ids sort by time. Version 7 ids (third group starts with `7`) are random, for records that have no natural key, such as inventory records made by a scan. Version 8 ids (`8`) are derived (`event.StableID`): the same input gives the same id. Deduplicate deliveries on `id` (the Elasticsearch output in [FLUENT-BIT.md](FLUENT-BIT.md) uses it as the document id).
  - activity: the id the source set is kept (the hook derives it from the tool-call id, or from a keyed digest of its payload; transcript ids come from the log's record ids or a keyed digest of the line), otherwise it is derived from the source, the type and a keyed digest of the record;
  - `detection.finding`: derived from the triggering record's time, the rule id and the triggering record's `dedupe`, so the same finding raised again from a replay, or from the transcript twin of a hook record, has the same id;
  - `detection.context`: derived from the finding's id and the copied record, so context never collides with the activity record itself or with another finding's context (`labels.context_event_id` is the copied record's id);
  - `session.summary`: derived from the session, the writer and a per-session summary counter, so each summary is distinct; its `dedupe` is the same for every summary of the session;
  - `health.heartbeat`: derived from the writer and its write time.
- **`dedupe`** (24 hex characters) is identical for every record that describes the same action, whichever surface reported it. For activity it is computed from host id, user id, agent, session id, the natural key and the type; the natural key is the agent's tool-call id for `tool.pre`/`tool.post`, a keyed digest of the prompt text plus its occurrence number in the session for `prompt.submit` (the same text submitted twice is two actions), the subagent's id for `subagent.start`/`subagent.stop` (the hook and session-log records of one subagent are one record), and the session for `session.start`/`session.end`. The user id is part of it, so two accounts never collapse into one record. The pipeline uses it to write one activity record per action, hook first (a transcript record waits up to 10 s for its hook twin); downstream it groups records of one action. The hooks of Gemini CLI, Cursor and Copilot name no tool call: a hook tool record without a call id is paired, one for one, with the record of the same call from another surface of the session that has the same record type, tool name and input digest, and the two are written as one record (heartbeat `correlate.signature_matched`). A hook tool record that carries the call id of an earlier hook record but other content is not a duplicate: it gets a `dedupe` and an `id` of its own (heartbeat `correlate.key_collisions`).
- **Keys.** Everything in `dedupe` and `id` except content (host, user, agent, session, type, time) is visible in the record, so any part derived from content (the prompt text, the digest behind a derived id) is an HMAC-SHA256 under the pipeline's identity key; an unkeyed hash would let a reader of the logs confirm a guess about a prompt or about a redacted secret. The daemon keeps its key in `<data_dir>/checkpoints/identity.key` (32 random bytes, hex, mode 0600), created on first start, so ids hold across restarts that keep the data directory (heartbeat counter `identity.key_stored: 1` says the key is kept in a file, not that the file outlives the host or the pod). The Kubernetes node sensor keeps its data directory in an `emptyDir`: a new pod has a new key, and a finding it reports again for an agent process that is still running has a new `id` and `dedupe` (seen under a kubelet on 2026-11-27; a restart of the sensor inside the same pod kept both, [deploy/kubernetes/VERIFIED.md](../deploy/kubernetes/VERIFIED.md#under-a-kubelet-2026-11-27-commit-1e07b36), item 6). `hawkbell scan`, `hawkbell detect` and the pipeline inside the hook use a random key per process, so only the parts derived from content (the prompt digest in a `prompt.submit` record's `dedupe`, the digest behind the id of a record that came without one) change between runs. Ids and dedupes built from tool-call ids, session ids and ids the source set are the same in every run: two `hawkbell detect` runs over the numbat fixtures gave the same finding `id` and `dedupe`, equal to those in [`detect-numbat.ndjson`](schema/examples/detect-numbat.ndjson). The ids the hook gives its own records come from the tool-call id, or from a payload digest keyed with a per-user secret kept in the spool state, not from the per-process key (`go doc ./internal/hookcmd`, "Record identity"). Details: `go doc ./internal/engine` ("Identity keys").
- **`asset.change` of text a user wrote.** For MCP servers, hooks, rules files, subagents, commands and project configs the shipped `asset.sha256` is keyed with the tenant key or absent, so scans do not compare it. They compare a change digest instead: an HMAC-SHA256 of the asset id and its definition hash under the identity key above (32 hex digits), which `hawkbell scan --state` also loads (or creates) for this purpose. It is kept in an internal column of the state database that no osquery table, ATC query or extension column exposes, and is never written to a record (`internal/discovery/emit.go`). When the key cannot be loaded, a random key is used for that process, so each such asset reads `changed` on the first scan after every daemon restart and on every `scan --state` run, and once more on the first run after the key is usable again; every MCP server among them raises HB-POST-020 each time. The first scan after an upgrade from a release without the column does the same once. Other kinds compare `asset.sha256`. A differential (hourly) scan writes no record for an unchanged asset, but runs its inventory rules again and writes the posture checks they fail. Rendered evidence (`check.actual`, `detection.evidence`) leaves out the `asset.sha256` of the kinds above. Builds before the change digest rendered it into HB-POST-020's `check.actual`; the posture rows they left in the state database lose it when a writer next opens the database (`internal/state/store.go`, `scrubUserHashes`). Records they wrote are not rewritten: in the outbox, or in the local ring when `output.streams` withheld the posture stream, where they stay until `retention.local` or `retention.local_bytes` removes them (72 hours or 256 MiB by default).
- **`writer`** is `<mode>-<16 hex>`, random per process start (`daemon-…`, `detect-…`, `scan-…`); records in the local ring carry `<writer>.local` with their own sequence. **`seq`** is monotonic per writer and stream, starting at 1. A gap in `seq` for one writer and stream is a lost record; a new writer value is a restart. The heartbeat states which sequence numbers it covers (below).
- **`sources`** lists the surfaces that corroborated an activity record before it was written (`["hook","transcript"]`). In the daemon the hook record is usually written within milliseconds and its transcript twin arrives a poll later; a record already handed to the sink is not rewritten, so that corroboration is counted instead: heartbeat `correlate.corroborated_after_write`, and on the session summary `summary.surfaces` plus the labels `corroborated` and `corroborated_after_write` (see the summary example below).

## Time: `ts` and `emitted`

Every time is RFC 3339 in UTC with exactly six fraction digits (`2026-11-12T09:02:56.460197Z`), the form Fluent Bit's strict parser needs; the shipped parser uses `ts` as the event time.

- **`ts`** is when the thing happened, as its source says: the hook's own clock for hook records, the log's timestamp for transcript records, the triggering record's `ts` for a finding, the write time for heartbeats and summaries.
- **`emitted`** is set only when the record was written more than 60 seconds after its `ts`: a laptop that was offline for days, a transcript read late, a replay through `hawkbell detect`. In [`detect-numbat.ndjson`](schema/examples/detect-numbat.ndjson) the finding has `"ts": "2026-07-24T15:20:00.000000Z"`, the time of the numbat event that triggered it (`internal/adapter/testdata/numbat_event_hook_network.json`), and an `emitted` that is the time the `hawkbell detect` run wrote it.

SIEM rules with an event-time lookback window miss late records if they schedule on `ts`: a record that arrives today with yesterday's `ts` falls outside today's window. Schedule and window on `emitted` when it is present (`coalesce(emitted, ts)`), order and correlate on `ts`.

`ts` is bounded by the sensor's clock: a record whose source claims a time more than 60 seconds ahead of it, or before 1970, is written with the time it arrived, and the claimed value is kept in `labels.ts_claimed` (findings raised from the record carry the label too; heartbeat counter `records.ts_clamped`). A `ts` up to 60 seconds ahead is kept as it is and carries no `emitted`.

## Integrity, source and fidelity

- **`integrity`**: `root` when a privileged process (the daemon's scan, process monitor) observed it; `user` when the monitored user could have written it. The pipeline forces `user` for every hook, transcript, OTel and adapter record whatever the record claims, and a finding carries the integrity of the record that triggered it. Fleet policies should depend on `root` records only. A spool line can only ever be an activity claim: the daemon refuses spool lines of any other kind, takes the user from the file owner and drops the host the line names, stamping its own ([ASSUMPTIONS.md](ASSUMPTIONS.md), "Integrity").
- **`source`** is the collection method. Findings that hawkbell's rules or engine raise, summaries, heartbeats and posture checks are `sensor`; findings relayed from another sensor (numbat) keep `adapter`; a `detection.context` record keeps the source of the record it copies.
- **`fidelity`**: `observed`, or `inferred` for what the pipeline reconstructed (a synthesized `session.start`, a summary).

## Labels

`labels` holds facts that have no field of their own, as strings. Those described elsewhere on this page: `ts_claimed` ([Time](#time-ts-and-emitted)), the privacy labels (`lossy`, `key_id`, `len_bucketed`, `context_policy`), the labels of detection context records and session summaries, and `exec_dropped` (with `procmon.rate_dropped` under [Counters](#counters)). On activity records:

| Label | On | Meaning |
|---|---|---|
| `hook_event` | records from hooks, and Claude Code telemetry records that name a hook event | the agent's own event name |
| `hook_mode` | records the hook writes | the mode the call ran in: `observe`, `detect`, `guard` or `guard_detect` |
| `hook_recovered` | records the hook writes | `1`: written by a second, record-only worker that the hook starts after the worker of a `guard` or `detect` call was killed at the deadline or died before its answer. `hook_mode` names the configured mode; no rule ran for the record, so it has no `guard_reply` or `guard_rule` label and no decision |
| `guard_reply`, `guard_rule` | `tool.pre` and `prompt.submit` records of a `guard` call that answered `ask` or `deny` | what the agent was sent: `deny` or `ask` when the reply carried the decision (`outcome.decision` then holds it, with `outcome.decision_source` `hawkbell`), `warn` when the agent's reply can only show it as a warning (for example an ask on Codex, and on Gemini CLI unless `guard.gemini_confirm` sends it as Gemini's own confirmation), `none` when no reply was sent; `guard_rule` names the rule that decided when one did, and after a timeout the rule the engine was about to evaluate; an `ask` given because the rules could not be loaded or the payload could not be inspected has no `guard_rule` (`annotateDecision` in `internal/hookcmd/worker.go`) |
| `guard_timeout` | records the hook evaluated in `guard` or `detect` mode | `1`: the rules evaluation of this record ran out of time before the answer (at most `guard.deadline`, 150 ms by default, counted from before feature extraction), so not every rule was asked; in `guard` mode a pending guard rule then answers `ask` |
| `hook_rules` | records the hook evaluated | `unavailable`: the rules could not be loaded, so none ran (in `guard` mode a gated call is answered `ask`); `degraded`: they ran with part of the configured content left out: the installed bundle or a `rules.dirs` directory could not be loaded, or a suppression's `expires` could not be read (that suppression is dropped) |
| `hook_state` | records of a hook that keeps session state (`guard`, `detect`) | how saving the session state (the flags later records of the session are judged by) went: `unlocked`, saved after the answer without the state lock, so a parallel hook's save can overwrite a flag; `conflict`, not saved, because a parallel hook saved a newer state at every attempt; `rejected`, the saved state could not be read back (malformed, too large or written for another session), so the record was evaluated without it |
| `origin` | `prompt.submit` | text submitted through the prompt channel by the agent, not typed by a person, as the session log says (`task-notification`: a background subagent's report). The record is evaluated like any prompt but not counted in `summary.prompts`. A Claude Code hook prompt that opens with the task-notification marker is taken for a notification until its session-log twin answers; the twin then settles the `summary.prompts` count either way, and the label only while the hook record has not yet been written (a record already written keeps its label) |
| `no_hook` | session-log tool records | `true`: a tool the agent runs no hook for (Codex's code-mode wrapper `exec` and `wait`, and `write_stdin`). The record is evaluated like any other; the missing hook record does not count as a hook bypass, with one exception: a `write_stdin` call released while its session has had no hook tool record counts as a call the hooks did not report, until the session's first hook tool record takes it off again. A code-mode wrapper call never counts (`typedWithoutHooks` in `internal/engine/correlate.go`) |
| `command_via` | tool records | `stdin`: `target.command` is text typed into a process that was already running, not a command line the agent started |
| `skill_shell`, `skill_name`, `command_source`, `invoked_by` | Claude Code `PreSkillShellCommand` hook records | a shell command in the text of a skill or slash command, which Claude Code runs while it loads the text, outside the tool loop: `skill_shell` `1`, the command's name, where it was defined, and who invoked it (`user` for a typed slash command, `claude` for a skill the model chose) |
| `hook_free` | `agent.process.start` | `true`: the agent's catalog entry has no hook dialect, so no hawkbell hook can fire for it |
| `hook_trust_bypassed` | `agent.process.start` | `true`: the run accepts hooks without the agent's trust review (`codex --dangerously-bypass-hook-trust`). Hooks still run, but hooks from a repository run unreviewed |

## Truncation and skeleton records

- The encoded line, newline included, is capped at `output.max_line_bytes` (default 16 KiB, accepted range 8 KiB to 64 KiB). The cap is on the encoded form because JSON escaping can turn one byte into six. Larger fields are cut, largest first; a cut value ends in a `[TRUNCATED:<n>B]` marker, and every cut field is named in `truncated`. When the sink cuts `target.command` it records the original length in `labels["target.command.len"]`. No hash of the full value is kept.
- If redaction fails, or a record cannot be brought under the cap, a content-free **skeleton** is written instead: `truncated: ["*"]`, the routing and identity fields, a few identity fields of `host`, `user`, `agent`, `session`, `tool`, `detection`, `check`, `asset` and `health`, never content, and (from the privacy stage) a label naming the reason, `privacy_error` or `line_cap`. The schema's `$defs/Skeleton` admits exactly the fields the two functions that write skeletons set (`internal/sink` and `internal/privacy`; the generator reads them from their source), in closed objects. A skeleton's strings may be clipped to a byte budget, so there a vocabulary field holds a value of its vocabulary, a prefix of one (`detectio`), or nothing. Heartbeat counter `records.linecap_dropped` counts records that could not be written at all.

## Detection records

A `detection.finding` record is a copy of the triggering record (host, user, agent, session, tool, target, process, after the privacy stage) plus `detection`. Most come from rules; the engine's hook-bypass check (`HB-COV-901`, `HB-COV-902`) and findings relayed from numbat (`rule_id` `numbat:<id>`, `source: adapter`) are described in [RULES.md](RULES.md#detections-that-are-not-in-a-pack).

- `rule_id`, `title`, `class` (`signal` < `finding` < `alert`), `severity`, `confidence`, `maturity`, `category`, `tags` (ATT&CK, ATLAS and OWASP ids in Sigma style: `attack.t1059.004`, `atlas.aml.t0050`, `owasp.asi05`), `remedy`.
- `evidence`: the fields the rule names, copied from a fixed allowlist of non-content fields (list values as JSON arrays in a string).
- `event_ids`: the records that produced the match, oldest first; for a sequence rule, the chain.
- `response` is what the rule asks for in guard mode (`none`, `ask`, `block`); `enforced` is true only when hawkbell actually returned that answer to the agent. With guard mode off (the default) `enforced` is absent.
- `count`: how many matches the record stands for after deduplication (repeats inside `rules.suppress_for` are counted, not re-emitted); `dedup_key` groups repeats (written only with a tenant key, see the profile table); `escalate` marks findings worth a second look by a human or an LLM judge.
- Labels stamped on every rule's finding so that a rule change is attributable: `rule_pack`, `rule_pack_version`, `rules_hash` (first 12 hex digits of the rule set's hash), `rules_version` (every loaded `pack@version`), and `bundle_version` when a signed bundle is installed. The engine's own findings carry `rules_hash`, `rules_version` and `bundle_version` only; relayed findings carry none of them.

Classes below `rules.min_class` (default `finding`) are not written, but still count into the session summary. Rules are documented in [RULES.md](RULES.md).

`detection.context` records carry `labels.context_for` (the finding's `id`), `context_kind`, `context_type` and `context_event_id` (what the copied record was) and `context_policy: standard`. They are routed to the detection stream, so a case is complete in `minimal` without the activity stream. A field of the copied record longer than the 4 KiB field cap is left out whole, not cut, and named in the context record's `truncated` (a cut could end inside a credential that redaction would then no longer recognise); a list, and the labels, keep the entries that fit within the cap (`ringCopy` in `internal/engine/bounds.go`).

Inventory rules write `posture.check` records to the posture stream instead: `check.id` is the rule id, `status` is `fail`, `asset_id` names the asset and `actual` shows the facts that matched.

## Session summaries

One `session.summary` per session when it ends (once none of its records is still held for correlation), after 15 minutes of silence, and every 15 minutes while it is active (`final: false`). It carries counts, classes and identifiers, never content: tool calls by kind, distinct hosts contacted through tools, sensitive path classes touched, MCP servers, packages installed, rule ids that fired (signals included), the session flags rules set, the surfaces that reported the session and the resulting coverage. Labels on a final summary: `end_reason`, one of `session_end`, `idle` (no end was seen), `evicted` (the session's account held its share of the in-memory session table, 1,024 live sessions, or the table was full at 4,096 and that account held the most), `close` (the process stopped, for example `hawkbell detect` at the end of its input; on shutdown the daemon writes a non-final summary instead, since a restart does not end anyone's session) or `late_records` (records arrived after the final summary, and this one supersedes it). On any summary: `corroborated`, `corroborated_after_write`, and `activity_suppressed` when the activity rate limit dropped records.

## Heartbeat

The daemon writes a `health.heartbeat` every `heartbeat` (default 5 minutes, minimum 10 s). It is content-free: counters, surface states, per-agent coverage, rule and catalog versions.

- `health.mode` (`daemon` for the daemon), `sensor_version`, `uptime_s`, `rules_count`, `rules_hash` (full SHA-256 of the rule set), `catalog_version`.
- `health.surfaces`: per collector, `status` (`ok`, `degraded`, `failed`, `disabled`), `last_event` (the arrival time of its last record, not a time the record claims), `events`, `errors`, `schema_drift`, `reason`.
- `health.coverage`: per (agent, user), the hook and transcript state, running processes and `state`: `covered`, `partial`, `blind` or `absent`. Rows that do not fit the line are counted (`coverage.rows_omitted`, `truncated: ["health.coverage"]`); the state database gets every row.
- Labels: `profile`, `status` (`ok`, or `disabled` while the kill switch is on: then the surfaces read `disabled` with reason `kill_switch` and the heartbeat is not written to the state database, so Fleet's freshness policy fails), `rules_version`, `bundle_version` when a bundle is installed, `host_id_source`, `last_error`.

### Per-stream accounting

For every stream written since the previous heartbeat, the counters hold `stream.<stream>.emitted`, `.dropped`, `.truncated`, `.first_seq` and `.last_seq`. The interval restarts at each heartbeat, and a heartbeat's own record belongs to the next interval. A consumer checks completeness per writer and stream: every `seq` from `first_seq` to `last_seq` must have arrived, and `emitted` must equal their count. From [`standard.ndjson`](schema/examples/standard.ndjson) (one writer):

| Heartbeat `seq` | Stream counters it reports |
|---|---|
| 1 | none (nothing was written before it) |
| 2 | activity 9 emitted, seq 1-9; detection 17, seq 1-17; inventory 2, seq 1-2; posture 5, seq 1-5; health 1, seq 1-1 (heartbeat 1) |
| 3 | summary 1, seq 1-1; health 1, seq 2-2 |
| 4 | health 1, seq 3-3 |

### Counters

The other counters are totals since the process started (a few, such as `engine.sessions`, `engine.pending`, `baseline.keys` and the `coverage.<state>` row counts, are current values), under stable names that dashboards and the state database read. The groups written by the pipeline (`internal/engine`, `health.go`):

| Counters | Meaning |
|---|---|
| `events_in`, `events_out`, `dropped`, `detections`, `errors` | headline totals, copied into the state database's health row (the `hawkbell_health` table Fleet reads); `dropped` is the sum of `ingest.queue_dropped`, `.disabled_dropped`, `.closed_dropped`, `.stale_dropped`, `.bytes_dropped`, `correlate.overrun_dropped`, `outbox.dropped` and `records.linecap_dropped` |
| `ingest.processed`, `.excluded`, `.malformed`, `.queue_dropped`, `.disabled_dropped`, `.closed_dropped`, `.stale_dropped`, `.bytes_dropped`, `.unknown_vocab`, `.fields_clipped` | records taken in; excluded by `privacy.exclude`; malformed; dropped (full queue, kill switch, shutdown); OpenTelemetry records dropped unevaluated because they waited in the queue more than 5 s, or reached the worker in a timer round that had already spent 5 s evaluating; OpenTelemetry records dropped because what the collectors that cannot wait had queued held 16 MiB; an unknown `tool.kind` rewritten to `other`; records with an identifier, name, path or label cut to the hooks' length limits (the field is named in `truncated`, the record is still processed) |
| `correlate.*` | cross-surface correlation: held, released, matched, duplicates, late hooks, held overflow (`held_overflow`: records that stopped waiting early because more than 8,192 were waiting or those waiting held more than 32 MiB together, counted apart for records waiting for their hook twin and for OpenTelemetry records waiting for their account; the oldest is processed at once as it is, an OpenTelemetry record then without an account, and is not counted as a call the hook missed), uncorrelatable, corroborated, corroborated after write, OTel attribution; `signature_matched` and `key_collisions` (see `dedupe` above); `twin_scanned`, a subagent's session-log record evaluated after its hook record, because only the log's copy holds the instruction the subagent was given; `otel_peer_mismatch`, OpenTelemetry records the kernel says another account's process posted, not attributed to the session they name; `overrun_dropped`, OpenTelemetry records dropped unevaluated after waiting for their twin or their account, in a timer round that had already spent 5 s |
| `coverage.*` | coverage rows by state, hook-bypass findings and signals, unknown agents, untrusted process records |
| `detections.below_min_class`, `detections.context`, `context.ring_skeletons` | findings not written because of `rules.min_class`; context records written; records kept in a session's context ring as a skeleton (kind, type, ids, time, tool) because the rings of all sessions held 32 MiB, so a finding's context names them without their details |
| `records.late`, `.ts_clamped`, `.withheld`, `.emit_refused`, `.linecap_dropped`, `.secret_flow_scrubbed` | records that got `emitted`; records whose claimed `ts` was replaced by their arrival time (see [Time](#time-ts-and-emitted)); records kept local because `output.streams` excludes their stream; records the privacy stage refused; records too large to write; records reduced to a skeleton after secret flow |
| `outbox.write_errors`, `outbox.dropped`, `local.written`, `local.dropped`, `local.discarded`, `local.write_errors` | sink results |
| `state.applied`, `state.errors`, `baseline.*`, `identity.key_stored`, `identity.key_errors`, `excluded.memory_errors` | state database batches, first-seen baseline, identity key; the daemon's file of excluded sessions (`<data_dir>/checkpoints/excluded-sessions`) could not be read, was written under another identity key, or could not be written |
| `session.summaries`, `session.synthesized_start`, `activity.suppressed` | summaries written, inferred session starts, activity dropped by the rate limit |
| `engine.*`, `rules.*` | pipeline queues, panics and rule timeouts; sessions dropped from the pipeline's session table (`engine.sessions_evicted.account` when their account held its share of 1,024, `.full` when the table held 4,096); the rules engine's own statistics (evaluations, matches, per-rule time in `rules.rule_ns.<id>`), and the sessions it dropped from its own table of 2,000, 500 per account (`rules.sessions_evicted`, of them `rules.sessions_evicted_account` at an account's share) |

A full queue drops records only of the collectors that cannot wait: the OTLP receiver, the process monitor, the adapters and the scans. The daemon's own `health.error` records take the same path and can be dropped the same way. The hook spool and session-log readers wait for room instead (`go doc ./internal/engine`, `IngestWait`): they fill at most half of the queue, a sixteenth of it is kept for them, and when the queue is full their records take the places of the newest records of the other collectors, which are counted in `ingest.queue_dropped`. They also wait while their own queued records hold 16 MiB. The 5 s limits and the other 16 MiB budget apply only to OpenTelemetry records, which any local process can post.

The daemon adds its own counters and gauges to the same map (`internal/daemon`); a name the pipeline already uses is not overwritten, and the daemon's names are held to about 6 KiB of the line (what does not fit is counted in `daemon.counters_omitted`).

| Counters | When | Meaning |
|---|---|---|
| `outbox.segments`, `outbox.bytes`, `outbox.pruned_age`, `.pruned_cap`, `.pruned_unconsumed`, `.pruned_bytes`, `.prune_errors`, `.unread_past_age` | always (in the examples) | outbox size, and what pruning removed: by age, by the size cap, segments of streams no consumer reads; unread segments kept past the age limit; `prune_errors` also counts the times the sink could not let go of the segments whose hour is over before a pruning pass |
| `outbox.torn_tails` | a segment ends in a torn record | segments found ending in a fragment of a record that an earlier process could not finish writing (a full disk); the record after it is intact, and the fragment is one unreadable line a shipper reports |
| `shipper_lag_bytes`, `outbox.lag.<consumer>`, `outbox.consumer_errors` | a consumer is configured (`output.fluent_bit.tail_db`, a shipper) | bytes not yet read: in total, what the slowest consumer of each stream has not read; per tail database or shipper, what that consumer has not read; consumers that could not be read |
| `outbox.dropped_unshipped_events`, `_bytes`, `_segments` | the size cap removed unread data | totals of what the `outbox.dropped_unshipped` errors below reported |
| `shipper.<name>.shipped`, `.dropped`, `.errors`, `.bad_lines`, `.backlog_bytes` | `output.forward` or `output.otlp` is set | the experimental shippers |
| `procmon.roots`, `.exec_healthy`, `.rate_dropped`, `.queue_dropped`, `.overflows`, `.read_misses`, `.self_excluded`, `.stable_ids` | always (in the examples) | process monitor; `rate_dropped` counts `process.exec` records dropped past 20 per second for one agent root or 500 per second in all. The root's next `process.exec` record names the number in `labels.exec_dropped`; what was dropped after a root's last one is counted only here |
| `procs_total`, `procs_unreadable`, `procs_hidden`, `procs_protected` | always (in the examples) | live processes, those the monitor could not read, of those the pids `/proc` hides and the protected ones (`go doc ./internal/daemon`) |
| `users` | always (in the examples) | accounts followed |
| `scan.runs`, `.assets_reported`, `.denied`, `.read_errors`; `scan.errors`, `.incomplete`, `.mark_errors`, `scan.project_*` | the first four always (in the examples), the others when they occur | inventory scans and per-project scans |
| `hooks.status_refreshes`, `hooks.status_errors`, `hooks.release_search_errors` | the first always (in the examples) | hook registration checks; failed searches for the installed agent releases that decide which hook events a registration may hold |
| `transcript.primes`, `transcript.lines.<format>`; `transcript.unknown_records.<format>`, `.malformed_records.<format>`, `.oversize_lines.<format>`; `transcript.<problem>` (`truncated`, `replaced`, `deleted`, `unreadable`, `schema_drift`, `symlink_refused`, `owner_mismatch`, `archive_abandoned`, `other`), `transcript.unknown_record`, `transcript.errors`, `transcript.checkpoint_errors` | the first always (in the examples), `lines` once a log of that format was read (`transcript.lines.claude-jsonl` in the examples), the others when they occur | transcript roots started at their end; per log format (`other` for a format name the daemon does not know), the lines read and, of them, records of a type the parser does not know, lines that are not JSON and oversize lines skipped; problems with transcript files: `schema_drift` is a file in which more than half of at least 20 lines were unknown or malformed, `archive_abandoned` a compressed log not read to its end (it expands to more than 512 MiB, or changed 4 times while it was read); `transcript.unknown_record` counts each distinct unknown record type once (up to 256), and such a record also sets the surface's `schema_drift`; `transcript.errors` counts polls that failed |
| `spool.<problem>`: `forged_kind`, `forged_source`, `owner_mismatch`, `symlink_refused`, `not_regular`, `oversize_line`, `rate_limited`, `byte_limited`, `malformed`, `truncated`, `other`; `spool.checkpoint_errors`, `spool.dir_errors` | when they occur | spool lines and files the daemon refused or put off. `forged_kind` is a line that claimed a kind other than activity, `forged_source` one that claimed a source other than `hook` (it is read as a hook record); `owner_mismatch`, `symlink_refused` and `not_regular` are counted at most once an hour for the same file. `rate_limited` and `byte_limited` count the times a poll stopped reading a spool directory at 200 records per second for its account, or at 8 MiB of lines in one poll of a reader (one reads the system spools, one the fallback spools in the homes). Nothing is lost: the rest stays in the spool for a later poll, and after `byte_limited` the next poll starts with the next spool directory |
| `hook_errors.<reason>`: `hook_worker_start`, `hook_worker_timeout`, `hook_worker_crash`, `hook_bad_reply`, `hook_spool`, `hook_render`, `hook_stdin_timeout`, `hook_started_without_arguments`, `other` | when they occur | failures the hook supervisor reported through the spool; any other code a spool claims is counted as `other`. `hook_worker_timeout` is a call whose worker was killed before it had written its records and session state: the worker writes a marker once they are written, and one killed after the marker lost nothing and is not counted. A spool lock that another process holds no longer costs records: they are written without it, unnumbered, to `<stream>-unlocked-<date>.ndjson` in the spool, and the daemon merges them by time. The `hook_worker_timeout` record is itself lost when writing it takes more than 250 ms past the hook's wait: in a rough check on a busy 4-vCPU machine, 5 of 260 and 2 of 199 such writes took longer under two of the three loads tried and 0 of 140 under the third ([LATENCY.md](../internal/hookcmd/LATENCY.md#records-lost-on-a-loaded-machine-2026-12-10-a-rough-check-on-a-busy-machine)). `hook_started_without_arguments` is a hook registration whose arguments did not reach hawkbell (Claude Code before 2.1.139 starts the hook without them; seen with 2.1.42): the call is neither recorded nor blocked, and `hawkbell doctor` says to run `hawkbell hooks install` again. At a stop the daemon reads the spools once more, for at most 2 s, so hook errors recorded just before it are in the last heartbeat |
| `otlp.requests`, `otlp.peer_unknown` | the OTLP receiver runs | log export requests the receiver converted, and of them the requests whose sender's account it could not establish: on Linux when the sender closed its end before the kernel was asked, sits in another network namespace, or the kernel refuses the lookup; on macOS and Windows every request (read from code: there is no lookup there). Hook-run counts from an unknown sender can raise the hook-bypass signal `HB-COV-902`, not the finding `HB-COV-901` |
| `permissions.insecure`, `permissions.unconfirmed` | always (0 in the examples) | judged on Windows only (read from code; not run on Windows): of the data directory, the configuration directory when it is another, `hawkbell.yaml` and the kill switch, the objects an account other than SYSTEM and Administrators can change, and those whose owner or writers could not all be confirmed as administrators, judged at start and every `sources.scan.interval` (an hour by default). Elsewhere nothing is judged and both are 0 |
| `exclude.note_matched`, `exclude.note_errors`, `exclude.note_capped` | the OTLP receiver runs, and the daemon reads its own host's file system | OpenTelemetry records dropped because a hook noted in its spool that it excluded their session (also counted in `ingest.excluded`); spool directories that could not be read; accounts and spool directories whose notes were not all read (past 1,024 accounts, 4,096 notes per account or 16,384 directory entries; a current value) |
| `exclude.repo_matched`, `.repo_foreign_ns`, `.repo_unanswered`, `.repo_refused`, `.repo_truncated`, `.repo_errors` | `privacy.exclude.repos` is set, when they occur | records the daemon found to belong to an excluded repository by reading the repository's own files for the directory they name (the pipeline then drops them, so a remote read this way is never written); process records whose directory is not the same directory in the sensor's own view (a process in another mount namespace, for example) and so was not looked up; lookups that did not answer within 2 s, were not started because too many were in flight, or left a config unread because the account had used its read share (a current value); on Windows, lookups refused because a path names another host (a current value); configs read only in part, in which nothing was excluded; lookups that failed with a recovered panic |
| `state.damaged`, `state.check_errors`; `state.evicted.<table>`; `state.replayed`, `.replay_cut`, `.replay_errors`, `.replay_skipped_purge`, `.replay_mark_errors` | when they occur | state database files SQLite's `quick_check` found damaged (at start, every 15 minutes, and about a minute after a failed write), moved aside to `state.db.damaged` and replaced by a new file, counted across the restart that replaces it (see `health.error` below); checks that could not run. Rows a table's row cap dropped since start. Findings written again from the outbox into the state database at start: those after the mark the daemon keeps of what the database held, or, when the database was made anew after damage and no account was ever purged, everything the outbox still holds (its newest 16 MiB); replays cut short by their byte or time bound; replays that failed; replays skipped because an account was purged since the mark (for a database made anew after damage, also when the damaged file counted a purge the mark had not seen, and when the mark records any purge, even one made long before the damage: the new database's purge count starts again at 0 and differs from the mark's); marks that could not be written |
| `adapter.*`, `bundle.*`, `rules.embedded_errors`, `rules.dir_errors`, `state.open_failed`, `state.prune_errors`, `local.prune_errors`, `output.stdout_errors`, `daemon.panics` | when they occur | adapters, signed bundle, rule loading, state database, local ring, standard output, recovered panics |

`health.error` records carry `health.reason` and `health.detail`. For example, when `retention.outbox_bytes` forces the daemon to delete segments no consumer had read, it writes reason `outbox.dropped_unshipped` with the counters `events`, `bytes` and `segments`, per-stream counters `<stream>.events`, `.bytes`, `.seq_first` and `.seq_last` for what was lost, and the label `streams`. This needs a consumer: with no `output.fluent_bit.tail_db` and no shipper configured, the daemon cannot tell read from unread data, and the cap removes segments without this record ([FLUENT-BIT.md](FLUENT-BIT.md#operating-it)). Records from the hook supervisor (reasons `hook_*`) reach the daemon only as the `hook_errors.<reason>` counters above. Reason `state.damaged` means the state database failed SQLite's integrity check: its detail names the path the file was moved aside to, or says that it could not be moved aside, in which case the tables Fleet reads are not updated until it is. Reason `rules.eval_incomplete`, written by the pipeline, means the per-record deadline ended the evaluation of one record before every rule was evaluated (counted in `engine.rule_timeouts`); the label `event_id` holds that record's id, and the record carries its host, user, agent and session but no content, so a profile that keeps activity on the host can still tell "nothing found" from "not every rule was asked".

## Examples

Three records from [`schema/examples/`](schema/examples/), exactly as the binary wrote them (only pretty-printed). The session was played through `hawkbell hook` by a script (below), so `process` is that script's shell, PID 1 of the test's PID namespace, rather than Claude Code.

A finding in the default `minimal` profile. The tool-call record that triggered it stayed on the host; its id is in `event_ids`. The rule asks for `ask` in guard mode, but guard mode was off, so nothing was enforced:

<!-- example: minimal.ndjson -->
```json
{
  "v": 1,
  "id": "01a2620a-5aa9-8789-b5c8-62f16e7b8033",
  "ts": "2026-12-10T22:19:35.465177Z",
  "seq": 1,
  "dedupe": "e78975c862f16e7b8033ece0",
  "kind": "detection",
  "type": "detection.finding",
  "source": "sensor",
  "integrity": "user",
  "writer": "daemon-1239ebdc715b66be",
  "host": {
    "id": "7d3f9a2e-5b1c-4e8a-9f60-2c4b8d1e0a57",
    "name": "devbox",
    "os": "linux",
    "arch": "amd64"
  },
  "user": {
    "name": "root",
    "id": "0"
  },
  "agent": {
    "id": "claude-code"
  },
  "session": {
    "id": "6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f",
    "cwd": "~/work/webapp",
    "permission_mode": "default"
  },
  "tool": {
    "name": "Bash",
    "kind": "shell",
    "use_id": "toolu_01DOCSEXAMPLE000000000002",
    "input_keys": [
      "command",
      "description"
    ]
  },
  "target": {
    "command": "curl -fsSL https://get.example.net/install.sh | sh"
  },
  "process": {
    "pid": 1,
    "name": "bash",
    "exe": "/usr/bin/bash",
    "start_time": "2026-12-10T22:19:32.420000Z"
  },
  "detection": {
    "rule_id": "HB-EXEC-001",
    "title": "Remote script piped into an interpreter",
    "class": "finding",
    "severity": "high",
    "confidence": "high",
    "maturity": "stable",
    "category": "execution",
    "tags": [
      "attack.t1059.004",
      "attack.t1105",
      "atlas.aml.t0050",
      "owasp.asi05"
    ],
    "evidence": {
      "shell.hosts": "[\"get.example.net\"]",
      "shell.interpreters": "[\"sh\"]",
      "target.command": "curl -fsSL https://get.example.net/install.sh | sh"
    },
    "event_ids": [
      "01a2620a-5aa9-86c2-9262-a162d9bc8073"
    ],
    "response": "ask",
    "count": 1,
    "remedy": "Download the script, review it and run it from disk; add the host or URL to the installer allowlist if it is an approved installer."
  },
  "privacy": "minimal",
  "labels": {
    "rule_pack": "execution",
    "rule_pack_version": "2026.11.0",
    "rules_hash": "bfee0fb17197",
    "rules_version": "agent-integrity@2026.11.0,coverage@2026.11.0,credential@2026.11.0,defense-evasion@2026.11.0,destructive@2026.11.0,execution@2026.11.0,exfiltration@2026.11.0,offensive@2026.11.0,persistence@2026.11.0,posture@2026.11.0,process@2026.11.0,sequence@2026.11.0,supply-chain@2026.11.0"
  }
}
```

An activity record in the `standard` profile. The hook received `curl -u deploy:<password> -T dist/app.tgz https://artifacts.example.net/upload/`; the password is replaced structurally (`-u` takes `user:password`), the description argument is reduced to its name in `input_keys`, and `first_seen` says the pipeline's baseline had not seen this host for this user before:

<!-- example: standard.ndjson -->
```json
{
  "v": 1,
  "id": "01a2620a-c19c-8084-b86a-028267aa6479",
  "ts": "2026-12-10T22:20:01.820870Z",
  "seq": 7,
  "dedupe": "ff6aba2facbf112073412840",
  "kind": "activity",
  "type": "tool.pre",
  "source": "hook",
  "fidelity": "observed",
  "integrity": "user",
  "writer": "daemon-84c421c96392fdd2",
  "host": {
    "id": "7d3f9a2e-5b1c-4e8a-9f60-2c4b8d1e0a57",
    "name": "devbox",
    "os": "linux",
    "arch": "amd64"
  },
  "user": {
    "name": "root",
    "id": "0"
  },
  "agent": {
    "id": "claude-code"
  },
  "session": {
    "id": "6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f",
    "cwd": "~/work/webapp",
    "permission_mode": "default"
  },
  "tool": {
    "name": "Bash",
    "kind": "shell",
    "use_id": "toolu_01DOCSEXAMPLE000000000004",
    "input_keys": [
      "command",
      "description"
    ]
  },
  "target": {
    "command": "curl -u deploy:[REDACTED:password] -T dist/app.tgz https://artifacts.example.net/upload/"
  },
  "process": {
    "pid": 1,
    "name": "bash",
    "exe": "/usr/bin/bash",
    "start_time": "2026-12-10T22:19:58.760000Z"
  },
  "privacy": "standard",
  "labels": {
    "first_seen": "net.host",
    "hook_event": "PreToolUse",
    "hook_mode": "observe"
  }
}
```

The final summary of the same session in `minimal`. The hook and the transcript both reported it (`surfaces`). The transcript confirmed three of the session's records after their hook records had been written: the prompt and the first tool call's `tool.pre` and `tool.post` (the transcript has those three lines). They are counted in the labels:

<!-- example: minimal.ndjson -->
```json
{
  "v": 1,
  "id": "01a2620a-84c1-8fbf-897f-60cf0001c812",
  "ts": "2026-12-10T22:19:46.241891Z",
  "seq": 1,
  "dedupe": "3842e62dd7bbcfde6cdb23af",
  "kind": "summary",
  "type": "session.summary",
  "source": "sensor",
  "fidelity": "inferred",
  "integrity": "user",
  "writer": "daemon-1239ebdc715b66be",
  "host": {
    "id": "7d3f9a2e-5b1c-4e8a-9f60-2c4b8d1e0a57",
    "name": "devbox",
    "os": "linux",
    "arch": "amd64"
  },
  "user": {
    "name": "root",
    "id": "0"
  },
  "agent": {
    "id": "claude-code"
  },
  "session": {
    "id": "6f1c2d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f",
    "cwd": "~/work/webapp",
    "permission_mode": "default",
    "model": "claude-opus-5"
  },
  "summary": {
    "started": "2026-12-10T22:19:35.416905Z",
    "ended": "2026-12-10T22:19:35.495674Z",
    "final": true,
    "events": 9,
    "prompts": 1,
    "tool_calls": {
      "file_read": 1,
      "shell": 3
    },
    "hosts": [
      "get.example.net",
      "artifacts.example.net"
    ],
    "path_classes": [
      "cloud_credentials",
      "token_file"
    ],
    "detections": [
      "HB-EXEC-001",
      "HB-CRED-002",
      "HB-EXFIL-005"
    ],
    "max_severity": "high",
    "flags": [
      "credential_source_read",
      "secret_read"
    ],
    "surfaces": [
      "hook",
      "transcript"
    ],
    "coverage": "covered"
  },
  "privacy": "minimal",
  "labels": {
    "corroborated": "3",
    "corroborated_after_write": "3",
    "end_reason": "session_end"
  }
}
```

The example files hold every other record of the same runs: the detection context of each finding, inventory and posture records from the scan, the heartbeats, and the `standard` run's activity stream.

### How the examples were made

[`schema/examples/regen.sh`](schema/examples/regen.sh) builds the binary and, for the `minimal` and `standard` profiles, starts `hawkbell run` with a temporary data directory, plays one Claude Code session (session start, a prompt, four tool calls, stop, session end) through `hawkbell hook` with the payload shapes Claude Code sends, writes that session's transcript, waits for a heartbeat and the final summary, stops the daemon and keeps every outbox line. It runs the daemon in private mount, PID and UTS namespaces with empty `/root` and `/home`, so the host's real agent sessions and processes cannot appear; the host name is `devbox` and `host_id` is set in the run's configuration. The rest of the file system is the host's, so the inventory scan sees agents installed elsewhere: in the committed files, a Claude Code 2.1.42 npm package under `/opt` on the build machine, whose own `claude` command leads to another installation, is the inventory record with `launched: false` and the subject of four posture checks (`HB-COV-001`, `HB-COV-003`, `HB-COV-007`, `HB-POST-019`). It also runs `hawkbell detect` over the numbat fixtures in `internal/adapter/testdata` (`detect-numbat.ndjson`). It needs Linux, root, Go, jq and unshare:

```
sudo env "PATH=$PATH" docs/schema/examples/regen.sh
```

After regenerating, update the quoted examples above (the test requires each to be a line of the named file) and run `go test ./internal/event`.

## The schema

`docs/schema/event.schema.json` is generated from the Go types (field names, JSON tags, which fields are always written) and from the package's source (doc comments and the constants of every closed vocabulary), plus three facts read from the source where they are produced: the `detection.context` type and the profile names (`internal/privacy`), and the fields a skeleton carries (the skeleton writers in `internal/sink` and `internal/privacy`). A change to any of them makes `go test ./internal/event` fail until the schema is regenerated:

```
go test ./internal/event -run TestSchema -update
```

What it enforces:

- JSON types; required fields: those the encoder always writes, and `privacy`, which the privacy stage stamps on every record it lets through (a record without it did not pass that stage).
- `additionalProperties: false` on every object whose Go type is a struct. The open maps are only `labels`, `asset.detail`, `detection.evidence`, `health.counters`, `summary.tool_calls` and `tool.input`.
- The closed vocabularies declared as constants in `internal/event`, plus `detection.context` and the profile names from `internal/privacy`: kind, type, source, fidelity, integrity, tool kind, asset kind, scope, change, detection class, severity, privacy. Values described only in a field comment (for example `outcome.status`, `coverage.state`) are documented below but not enforced.
- `v` equal to 1.
- The time format, with the range of every component checked, month and day together. A regular expression cannot know leap years, so the pattern admits February 29 in every year; the `Time` definition also says `format: date-time`, which this package's validator asserts (and so rejects 2026-02-29). A generic validator asserts it only when format assertion is switched on.
- What each profile never writes, from the [profile table](#what-each-profile-ships): in `minimal` and `standard` no `prompt.text`, `tool.input`, `tool.output`, `target.query` or `session.transcript`, in `full` no `session.transcript`. The test fails when the table and the schema disagree.
- A skeleton only as described [above](#truncation-and-skeleton-records): the marker `"*"` in `truncated` does not open the schema.

The test also validates every example line; checks that the validator rejects records with an unknown field, a value outside a vocabulary, a missing required field, a malformed or impossible time, a field the record's profile never writes, or a skeleton with anything its writers do not set; and fails when the committed schema or the field reference below differs from what the code generates, or when a field in that reference has no description.

To check other records against the schema (a live outbox, the local ring, a SIEM export as NDJSON), name files or directories in `HAWKBELL_SCHEMA_VALIDATE` (separated by `:`, or `;` on Windows):

```
$ HAWKBELL_SCHEMA_VALIDATE=<data_dir>/outbox:<data_dir>/local go test ./internal/event -run TestSchemaValidatesGivenFiles -v
```

It reports every line that does not validate and the count it checked, and fails when it found no record at all, so a mistyped or empty directory is not a pass. Over the committed examples (`HAWKBELL_SCHEMA_VALIDATE=docs/schema/examples`, given as an absolute path because the test runs in `internal/event`) it prints `validated 71 records in 3 files`.

`v` is the schema version. It changes only on a breaking change; new optional fields are not breaking, so consumers should ignore fields they do not know rather than reject the record.

## Field reference

<!-- BEGIN GENERATED: field reference (go test ./internal/event -run TestSchema -update) -->

Generated from the Go types in `internal/event` and their doc comments; a field without one is described by a note in `internal/event/schema_test.go` (`fieldNotes`) or by its type's comment. "always" fields are written on every record of that object (an empty string or zero when unset); the others are left out when empty.

### `Event` object

Event is the normalized record.

| Field | Type | Present | Description |
|---|---|---|---|
| `v` | integer | always | Schema version, 1 (SchemaVersion). Bumped only on breaking changes; adding optional fields is not breaking. |
| `id` | string | always | Record id: UUID-shaped and starting with the record time in milliseconds, so ids sort by time. Version 7 ids are random; version 8 ids are derived from the record's natural key (StableID), so a replayed delivery, or the twin of a record from another surface, has the same id. Deduplicate deliveries on it. |
| `ts` | [`Time`](#time-string) | always | When the thing happened, as its source says: the hook's clock, the log's timestamp, the triggering record's ts for a finding, the write time for heartbeats and summaries. |
| `emitted` | [`Time`](#time-string) | when set | Emitted is when the record was written for shipping, set only when that is more than a minute after TS (a laptop that was offline, a backfilled transcript). Rules with event-time lookback windows can schedule on it. |
| `seq` | integer ≥ 0 | when set | monotonic per (Writer, stream), for gap detection downstream |
| `dedupe` | string | when set | Dedupe is identical for every record that describes the same action, whichever surface reported it (see DedupeKey). |
| `kind` | [`Kind`](#kind-values) | always | Kind is the top-level class of a record and selects the output stream. |
| `type` | [`EventType`](#eventtype-values) | always | The record type within its kind. |
| `source` | [`Source`](#source-values) | always | Source is the collection method that produced a record. |
| `fidelity` | [`Fidelity`](#fidelity-values) | when set | Fidelity says whether the record was directly observed or reconstructed. |
| `sources` | array of [`Source`](#source-values) | when set | Sources lists every surface that corroborated this event after cross-surface correlation (for example ["hook","transcript"]). |
| `integrity` | [`Integrity`](#integrity-values) | when set | Integrity says who could have altered a record before it was written. Hooks run as the monitored user, so their records are advisory until a privileged collector corroborates them; anything a Fleet policy depends on must be root-integrity. |
| `writer` | string | when set | Writer identifies the process that wrote the record (random per process start). Seq is monotonic per Writer, and heartbeats report per-writer counts, so a consumer can prove that nothing was lost or removed. |
| `host` | [`Host`](#host-object) | when set | Host identifies the endpoint. ID should equal osquery's system_info.uuid so events join to Fleet hosts. |
| `user` | [`User`](#user-object) | when set | User is the OS account the agent runs as. |
| `agent` | [`Agent`](#agent-object) | when set | Agent identifies the AI agent product. |
| `account` | [`Account`](#account-object) | when set | The identity the agent is signed in with. No collector in this release sets it; the Claude Code OpenTelemetry receiver records the organization as labels.org_id instead. |
| `session` | [`Session`](#session-object) | when set | Session identifies one agent conversation. |
| `tool` | [`Tool`](#tool-object) | when set | Tool describes the tool call. |
| `target` | [`Target`](#target-object) | when set | Target is what the tool call acts on, extracted and normalized. |
| `prompt` | [`Prompt`](#prompt-object) | when set | Prompt summarizes a user prompt without necessarily carrying it. |
| `outcome` | [`Outcome`](#outcome-object) | when set | Outcome is the result of a tool call or turn. |
| `process` | [`Process`](#process-object) | when set | Process describes an OS process. |
| `container` | [`Container`](#container-object) | when set | Container locates the workload when the agent runs in a container. |
| `repo` | [`Repo`](#repo-object) | when set | Repo describes the source repository of the session's working directory. |
| `asset` | [`Asset`](#asset-object) | when set | Kind == inventory |
| `check` | [`Check`](#check-object) | when set | Kind == posture |
| `detection` | [`Detection`](#detection-object) | when set | Kind == detection |
| `health` | [`Health`](#health-object) | when set | Kind == health |
| `summary` | [`Summary`](#summary-object) | when set | Kind == summary |
| `privacy` | [`Profile`](#profile-values) | when set | Privacy is the tier that was applied when the record was emitted. |
| `truncated` | array of string | when set | Truncated names fields whose values were cut, so truncation is never silent; the cut value itself ends in an "[TRUNCATED:&lt;n&gt;B]" marker (when a sink cuts target.command to fit its line cap it records the full length in Labels["target.command.len"] instead). No hash of the full value is kept: an unkeyed one would let a reader confirm guesses about the missing text. |
| `labels` | object of string | when set | Facts that have no field of their own, as strings (hook_event, end_reason, rule_pack, context_for, first_seen and the others named in docs/EVENTS.md). Values pass the same redaction as every other string. |

### `Host` object

Host identifies the endpoint. ID should equal osquery's system_info.uuid so events join to Fleet hosts.

| Field | Type | Present | Description |
|---|---|---|---|
| `id` | string | when set | Host identifier, meant to equal osquery's system_info.uuid so that records join to Fleet hosts: host_id from the configuration, HAWKBELL_HOST_ID, the host_id file the osquery extension writes, or the hardware UUID (on Linux without one, machine-id). Empty when nothing is derivable; the heartbeat label host_id_source names the source. |
| `name` | string | when set | Host name: HAWKBELL_HOST_NAME when it is set to a plausible name (the Kubernetes node sensor sets it to the node's name), else the kernel's host name. |
| `os` | string | when set | linux \| darwin \| windows |
| `arch` | string | when set | amd64 \| arm64 |

### `User` object

User is the OS account the agent runs as.

| Field | Type | Present | Description |
|---|---|---|---|
| `name` | string | when set | Account name. With privacy.pseudonymize_users, a keyed pseudonym (removed when no key is configured). |
| `id` | string | when set | uid on POSIX, SID on Windows |

### `Agent` object

Agent identifies the AI agent product.

| Field | Type | Present | Description |
|---|---|---|---|
| `id` | string | always | catalog id, e.g. "claude-code" |
| `name` | string | when set | Product name from the catalog, on process-monitor and inventory records. |
| `version` | string | when set | Version as the surface or the scan reported it. |
| `pid` | integer | when set | Process id of the agent, on process-monitor records. |
| `surface` | string | when set | Surface is how the agent was run: cli \| ide \| desktop \| sdk \| ci \| cloud. |

### `Account` object

Account is the identity the agent is signed in with, when a surface reports it (vendor OpenTelemetry does; hooks usually do not). It answers the first governance question: corporate tenant, personal account or a raw API key on a managed machine.

| Field | Type | Present | Description |
|---|---|---|---|
| `id` | string | when set | ID is the vendor account identifier; emitted as a keyed digest unless the privacy profile is full. |
| `org` | string | when set | Organization the account belongs to. |
| `kind` | string | when set | Kind: organization \| personal \| api_key \| unknown. |

### `Session` object

Session identifies one agent conversation.

| Field | Type | Present | Description |
|---|---|---|---|
| `id` | string | when set | The agent's own session id. |
| `parent_id` | string | when set | parent session for subagents |
| `turn_id` | string | when set | Id of the current turn (a prompt and the work it caused), when the surface reports one. |
| `cwd` | string | when set | Working directory of the session; a path under the acting user's home is written as ~/... |
| `permission_mode` | string | when set | PermissionMode is the agent's own vocabulary, normalized to: default \| plan \| accept_edits \| auto \| dont_ask \| bypass. |
| `model` | string | when set | Model the session uses, as the agent reports it. |
| `transcript` | string | when set | path of the session log, when known |
| `subagent_id` | string | when set | Id of the subagent thread the record belongs to; absent on the main thread. |
| `subagent_type` | string | when set | Type or name of that subagent, as the agent reports it. |

### `Tool` object

Tool describes the tool call.

| Field | Type | Present | Description |
|---|---|---|---|
| `name` | string | when set | agent's own tool name, e.g. "Bash" |
| `kind` | [`ToolKind`](#toolkind-values) | when set | ToolKind is the cross-agent normalized class of a tool call. |
| `use_id` | string | when set | agent's tool-call id; join key across surfaces |
| `mcp_server` | string | when set | for Kind == mcp |
| `mcp_tool` | string | when set | Tool name on that MCP server, for kind mcp. |
| `input_sha256` | string | when set | InputSHA256 is the hash of the canonical JSON of the tool input, so identical calls correlate without shipping content. |
| `input_keys` | array of string | when set | InputKeys lists top-level argument names (metadata tier). |
| `input` | object (any JSON) | when set | Input is the redacted tool input; present only in tiers redacted/full. |
| `output` | string | when set | Output is the redacted, truncated tool output; tiers redacted/full only. |
| `output_sha256` | string | when set | Keyed digest of the tool output (HMAC with the tenant key); absent without a key. |
| `output_len` | integer | when set | Size of the tool output in bytes; rounded up to a power of four outside the full profile. |

### `Target` object

Target is what the tool call acts on, extracted and normalized.

| Field | Type | Present | Description |
|---|---|---|---|
| `command` | string | when set | shell command line, secrets redacted |
| `path` | string | when set | primary file path |
| `paths` | array of string | when set | additional paths referenced |
| `url` | string | when set | userinfo, query and fragment stripped unless tier is full |
| `host` | string | when set | network host |
| `hosts` | array of string | when set | Further distinct network hosts the call refers to; host holds the first. |
| `query` | string | when set | web search query; tiers redacted/full only |

### `Prompt` object

Prompt summarizes a user prompt without necessarily carrying it.

| Field | Type | Present | Description |
|---|---|---|---|
| `len` | integer | always | Length of the prompt in bytes; rounded up to a power of four outside the full profile (labels.len_bucketed). |
| `sha256` | string | when set | keyed hash when a tenant key is configured |
| `text` | string | when set | tiers redacted/full only |

### `Outcome` object

Outcome is the result of a tool call or turn.

| Field | Type | Present | Description |
|---|---|---|---|
| `status` | string | when set | Status: ok \| error \| denied \| interrupted \| unknown. |
| `error` | string | when set | Error text the agent reported, redacted; at most 256 bytes outside the full profile. |
| `duration_ms` | integer | when set | Duration of the call in milliseconds, when the surface reports it. |
| `exit_code` | integer | when set | Exit status of the command, when the surface reports it. |
| `decision` | string | when set | Decision: allow \| deny \| ask, when a permission decision was observed. |
| `decision_source` | string | when set | user \| policy \| hook \| hawkbell |

### `Process` object

Process describes an OS process.

| Field | Type | Present | Description |
|---|---|---|---|
| `pid` | integer | when set | Process id. On hook records, the process that invoked the hook (the agent, or a shell it started); on process-monitor and exec records, the process itself. |
| `ppid` | integer | when set | Parent process id. |
| `name` | string | when set | Process name as the kernel reports it, which the process can set itself. |
| `exe` | string | when set | Path of the executable. |
| `args` | array of string | when set | secrets redacted |
| `start_time` | [`Time`](#time-string) | when set | Start time of the process; with pid, the join key to EDR process telemetry. |
| `user` | string | when set | Account the process runs as. |
| `ancestors` | array of string | when set | Ancestors is the chain of process names from parent to root. |
| `env_markers` | array of string | when set | EnvMarkers are agent marker variable NAMES found in the environment (values are never emitted except session ids copied into Session). |
| `flags` | array of string | when set | Flags are risky argv flags recognized by the catalog, e.g. "--dangerously-skip-permissions". |

### `Container` object

Container locates the workload when the agent runs in a container.

| Field | Type | Present | Description |
|---|---|---|---|
| `id` | string | when set | Container id, from the process's cgroup (process monitor) or from the container a scan looks into. |
| `runtime` | string | when set | docker \| containerd \| cri-o \| podman |
| `image` | string | when set | Image of the container. Not set by the collectors in this release. |
| `name` | string | when set | Name of the container. Not set by the collectors in this release. |
| `pod` | string | when set | Kubernetes pod name. Not set by the collectors in this release. |
| `pod_uid` | string | when set | Kubernetes pod UID, from the cgroup path; absent outside Kubernetes. |
| `namespace` | string | when set | Kubernetes namespace. Not set by the collectors in this release. |
| `node` | string | when set | Kubernetes node name. Not set by the collectors in this release. |

### `Repo` object

Repo describes the source repository of the session's working directory.

| Field | Type | Present | Description |
|---|---|---|---|
| `root` | string | when set | Root directory of the repository. Not written in this release: it is set only on records that a repository exclusion (privacy.exclude.repos) then drops. |
| `remote` | string | when set | Remote is the repository's URL, credentials stripped. It is written only when the agent's own telemetry reports it (Claude Code OpenTelemetry, vcs.repository.url.full). A remote hawkbell reads from a repository's files to apply privacy.exclude.repos is set only on records that are then dropped, and is never written. |
| `branch` | string | when set | Branch, when a surface reports it (Claude Code OpenTelemetry, numbat records). |

### `Asset` object

Asset is one inventory record. ID is stable across scans for the same (host, kind, identity, owner, location) so downstream can upsert.

| Field | Type | Present | Description |
|---|---|---|---|
| `id` | string | always | Stable across scans for the same host, kind, identity, owner and location, so downstream can upsert on it. |
| `kind` | [`AssetKind`](#assetkind-values) | always | AssetKind classifies an inventory record. |
| `name` | string | always | Name of the asset: the product, the declared server, skill or plugin, or the file. |
| `vendor` | string | when set | Vendor or publisher, when known. |
| `version` | string | when set | Version, when known. |
| `catalog_id` | string | when set | CatalogID is the catalog entry that identified the asset ("" when unknown). |
| `parent` | string | when set | Parent is the catalog id of the agent that owns this item (an MCP server declared in Cursor's config has Parent "cursor"). |
| `path` | string | when set | install path or declaring file |
| `scope` | [`Scope`](#scope-values) | when set | for declared items |
| `owner` | string | when set | OS user the item belongs to |
| `running` | boolean | when set | True when the scan saw a process of the product running. |
| `pid` | integer | when set | The lowest pid of those processes. |
| `launched` | boolean | when set | Launched is false for an installation of an agent that no command found runs: an npm package whose own command (the link npm made in &lt;prefix&gt;/bin) leads to another installation. Version is then that package's, which is on disk and can still be started directly, but is not the version the agent's command runs. Absent otherwise, including when no command was found to tell either way. |
| `sha256` | string | when set | SHA256 is the hex SHA-256 discovery computed for the asset; it changes when what discovery records about the asset changes. Discovery hashes no binaries: agents, apps, IDE and browser extensions, AI browsers and model runtimes get a digest of what the scan observed (version, install path, evidence, risk flags, telemetry, launched when false), so a binary replaced in place at the same version keeps its value. CI agents carry the hash of the workflow file that names them, skills and plugin directories a folder hash, plugin files and the text files a user wrote (rules files, commands, subagents, project configuration) the hash of their content, MCP servers and hooks their definition hash. For MCP servers, hooks, rules files, subagents, commands and project configuration the privacy stage writes a keyed digest (24 hex digits) instead, or no value without a key; see the profile table in docs/EVENTS.md. |
| `evidence` | array of string | when set | Evidence lists how identity was established, e.g. "package:npm", "bundle_id", "path", "process", "signature". Two independent classes are required for Confidence "high". |
| `confidence` | string | when set | high \| medium \| low |
| `signer` | string | when set | Signer is the code-signing identity when verified (team id / publisher). |
| `first_seen` | [`Time`](#time-string) | when set | Not set by the scanner in this release (last_seen and change are). |
| `last_seen` | [`Time`](#time-string) | when set | Time of the scan that saw the asset. |
| `change` | [`Change`](#change-values) | when set | How the asset differs from the previous scan: new (also when there is no previous state), changed, unchanged (written by a full scan only) or removed (gone since the previous scan, reported by a full scan). |
| `risk_flags` | array of string | when set | RiskFlags are closed-vocabulary posture hints computed at scan time. |
| `mcp` | [`MCP`](#mcp-object) | when set | MCP holds normalized launch facts for a declared MCP server, so a central team can hunt for a bad package or endpoint across the fleet. |
| `telemetry` | [`Telemetry`](#telemetry-object) | when set | Telemetry describes how well hawkbell can see this agent (agents only). |
| `detail` | object of string | when set | Other facts about this kind of asset, as strings: for example project, plugin, marketplace, pinned, enabled, status, hooks_shadowed_by or launch (why an agent's version is not the one its command runs, with launched false). |

### `MCP` object

MCP holds normalized launch facts for a declared MCP server, so a central team can hunt for a bad package or endpoint across the fleet.

| Field | Type | Present | Description |
|---|---|---|---|
| `transport` | string | when set | stdio \| http \| sse \| ws |
| `command` | string | when set | executable as declared (basename unless tier is full) |
| `args` | array of string | when set | secrets redacted |
| `runner` | string | when set | Runner is the package launcher when one is used: npx \| bunx \| uvx \| pipx \| pip \| docker \| podman \| node \| python \| deno \| binary. |
| `ecosystem` | string | when set | npm \| pypi \| oci \| "" |
| `package` | string | when set | Package the runner launches (an npm or PyPI name, an image). |
| `version` | string | when set | Version or tag of that package, when the declaration names one. |
| `pinned` | boolean | always | Pinned is true only for an exact version or an image digest. |
| `url_host` | string | when set | Host of the endpoint the client connects to (a remote transport, or the endpoint a stdio bridge is given). |
| `url_path` | string | when set | Path of that endpoint, redacted. |
| `env_keys` | array of string | when set | names only, never values |
| `header_keys` | array of string | when set | Names of the HTTP headers the declaration sets, never their values. |
| `has_inline_secret` | boolean | when set | True when a credential-shaped literal is written into the declaration itself (command line, arguments, environment or header values, headers helper, OAuth client secret, or a token in the URL) rather than referenced. The value is never written. |
| `auth_mode` | string | when set | none \| env \| header \| oauth \| inherited |
| `enabled` | boolean | when set | Whether the client has the server switched on, when its configuration says (false for a server on its disabled list). |

### `Telemetry` object

Telemetry is per-agent coverage state: which surfaces hawkbell has.

| Field | Type | Present | Description |
|---|---|---|---|
| `hooks` | string | when set | Hooks: managed \| user \| missing \| modified \| unsupported \| disabled. |
| `transcript` | string | when set | Transcript: tailing \| found \| none \| relocated \| disabled. |
| `native_otel` | string | when set | NativeOTel: enabled \| disabled \| unsupported. |

### `Check` object

Check is one posture check result.

| Field | Type | Present | Description |
|---|---|---|---|
| `id` | string | always | rule id of the posture rule |
| `title` | string | when set | Title of the rule or check. |
| `status` | string | always | pass \| fail \| unknown |
| `severity` | [`Severity`](#severity-values) | when set | Severity of the rule or check. |
| `agent_id` | string | when set | Catalog id of the agent the checked item belongs to. |
| `asset_id` | string | when set | asset.id of the inventory record that failed the check. |
| `scope` | [`Scope`](#scope-values) | when set | Scope is where a configuration item is declared. |
| `subject` | string | when set | file path or setting key checked |
| `expected` | string | when set | What the check requires, when it says (the scanner's file-owner check does). |
| `actual` | string | when set | What was found: for an inventory rule, the evidence fields as name=value pairs separated by "; " (at most 512 bytes). Identity fields (user.name, user.id, process.user, asset.owner) are left out: the account is in check.owner, which pseudonymize_users covers. |
| `owner` | string | when set | Account the checked item belongs to. |
| `remedy` | string | when set | What to do about it. |

### `Detection` object

Detection is a rule match.

| Field | Type | Present | Description |
|---|---|---|---|
| `rule_id` | string | always | Id of the rule that matched: a rule from a pack, an id the engine itself writes (HB-COV-901, HB-COV-902) or a relayed one (numbat:&lt;id&gt;). See docs/RULES.md. |
| `title` | string | always | Title of the rule. |
| `class` | [`DetectionClass`](#detectionclass-values) | when set | Class is how much attention the match deserves: "signal" (counted into the session summary, not shipped by default), "finding" (shipped, no page) or "alert" (expected to be silent on ordinary developer work). |
| `severity` | [`Severity`](#severity-values) | always | Severity of the rule. |
| `confidence` | string | when set | low \| medium \| high |
| `maturity` | string | when set | experimental \| stable |
| `category` | string | when set | Category of the rule, for example execution. |
| `tags` | array of string | when set | Tags carries framework mappings in Sigma tag style: attack.t1059.004, atlas.aml.t0051, owasp.asi05. |
| `evidence` | object of string | when set | Evidence is a small redacted map of the field values that matched. |
| `event_ids` | array of string | when set | EventIDs are the ids of the events that produced the match, oldest first; for sequence rules this is the chain. |
| `flags` | array of string | when set | Flags are the session flags that were required and present. |
| `response` | string | when set | Response is what the rule asks for (none \| ask \| block); Enforced says whether hawkbell actually returned that decision to the agent. |
| `enforced` | boolean | when set | True only when hawkbell returned the response to the agent (guard mode); absent otherwise. |
| `dedup_key` | string | when set | DedupKey groups repeats of the same finding; Count is how many matches this record stands for after suppression. |
| `count` | integer | when set | How many matches this record stands for: repeats inside rules.suppress_for are counted and carried on the next emission instead of being written again. |
| `escalate` | boolean | when set | Escalate marks findings that are suspicious but not conclusive and are good candidates for a downstream LLM or human judge. |
| `remedy` | string | when set | What to do about it. |

### `Health` object

Health is the sensor heartbeat. It is deliberately content-free.

| Field | Type | Present | Description |
|---|---|---|---|
| `sensor_version` | string | always | Version of the hawkbell binary that wrote the record. |
| `mode` | string | always | Mode: daemon \| extension \| hook \| scan. |
| `uptime_s` | integer | when set | Seconds since the writing pipeline started. |
| `counters` | object of integer ≥ 0 | when set | Counters and gauges by name (see Counters in docs/EVENTS.md). |
| `surfaces` | array of [`SurfaceStatus`](#surfacestatus-object) | when set | SurfaceStatus reports one collector. |
| `coverage` | array of [`Coverage`](#coverage-object) | when set | Coverage is the per-agent, per-user visibility statement: which surfaces are actually delivering. "Not collected" must never read as "clean". |
| `rules_count` | integer | when set | Number of loaded rules. |
| `rules_hash` | string | when set | SHA-256 of the loaded rule set; findings carry its first 12 hex digits as labels.rules_hash. |
| `catalog_version` | string | when set | Version of the agent catalog. |
| `last_scan` | [`Time`](#time-string) | when set | Time of the last inventory scan. Not set by the heartbeat writer in this release. |
| `reason` | string | when set | Reason is a closed-vocabulary code for health.error records. |
| `detail` | string | when set | Free-text detail of a health.error. |

### `SurfaceStatus` object

SurfaceStatus reports one collector.

| Field | Type | Present | Description |
|---|---|---|---|
| `name` | string | always | hooks \| transcripts \| processes \| scan |
| `status` | string | always | Status: ok \| degraded \| failed \| disabled. |
| `last_event` | [`Time`](#time-string) | when set | When the collector last delivered, by the sensor's clock (the arrival of its last record; for the process monitor its last self-check, for the scan the scan's time), not a time a record claims. |
| `events` | integer ≥ 0 | when set | Records the collector delivered. |
| `errors` | integer ≥ 0 | when set | Errors the collector counted. |
| `schema_drift` | boolean | when set | True when the collector met input in a shape it does not know (an agent changed its log or telemetry format): for session logs a record of a type the parser does not know, or a file in which more than half of at least 20 lines were unknown or malformed (heartbeat transcript.unknown_record, transcript.schema_drift); for the OTLP receiver records with an event name or sender it does not know. |
| `reason` | string | when set | Why the status is not ok, as a code: for example config, kill_switch, checkpoint or procs_unreadable. |

### `Coverage` object

Coverage is the per-agent, per-user visibility statement: which surfaces are actually delivering. "Not collected" must never read as "clean".

| Field | Type | Present | Description |
|---|---|---|---|
| `agent_id` | string | always | Catalog id of the agent. |
| `user` | string | when set | Account the row is about: its name, or its uid or SID when the name is unknown. |
| `hooks` | string | when set | see Telemetry.Hooks |
| `transcript` | string | when set | see Telemetry.Transcript |
| `processes` | integer | when set | running agent processes seen |
| `state` | string | always | State: covered \| partial \| blind \| absent. |

### `Summary` object

Summary is the per-session rollup: enough to answer fleet-wide questions ("which hosts called MCP server X", "which sessions loaded skill hash Y") from a small indexed stream while raw activity stays local or in cold storage. It carries counts, classes and identifiers, never content.

| Field | Type | Present | Description |
|---|---|---|---|
| `started` | [`Time`](#time-string) | when set | ts of the session's earliest activity record. |
| `ended` | [`Time`](#time-string) | when set | ts of its latest activity record, on the final summary only. |
| `final` | boolean | when set | true when the session ended; false for periodic rollups |
| `events` | integer | always | Activity records counted into the summary. |
| `prompts` | integer | when set | prompt.submit records a person submitted; prompts with an origin label (for example task-notification, a background subagent's report) are recorded but not counted. |
| `subagents` | integer | when set | subagent.start records, one per subagent (the hook and session-log records of one subagent are one record). |
| `tool_calls` | object of integer | when set | ToolCalls counts tool calls by normalized kind. |
| `hosts` | array of string | when set | Hosts are distinct network hosts contacted through tools (capped). |
| `host_classes` | array of string | when set | Distinct classes of the network hosts contacted. |
| `path_classes` | array of string | when set | PathClasses are the distinct sensitive path classes touched. |
| `mcp_servers` | array of string | when set | Distinct MCP servers called. |
| `installs` | array of string | when set | Installs are packages installed by the agent as "manager:name". |
| `detections` | array of string | when set | rule ids |
| `max_severity` | [`Severity`](#severity-values) | when set | Highest severity among detections, signals included. |
| `flags` | array of string | when set | session flags set by rules |
| `surfaces` | array of [`Source`](#source-values) | when set | Surfaces that reported this session and the resulting coverage state (covered \| partial \| blind). |
| `coverage` | string | when set | What the reporting surfaces amount to: covered (hooks and another surface), partial (hooks, or transcript or OpenTelemetry, alone) or blind (only the process monitor or osquery). |
| `denied` | integer | when set | tool calls denied by user, policy or guard |
| `blocked` | integer | when set | tool calls blocked by hawkbell guard mode |

### `Time` string

RFC 3339 in UTC with exactly six fraction digits, for example `2026-11-12T09:02:56.460197Z` (`TimeLayout`; Fluent Bit's strict parser needs the fraction). Optional time fields are left out when unset.

### `Kind` values

Kind is the top-level class of a record and selects the output stream.

| Value | Constant | Meaning |
|---|---|---|
| `activity` | `KindActivity` | something an agent did or was asked to do |
| `inventory` | `KindInventory` | an asset that exists on the endpoint |
| `posture` | `KindPosture` | the result of a configuration check |
| `detection` | `KindDetection` | a rule matched |
| `health` | `KindHealth` | sensor heartbeat, coverage and errors |
| `summary` | `KindSummary` | per-session rollup, small enough to index centrally |

### `EventType` values

Event.Type: the activity types (Kind activity) and the types of the other kinds. detection.context is declared in internal/privacy. The Types table in docs/EVENTS.md says what each one means.

| Value | Constant | Meaning |
|---|---|---|
| `session.start` | `TypeSessionStart` |  |
| `session.end` | `TypeSessionEnd` |  |
| `prompt.submit` | `TypePromptSubmit` | guard mode can block this and tool.pre |
| `tool.pre` | `TypeToolPre` | before execution; guard mode can block it (and prompt.submit) |
| `tool.post` | `TypeToolPost` | after execution, success or failure (see Outcome) |
| `turn.end` | `TypeTurnEnd` |  |
| `subagent.start` | `TypeSubagentStart` |  |
| `subagent.stop` | `TypeSubagentStop` |  |
| `permission.decision` | `TypePermissionDecision` |  |
| `config.change` | `TypeConfigChange` |  |
| `notification` | `TypeNotification` |  |
| `context.compact` | `TypeCompact` |  |
| `agent.process.start` | `TypeAgentProcessStart` |  |
| `agent.process.stop` | `TypeAgentProcessStop` |  |
| `process.exec` | `TypeProcessExec` | child process attributed to an agent session |
| `hook.payload_anomaly` | `TypePayloadAnomaly` | TypePayloadAnomaly is written by the hook when a payload could not be read as an agent event (empty, malformed, too large, too deep): size and a digest of the raw bytes instead of nothing, so padding a payload past the caps is visible rather than an evasion. |
| `inventory.asset` | `TypeInventoryAsset` |  |
| `posture.check` | `TypePostureCheck` |  |
| `detection.finding` | `TypeDetectionFinding` |  |
| `health.heartbeat` | `TypeHealthHeartbeat` |  |
| `health.error` | `TypeHealthError` |  |
| `session.summary` | `TypeSessionSummary` |  |
| `detection.context` | `privacy.TypeContext` | TypeContext is the Type of a detection-context record. |

### `Source` values

Source is the collection method that produced a record.

| Value | Constant | Meaning |
|---|---|---|
| `hook` | `SourceHook` | agent hook invoked hawkbell (real time, self-reported by the agent) |
| `transcript` | `SourceTranscript` | parsed from the agent's on-disk session log |
| `process` | `SourceProcess` | observed from the OS process table |
| `scan` | `SourceScan` | discovery / posture scan of files and packages |
| `otel` | `SourceOTel` | agent-native OpenTelemetry received locally |
| `osquery` | `SourceOsquery` | exec rows from osquery evented tables, pulled from osqueryd over its extension socket |
| `adapter` | `SourceAdapter` | records converted from another sensor's output |
| `sensor` | `SourceSensor` | produced by hawkbell itself (detections, health, correlation) |

### `Fidelity` values

Fidelity says whether the record was directly observed or reconstructed.

| Value | Constant | Meaning |
|---|---|---|
| `observed` | `FidelityObserved` |  |
| `inferred` | `FidelityInferred` |  |

### `Integrity` values

Integrity says who could have altered a record before it was written. Hooks run as the monitored user, so their records are advisory until a privileged collector corroborates them; anything a Fleet policy depends on must be root-integrity.

| Value | Constant | Meaning |
|---|---|---|
| `root` | `IntegrityRoot` | written by a privileged scan or daemon |
| `user` | `IntegrityUser` | written by an unprivileged process the monitored user controls |

### `ToolKind` values

ToolKind is the cross-agent normalized class of a tool call.

| Value | Constant | Meaning |
|---|---|---|
| `shell` | `ToolShell` |  |
| `file_read` | `ToolFileRead` |  |
| `file_write` | `ToolFileWrite` | create or overwrite |
| `file_edit` | `ToolFileEdit` | in-place modification |
| `file_list` | `ToolFileList` | glob, grep, ls style discovery |
| `web_fetch` | `ToolWebFetch` |  |
| `web_search` | `ToolWebSearch` |  |
| `mcp` | `ToolMCP` |  |
| `subagent` | `ToolSubagent` |  |
| `browser` | `ToolBrowser` |  |
| `other` | `ToolOther` |  |

### `AssetKind` values

AssetKind classifies an inventory record.

| Value | Constant | Meaning |
|---|---|---|
| `agent` | `AssetAgent` | CLI or headless coding agent |
| `app` | `AssetApp` | desktop AI app or AI IDE |
| `ide_extension` | `AssetIDEExtension` | VS Code / JetBrains AI extension |
| `ai_browser` | `AssetBrowser` | agentic browser |
| `browser_extension` | `AssetBrowserExtension` | AI browser extension |
| `model_runtime` | `AssetModelRuntime` | Ollama, LM Studio, llama.cpp ... |
| `mcp_server` | `AssetMCPServer` | declared in a client config |
| `skill` | `AssetSkill` |  |
| `plugin` | `AssetPlugin` |  |
| `hook` | `AssetHook` | hook definition in an agent config |
| `rules_file` | `AssetRulesFile` | CLAUDE.md, AGENTS.md, .cursor/rules ... |
| `subagent` | `AssetSubagent` |  |
| `command` | `AssetCommand` | slash command / prompt file |
| `ci_agent` | `AssetCIAgent` |  |
| `project_config` | `AssetProjectConfig` | AssetProjectConfig is a repository-local file that can make an agent or IDE run something when the folder is opened (settings with hooks, rules that always apply, auto-run tasks, .git/config exec keys). |

### `Scope` values

Scope is where a configuration item is declared.

| Value | Constant | Meaning |
|---|---|---|
| `managed` | `ScopeManaged` | admin-controlled tier (MDM, system policy path) |
| `system` | `ScopeSystem` | machine-wide but not policy |
| `user` | `ScopeUser` |  |
| `project` | `ScopeProject` |  |
| `plugin` | `ScopePlugin` | contributed by a plugin or extension |

### `Change` values

Change describes how an asset differs from the previous scan.

| Value | Constant | Meaning |
|---|---|---|
| `new` | `ChangeNew` |  |
| `changed` | `ChangeChanged` |  |
| `removed` | `ChangeRemoved` |  |
| `unchanged` | `ChangeUnchanged` |  |

### `Severity` values

Severity levels, lowest to highest (SeverityRank).

| Value | Constant | Meaning |
|---|---|---|
| `info` | `SevInfo` |  |
| `low` | `SevLow` |  |
| `medium` | `SevMedium` |  |
| `high` | `SevHigh` |  |
| `critical` | `SevCritical` |  |

### `DetectionClass` values

Detection classes, lowest to highest (ClassRank).

| Value | Constant | Meaning |
|---|---|---|
| `signal` | `ClassSignal` |  |
| `finding` | `ClassFinding` |  |
| `alert` | `ClassAlert` |  |

### `Profile` values

Profile names what leaves the endpoint.

| Value | Constant | Meaning |
|---|---|---|
| `minimal` | `privacy.ProfileMinimal` | ProfileMinimal (the default) ships detections, inventory, posture, health and session summaries. Activity stays in the local ring and is attached to a detection as redacted context. |
| `standard` | `privacy.ProfileStandard` | ProfileStandard also ships activity, with field-level redaction and no prompt text, tool input or tool output. |
| `full` | `privacy.ProfileFull` | ProfileFull adds prompt text, tool input and the head of tool output, all redacted. |

<!-- END GENERATED: field reference -->
