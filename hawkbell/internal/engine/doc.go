// Package engine is hawkbell's detection pipeline: every record a collector
// produces (hook spool, transcript tailer, process monitor, osquery exec
// pull, OTel receiver, adapters, scans) goes through one Pipeline, which
// writes what may leave the host to the outbox, keeps the rest in the
// local ring and feeds the state database that osquery and Fleet read.
//
// # Stages (design/BUILD-C.md section C2; the reasons are in design/DECISIONS.md)
//
//  1. Exclusions first: privacy.Policy.Excluded on identity fields only,
//     before any content is looked at. An excluded session stays excluded
//     for its later records, in daemon mode also across a restart
//     (excluded.go: ExcludedFile under the checkpoint directory holds keyed
//     digests of the excluded session keys, for ExcludedKeep after a
//     session's last record, each with keyed digests of the exclusion
//     rules that matched it; at start an entry whose rules are all gone
//     from the configuration is dropped). Counted as ingest.excluded.
//  2. Identity: an OTel record (no account: loopback carries no peer
//     identity) is attributed to the one live session with its host, agent
//     and session id, or waits HoldFor for one (attribution.go). The
//     account is a correlation key only: what folds into a twin or feeds
//     the hook-run comparison uses it; anything else is processed without
//     an account, since any local user can post OTel.
//     Host forced to Options.Host (when set), Integrity "user" for every
//     user-writable surface (hook, transcript, OTel, adapter) whatever the
//     record claims, otherwise defaulted from Options and never above the
//     pipeline's own integrity. A ts more than LateAfter ahead of the
//     sensor's clock, or before 1970, is replaced by the arrival time and
//     kept in labels.ts_claimed (records.ts_clamped; findings from the
//     record carry the label too): downstream schedules on ts, and a
//     source must not be able to date a record out of the window anybody
//     looks at. Emitted and Sources are cleared (only the
//     pipeline sets them; detect mode keeps Sources); an unknown Tool.Kind
//     becomes "other". Dedupe is derived for every surface from (host, user
//     id, agent, session, tool-call id or keyed prompt digest and
//     occurrence or subagent id, type), replacing what a source set, so hook
//     and transcript records of one call share it and two accounts never
//     do; ID is derived when absent, from a keyed digest of the record (see
//     Identity keys).
//  3. One activity record per action, hook primary (correlate.go). A
//     transcript or OTel tool or prompt record waits HoldFor (10 s) for its
//     hook twin; unmatched, it is processed itself. The same prompt text
//     submitted twice is two actions: each surface numbers its records of
//     one text, and the k-th hook record pairs with the k-th transcript
//     record. A hook tool record of an agent whose hooks carry no call id
//     (Gemini CLI, Cursor, Copilot CLI) pairs with its session-log twin by
//     record type, tool name and a digest of the tool input the pipeline
//     computes from the input the record carries (a hook record without
//     its input pairs with nothing); every other agent's hook records pair
//     by call id only. The
//     start and the stop of a subagent are one record each, whichever
//     surfaces report them. A hook tool record that has the key of an
//     earlier one and other content is a record of its own
//     (correlate.key_collisions), not a replay. A session-log record of a
//     tool the agent runs no hook for (toolmap.NoHook) is processed like
//     any other and never counts as a call the hooks missed, except typed
//     input into a running shell (write_stdin, toolmap.TypedInput) in a
//     session whose hooks have reported no tool call yet. A prompt
//     nobody typed (origin.go) is evaluated and not counted as a prompt.
//     OTel tool and prompt records without a natural key only
//     corroborate in a session with hook or transcript records. OTel
//     hook-run counts (claude_code.hook_execution_complete,
//     gemini_cli.hook_call) are compared with the hook records received. A
//     session's first record synthesizes its session.start (Fidelity
//     inferred), so the SessionStart hook is not required. A twin from
//     another surface goes into the Sources of the activity record that is
//     written when that record is still to be written (held, or buffered in
//     the same processing round); a twin that arrives after the record was
//     written (the usual hook-first case: the transcript tailer polls) is
//     counted instead: correlate.corroborated_after_write, and per session
//     the summary labels corroborated and corroborated_after_write, once
//     per record however many surfaces come late, so it is a subset of
//     correlate.corroborated, which counts every corroborated record.
//  4. Coverage per (agent, account) and per session, and the hook-bypass
//     finding (coverage.go). The finding needs the process monitor
//     (root-observed) to have seen the agent running for the same account
//     while the session made the calls: a process that stopped is
//     remembered for a little over a minute, so a run of a few seconds is
//     still judged by its own process, and a process that started after
//     the calls does not count. With only self-reported surfaces it is a
//     low-severity signal, one per session.
//     Only root-integrity process records from the process monitor or
//     osquery change the process table. OTel records attributed through the
//     session id never count as calls the hook missed.
//  5. Features and rules: features.Compute with the acting account's home,
//     the first-seen features net.host_first_seen and mcp.server_first_seen
//     from the persistent Baseline (firstseen.go), then rules.Engine.Eval.
//     Its per-record deadline is wall-clock time and bounds an agent's
//     wait, so only hook mode keeps the rules engine's default (the budget
//     of a guard answer); daemon, detect and scan use BatchRuleDeadline
//     (5 s), a backstop against an evaluation that does not return, so a
//     process that loses the CPU between two rules does not skip the rest.
//     A record whose evaluation the deadline still ends is counted
//     (engine.rule_timeouts) and named in a content-free health.error
//     (reason rules.eval_incomplete, label event_id), so "no finding" can
//     be told from "not every rule was evaluated".
//     The rules engine keeps the per-session state (flags, thresholds,
//     dedup, written paths, secret fingerprints). A record that triggered
//     secret flow is reduced to its skeleton (flow.go) before anything,
//     the session summary included, is built from it.
//  6. Class floor: detections below config rules.min_class are not written,
//     but still count into the session summary. Rule-set and bundle
//     versions are stamped on every finding (labels rules_version,
//     bundle_version, next to rule_pack, rule_pack_version and rules_hash
//     from the rules engine). Evidence is rebuilt through
//     privacy.Policy.Evidence (fixed allowlist: prompt text and tool output
//     are never evidence outside the full profile, and a refused field
//     stays visible as [WITHHELD]).
//  7. Context: the last privacy.context_events records of the session go
//     with each finding or alert into the detection stream
//     (privacy.Policy.ContextFor), so a case is self-contained in minimal.
//  8. Session summary on session end (once none of the session's records is
//     held and HoldFor has passed since the end, so the other surfaces'
//     copies of the last records are in it; Close writes it at once), after
//     SessionIdle (15 min) of silence, and every SummaryEvery (15 min) while
//     active (Final=false). A record processed after the final summary (a late
//     collector) produces one more final summary at idle, labelled
//     end_reason=late_records, which supersedes it.
//  9. Activity token buckets (limits.go, config limits): per session, or
//     per account and agent for records without a session id, and per
//     account over all of its sessions (eight times the session bucket);
//     detection runs on every record, only writing is limited. Suppressed
//     counts go to the summary (label activity_suppressed) and the
//     heartbeat.
//  10. Privacy and output (output.go): privacy.Policy.Emit decides outbox or
//     local ring. The writer sets Writer (random per process), Seq (monotonic
//     per writer and stream), Emitted (written more than LateAfter = 60 s after
//     ts: a laptop that was offline, a transcript read late), checks the
//     ENCODED line against output.max_line_bytes, and accounts per stream.
//  11. State: inventory, posture, detections, summaries and the heartbeat
//     are applied to the state database in batches, after the same privacy
//     pass as the outbox: in daemon mode by the worker in the round that
//     wrote them to the outbox (a daemon killed before its next Tick has
//     shipped nothing Fleet cannot read), otherwise on Tick. Coverage and
//     agent processes are computed from memory and rewritten on Tick.
//  12. Heartbeat (health.go): per-stream {emitted, dropped, truncated,
//     first_seq, last_seq} for the interval (stream.<name>.<field>), totals,
//     surface status with schema drift (Options.Surfaces; last_event is the
//     arrival time), coverage, rules count/hash/version, catalog and bundle
//     versions, extra gauges such as shipper lag (Options.Gauges).
//     Content-free. It is built to fit the line cap, so the version and
//     status labels Fleet reads always survive: coverage rows are taken
//     account by account up to the budget and the rest are counted
//     (coverage.rows_omitted); the state database gets every row.
//
// # Identity keys
//
// Everything that goes into Dedupe and ID except content (host, account,
// agent, session, type, time) is visible in the shipped record, so an
// unkeyed digest of content would let any reader of the logs confirm a
// guess about a prompt, or about a secret the privacy stage redacted from a
// command (identity is derived before redaction), by recomputing it. Every
// identifier derived from content is therefore an HMAC-SHA256 under the
// pipeline's identity key (identity.go): the prompt digest that pairs a
// hook prompt with its transcript twin, and the digest of the record
// (command, path, URL, query, tool input hash, prompt, process, asset,
// check) behind the ID of a record that came without one. Tool-call ids
// and session ids are random values the agent generates, not content; they
// stay the natural keys of tool and session records, as they are, because
// they are also what joins hawkbell records to the agent's own telemetry. An
// ID the source set is kept (hookcmd keys its own payload digest;
// transcript ids come from the log's record ids, or from a line digest
// under the transcript tailer's own kept key).
//
// The first-seen baseline (BaselineFile under the checkpoint directory)
// stores digests of what the pipeline saw: which account contacted which
// egress host or called which MCP server definition. It
// outlives the records it was built from, so its keys are HMACs under the
// same identity key, in their own domain; the header carries a keyed
// fingerprint of the key, and a file in the old unkeyed format or under
// another key is discarded and overwritten (baseline.go).
//
// Options.IdentityKey is the key. In daemon mode with a data directory and
// no IdentityKey, New loads the key kept at IdentityKeyPath:
// <data_dir>/checkpoints/identity.key, IdentityKeyLen (32) random bytes
// written hex-encoded on one line, mode 0600 in the 0700 checkpoint
// directory, created on first start by LoadOrCreateIdentityKey and read
// back on every later one, so identities, the Dedupe values downstream
// deduplicates on, and the baseline hold across restarts (heartbeat
// identity.key_stored = 1). The daemon and scan --state also pass it to
// discovery (Options.ChangeKey) to key the change digests of user-written
// assets. A key file that cannot be trusted (a symlink,
// not a regular file, readable by group or others, not hex) is never
// replaced: the pipeline runs with the per-process key and counts it
// (identity.key_errors), and identities then hold for this run only. In
// scan, detect and hook modes, and without a data directory, the pipeline
// uses a random key drawn once per process: identities are deterministic
// within the run, which is what deduplication, the hook/transcript pairing
// and the HoldFor wait need, and differ between runs. Losing or replacing
// the key changes identities from then on and empties the baseline (every
// host looks new once); it never merges records that were distinct. The key
// sits beside the baseline and the other checkpoints, so keying protects
// the shipped records and a copy of the state that travels without the key
// (a backup, a support bundle), not against an administrator of the host.
//
// # Satisfied by wiring, not implemented here
//
//   - Write-then-run (C2 item 5) and secret flow (item 6) are the rules
//     engine's session state: session.runs_written_file /
//     session.written_exec_path, and session.secret_flow /
//     session.secret_flow_kinds (the spec's flow.secret_egress and
//     flow.secret_kinds; the values are HMAC fingerprints, never stored).
//     They are computed inside rules.Engine.Eval, so the engine cannot set
//     them under the spec's names before evaluation. The pipeline keeps
//     that state alive by keeping one rules engine per process and carrying
//     sessions across SetRules. What the pipeline adds: a record that
//     triggered secret flow is reduced to its skeleton before it is written
//     (flow.go), because a value in base64 or hex, reversed or in rot13 is
//     not something the redactor can recognise on its own.
//   - First-seen (item 7): the engine sets net.host_first_seen and
//     mcp.server_first_seen from the persistent Baseline (BaselineFile under
//     the checkpoint directory, BaselineKeys keys, LRU), labels the record
//     first_seen and counts it (firstseen.go). The same Baseline backs the
//     rules novelty block (a first sighting adds the tag hawkbell.first_seen
//     and, with raise, one class). The rule linter knows a field from the
//     features registry, so a pack rule that names the two features is
//     matched at run time but needs them registered to lint clean.
//   - Dedup and suppression windows are the rules engine's; operator
//     suppressions from config (rules.suppressions) and from the bundle's
//     suppressions.yaml apply there. config rules.disable is applied to a
//     copy of the set.
//
// # Modes and concurrency
//
// In daemon mode Ingest only appends to a bounded queue (QueueSize; full
// means dropped and counted, ingest.queue_dropped; collectors that can
// wait use IngestWait, which waits for room and takes at most half the
// queue, or IngestNow, which takes what fits and returns the count, and
// Processed to learn that what they handed over was processed and
// written: handoff.go) and a worker processes it; Tick drains the
// queue first, so everything ingested before a Tick is processed by it.
// The worker takes one batch (what is queued) per round and writes the
// round's output before it takes the next, so input that arrives faster
// than it is processed does not hold back output, Tick or the heartbeat;
// a round that runs longer than a second writes what it has produced so
// far each second (roundFlushEvery), and Processed moves at its end.
// A sixteenth of the queue is kept for IngestWait: when the queue is full
// its records take the places of the newest records of the collectors
// that cannot wait, which are dropped (ingest.queue_dropped). Records of
// the OTLP receiver, which any local process can post to, are dropped
// unprocessed when they have waited in the queue longer than
// otelQueueWait (5 s), and so are those Tick reaches, in the queue or at
// the end of a wait for an account or a hook twin, after it has spent 5 s
// on such records (ingest.stale_dropped, correlate.overrun_dropped).
// The queue is bounded in bytes too (maxQueueBytes, 16 MiB, counted from
// a record's arrival until it is processed, by queuedSize): past it the
// OTLP receiver's records are dropped (ingest.bytes_dropped), and the
// collectors that wait wait for byte room, with a budget of their own.
// The daemon's own collectors (process monitor, scans) bound their
// records at the source and are held to the count only.
// In scan, detect and hook modes Ingest processes synchronously. Ingest,
// Tick, Coverage, Stats, SetRules and Close are safe for concurrent use.
// The kill switch (platform.Disabled, or Options.Disabled) makes Ingest
// drop input (ingest.disabled_dropped), the worker and Tick drop what was
// queued before the switch was pulled (read fresh, not cached, so the
// outcome does not depend on which of them runs first), and Tick write only
// a heartbeat labelled status=disabled, which is not applied to the state
// database so that Fleet's freshness policy fails while nothing is
// collected. An Ingest that races Close is counted as ingest.closed_dropped
// if Close has already drained the queue for the last time.
//
// # Limits
//
//   - A hook record that arrives more than HoldFor after its transcript twin
//     was processed corroborates only; it does not replace the record.
//   - OTel records without a tool-call id (Gemini CLI) or prompt text (the
//     agents' default) cannot be paired; in a session with hook or
//     transcript records they only corroborate, otherwise they are
//     processed as they are.
//   - An OTel record is attributed only through a live session; when two
//     accounts claim one session id it is dropped
//     (correlate.otel_ambiguous); when none does within HoldFor it is
//     processed without an account (correlate.otel_unattributed), and so is
//     an attributed record that does not fold into a twin
//     (correlate.otel_unmatched). An OTel record of an excluded session is
//     excluded. The key it is matched by has no account, so an excluded
//     record of one account excludes the telemetry of whatever session has
//     the same id; a record the receiver saw the session's own account post
//     (otelrecv.Peer) still reaches that account's live, not excluded
//     session, but one from an unknown sender (every OS but Linux) or a
//     third account, or naming a session not seen yet, is dropped. An
//     attributed record marks the account's session and
//     coverage (the OTel surface, the last activity, the coverage clock)
//     only when it carries the tool-call id of a call the account's own
//     hook or session-log record also reported: a session id is no secret
//     between local accounts. Telemetry without tool-call ids (Gemini
//     CLI), or of a session that made no tool call, therefore does not
//     show as a surface of the account. The hook-run counts such records
//     report are compared with the account's hook records all the same,
//     but they raise the hook-bypass finding (HB-COV-901) only when the
//     receiver saw a process of the account post them (otelrecv.Peer,
//     Linux only); from a sender nobody identified they raise at most the
//     signal (HB-COV-902, label otel_evidence=unauthenticated_telemetry).
//     A record whose sender is known to be another account is not
//     attributed at all (correlate.otel_peer_mismatch).
//     An attributed record that matches an exclusion itself (it names an
//     excluded repository) is dropped; it excludes the account's session
//     only with that same proof, so a session whose excluded repository
//     only its telemetry reports stays monitored until a tool call of it
//     is seen on both surfaces.
//   - The secret-flow skeleton keeps host names except labels shaped like
//     an encoding; a credential that is itself a plain lower-case word used
//     as a host label is kept.
//   - Hold, idle and summary timers run on the arrival time of records
//     (wall clock); the token bucket runs on the arrival time in daemon and
//     hook modes and on record time in detect and scan modes (replays).
//   - Coverage reads "blind" for an agent process that has produced no hook
//     or transcript record since it started, after BlindAfter; an agent
//     that sits idle at its prompt for a minute after start is therefore
//     reported blind until its first record.
//   - What a session keeps is bounded whatever its records say (bounds.go):
//     identity and tool fields are clipped at the sizes the hook writes
//     before anything stores them (ingest.fields_clipped; the record keeps
//     its command and content for the rules), and the context ring keeps
//     copies without content in which a field longer than the policy's
//     MaxField (16 KiB at most) is left out; past 32 MiB for all sessions
//     a copy is a skeleton (context.ring_skeletons). The records waiting
//     for a hook twin hold at most 32 MiB together, content included, and
//     so do the telemetry records waiting for an account; past it the
//     oldest waits no longer and is processed at once
//     (correlate.held_overflow), as past maxHeld records.
//   - Sessions live in memory: after a daemon restart a session's next
//     record starts it again (a second synthesized session.start, a fresh
//     summary series with the same session id; the state database folds
//     summaries by session).
//   - Live sessions are kept per account (host and OS user;
//     rules.AccountKey): an account holds at most maxSessionsPerAccount
//     (1,024) and ends its own least recently used one past that
//     (engine.sessions_evicted.account); when all of them together reach
//     maxSessions (4,096), the account that holds the most ends its
//     least recently used one (engine.sessions_evicted.full). Records that
//     name no account (telemetry no session claimed) count as one account.
//     An evicted session gets its final summary (end_reason=evicted). The
//     rules engine keeps its per-session state (flags, written paths,
//     secret fingerprints) the same way within its 2,000 sessions (500 per
//     account; rules.sessions_evicted, rules.sessions_evicted_account), so
//     opening sessions by the thousand cannot end, or make the rules
//     forget, the session of an account that holds fewer.
//   - Without Options.Hooked, hooks count as expected for an agent and
//     account once they have delivered before; Hooked is what makes a
//     never-delivering managed hook visible.
package engine
