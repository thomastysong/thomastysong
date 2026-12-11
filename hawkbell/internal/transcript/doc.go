// Package transcript reads AI agent session logs incrementally and turns
// their records into normalized events.
//
// It is the second collection surface next to hooks: it works when hooks are
// missing, disabled or bypassed, and it lets the engine cross-check what an
// agent reported through a hook against what it wrote to disk.
//
// # Formats
//
//	claude-jsonl    Claude Code   <config>/projects/<slug>/<session>.jsonl and
//	                              <session>/subagents/agent-<id>.jsonl
//	codex-rollout   Codex CLI     $CODEX_HOME/sessions/YYYY/MM/DD/rollout-*.jsonl,
//	                              archived_sessions/, and .jsonl.zst archives
//	copilot-events  Copilot CLI   $COPILOT_HOME/session-state/<id>/events.jsonl
//	gemini-chats    Gemini CLI    <home>/tmp/<project>/chats/session-*.jsonl,
//	                              chats/<parent>/<id>.jsonl (subagents) and the
//	                              legacy single-document session-*.json
//
// Cursor keeps its history in SQLite (state.vscdb), not in a line log, and is
// out of scope for this package.
//
// # Trust model
//
// Session logs are written by the agent and live in a directory the user
// (and anything running as the user, including the agent's own shell tool)
// can rewrite. Every byte is treated as hostile:
//
//   - files are opened without following symlinks beneath the root's base
//     (the fixed prefix of its glob, or Root.Base), by walking the path with
//     openat, and must be regular files; a FIFO or device planted at a log
//     path can neither block nor feed the reader;
//   - when a root names its user's id, a file owned by anyone else is
//     refused, judged on the open descriptor; on Windows a file owned by
//     the Administrators group or SYSTEM, the default owners of what an
//     elevated process creates, counts as the user's (fs_windows.go
//     ownerOK; read from the code, not run on Windows);
//   - only complete, LF-terminated lines are parsed; a line longer than
//     MaxLine is skipped without being buffered;
//   - each line is decoded once with bounded bookkeeping, a parser never
//     panics, and unknown record types are counted, not guessed at: per
//     file in its checkpoint, per format in Tailer.TakeStats, and each
//     type is named once in an unknown_record Problem the first time a
//     Tailer meets it, so a new release of an agent is visible long before
//     more than half of a file is unknown (the schema_drift Problem);
//   - truncation, replacement, in-place rewriting and deletion of a log that
//     was being followed are reported as Problems, because an agent erasing
//     its own tracks is itself a signal.
//
// # Delivery
//
// Poll returns the events of every newly completed line and advances the
// checkpoints. By default the checkpoint store is written at the end of
// each Poll, which is at-most-once if the caller dies before handing the
// events on. With TailerOptions.DeferCommit the store is written only by
// Commit, giving at-least-once: after a crash the same lines are read again
// and produce the same event ids, because the ids of records without a log
// id are keyed with a line key that is kept as long as the checkpoints (see
// What the events carry). Events of one file are in file order; across
// files they are not merged by time.
//
// The checkpoint store keeps, per file, the offset, the file identity, a
// fingerprint of the bytes before the offset and the parser state needed to
// continue (session identity, pending call names and classes, seen ids). It
// never holds prompts, tool inputs or tool outputs, so a tool result that
// arrives after a restart is paired with its call's name and class but not
// with its input or target. The fingerprint (8 bytes of SHA-256 over the
// 256 bytes before the offset) and a pending call's input hash are unkeyed:
// they must match across runs, they never leave the store (written 0600 in
// a 0700 directory), and whoever can read the store can read the log. The
// line key is not in the store: it is in its own file beside it
// (StateFile + KeyFileSuffix, 0600), unless the caller passes
// TailerOptions.IdentityKey.
//
// # What the events carry
//
// Events have Source "transcript" and Fidelity "observed", the record's own
// timestamp, Session.Transcript, and Tool.UseID (the agent's tool-call id) so
// the engine can pair them with hook events. Raw prompts, tool inputs and
// tool outputs are placed only in Event.Content, which is never serialized.
// Tool output is described by Tool.OutputLen only: no digest of it is made
// here (an unkeyed one is recovered with a dictionary for short outputs);
// the privacy stage derives the keyed output_sha256 from Content.ToolOutput
// when a tenant key is configured. Target fields are copied from the tool
// input as written (URL userinfo is dropped); secret redaction and
// privacy-tier stripping are the redaction stage's job. Outcome.Error is a
// closed-vocabulary code, never tool text.
//
// Codex records a tool call twice over: the model's call and its result
// (function_call, custom_tool_call and their outputs), and a turn item
// when the work is done (item_completed: CommandExecution, FileChange,
// McpToolCall). With direct tools both carry the model's call id and the
// call records are the event; the item only adds the exit code and
// duration. In code mode, which Codex 0.172.0 uses for every bundled model
// but one, the model's only call is the "exec" wrapper (JavaScript), and
// what the script ran exists only as turn items under ids of their own,
// which are also the ids Codex gives its hooks. Those items become the
// tool.pre and tool.post of the command, patch or MCP call, emitted
// together when the item completes; a FileChange is rebuilt into the
// apply_patch envelope that makes it. Two labels (package toolmap) mark
// records the engine must read differently: no_hook "true" on the wrapper
// and on write_stdin, for which Codex runs no hook, and command_via
// "stdin" on a write_stdin record, whose target.command is the text typed
// into a process that was already running. A line typed over several
// write_stdin calls to the same process (session_id) is joined: the call
// that ends it carries the whole line, and every call carries at least the
// text it typed. The unfinished part is held in memory only (up to 64 KiB
// for each of 16 processes), so a restart between the calls loses the join.
// In code mode a write_stdin call is not recorded at all (it is a line of
// the wrapper's JavaScript), so text typed into a running process is
// invisible there.
//
// Event ids are UUIDv7-shaped: the record timestamp, then a digest of what
// identifies the event, never of its content (the id is serialized, and a
// digest of a line that holds a prompt would let a reader confirm guesses
// about it). A record is identified by the log's own record id (Claude Code
// uuid, Copilot event id, Gemini message id), which is the same whenever
// and wherever a log is read, or, in a format without one (Codex) and for
// records that carry none, by an HMAC of the line under the line key
// (keyfile.go): a key derived from TailerOptions.IdentityKey, else one the
// Tailer keeps beside its checkpoint store and creates on first use. A line
// is read again only because a stored checkpoint says so (a crash between
// Poll and Commit, a replacement, a move, a cancelled Codex archive pass),
// and the key lives as long as the checkpoints, so the repeated events carry
// the same ids in the same or a restarted process. ReadFile, a Tailer
// without a StateFile, and a Tailer whose key file cannot be used (reported
// as an unreadable Problem, never replaced) key with a random key drawn
// once per process: their line-digest ids hold for that process only.
// Whoever holds the key can test guesses about a line against its id, so
// the key file is written 0600 and never leaves the host.
// An event is the record, its type and its tool-call id. The engine derives
// the identity of tool and prompt activity (Dedupe) from tool-call ids and
// keyed prompt digests, and of a record with neither (a Codex turn end or
// settings change, say) from this id.
//
// # Unsupported
//
//   - Incremental tailing of compressed (.zst) rollouts: they are archives
//     and are read once, from the start. An archive counts against
//     MaxPollBytes by what it expands to, so a large one is read over
//     several polls, one archive at a time. One that expands to more than
//     512 MiB is read up to there and then given up (ProblemArchiveAbandoned).
//     Archives take turns by account, so one account's archives cannot keep
//     another's unread. An archive that changes while it is read stops its
//     run and gives up its turn; it is read again from the start once it has
//     held still for a poll. One that changes 4 times before it is read to
//     the end is given up (ProblemArchiveAbandoned): what was read stands and
//     the rest is not read until another file takes its place.
//   - Claude Code tool outputs spilled to <session>/tool-results/ are not
//     followed; the transcript line holds the truncated text.
//   - Gemini CLI's logs.json prompt history is not read.
//   - Gemini CLI logs text of its own as user messages: the session context
//     it opens a session with and what hooks add to a turn. A user message
//     part that starts with <session_context> or <hook_context> is taken
//     for that and is not a prompt, so a prompt a person starts with one of
//     these tags is not reported from the log (the BeforeAgent hook still
//     reports it).
//   - subagent.stop is not emitted for Claude Code, Codex or Gemini CLI: their
//     logs record the parent's tool result, not a distinct stop record.
//   - On platforms other than Linux, macOS, the BSDs and Windows there is no
//     file identity and no ownership check; symlinks are still refused.
//   - On Windows a file moved to another path is not recognized as the same
//     file (its identity is only known once opened), so a move reads as a
//     new file; ids stay stable, so the repeats are deduplicable.
package transcript
