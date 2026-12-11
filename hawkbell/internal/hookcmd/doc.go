// Package hookcmd is `hawkbell hook`, the entrypoint AI coding agents run on
// every hooked event (tool call, prompt, session start and end). It sits in
// the path of every tool call of every developer, so its first duty is to
// never break the agent, its second to be fast, and only its third to see
// and gate.
//
// # Contract
//
//   - Run returns 0 in every case: on success, on every crash, hang or
//     timeout of the worker that does the work, and for a guard block on
//     every agent including Codex (whose block is sent as JSON, see below).
//     Decisions are expressed only in the agent's JSON reply. Exit 2 means
//     "block" to every supported agent and is also what the Go runtime
//     exits with on a fatal error, so no code path uses it. Not covered: a
//     signal from outside killing the supervisor itself (the agent's own
//     hook timeout, the OOM killer, SIGPIPE when the agent has already
//     closed the reply pipe); the supervisor's own code is kept small for
//     that reason (no recursion, no shared maps, every goroutine recovers).
//   - The hook never writes to stderr: agents show it to the user or the
//     model, and Codex and Gemini read stderr as the block reason.
//   - stdin is read with a cap (limits.max_hook_input_bytes, at most
//     hookio.MaxInput) and a time bound (half the hard deadline). A payload
//     that cannot be decoded (empty, malformed, over the cap, nested deeper
//     than 64 levels, from an unknown agent, or cut short because the agent
//     had not closed stdin in time) produces an event.TypePayloadAnomaly
//     activity record instead of nothing, with the size and SHA-256 of
//     every byte the agent sent (bytes drained past the cap are counted and
//     hashed, not only the kept prefix); hookio's salvage events for
//     oversized and over-nested payloads are kept as well.
//   - Payloads are decoded into maps by hookio, never into structs, and no
//     path from a payload is ever opened, with one exception that exists
//     only while privacy.exclude names paths or repositories: the session's
//     directories are then resolved through symbolic links, and with
//     repositories configured the .git entry above them and that
//     repository's config are read (see Privacy exclusions). Nothing read
//     there is put on a record.
//   - Every record carries Host (platform.HostInfo), User (the OS identity
//     of the hook process, never a payload field), Integrity ("root" only
//     when the hook runs as root, else "user"), Process (the caller chain
//     captured at invocation: the caller's pid, parent pid, start time, exe
//     and up to eight ancestor names; the hook is a child of the agent, so
//     this is the exact process-identity join key for EDR data), and a
//     deterministic ID and Dedupe (below).
//
// # Record identity
//
//	natural = "tool:" + tool use id, else "p:" + hex(HMAC-SHA-256(per-user secret, raw payload)[:16])
//	Dedupe  = event.DedupeKey(host.id, agent.id, session.id, natural, type)
//	ID      = event.StableID(ts, host.id, agent.id, session.id, natural, type)
//
// A transcript record of the same tool call reproduces Dedupe from the tool
// use id. The payload digest is keyed with a secret kept in the user's
// spool state, because Dedupe ships at every privacy tier and an unkeyed
// digest of a prompt payload would let a reader of the log store confirm
// guessed prompts; it still collapses duplicate registrations (managed and
// user settings both running hawkbell for one event). Without the secret
// there is no payload key and the id is unique per record.
//
// # Supervisor and worker
//
// An in-process recover() cannot keep the first promise: a panic in another
// goroutine, a stack overflow, concurrent map writes and a deadlock all end
// a Go program with status 2. So Run is a supervisor. It checks the kill
// switch, reads the config and stdin, and re-executes its own binary as a
// worker (`hawkbell hook --worker --framed ...`, stdin piped, stdout piped,
// stderr on the null device) under a hard deadline: guard.deadline in
// guard mode (floor MinGuardDeadline, cap 10 s), ObserveDeadline (2 s)
// otherwise. The worker writes its reply, then a fixed end marker, in one
// write before it appends any record; the marker makes the decision final,
// an empty one ("proceed") included, whatever becomes of the worker
// afterwards. So a full disk or an unsafe spool directory cost the records
// (and the health record too), never the answer: a guard that decided
// "proceed" does not turn into a prompt, and a deny is forwarded even when
// the worker is then killed at the deadline. Once its records are written
// and its session state saved, the worker writes a second marker
// (recordsEnd), so the supervisor knows a worker killed after it lost
// nothing. Without
// the marker the supervisor forwards exactly one
// complete JSON object of at most MaxReply bytes, or an empty reply after
// a clean exit; in every other case (worker missing, killed, crashed, hung,
// partial or oversized output, a guard decision the worker could not
// render, which it answers without a marker) it answers with the dialect's
// allow-shaped reply (empty stdout) in observe mode or the dialect's "ask"
// in guard mode, and exits 0.
//
// The deadline is for the answer. Everything a hook does once its answer
// is final shares one further wait of 250 ms (postReplyWait), because
// any process of the user can hold the spool's lock (a stopped hook, or a
// model told to run `flock .../spool/.lock sleep inf`):
//
//   - A worker that has written its end marker gets that long, counted
//     from the marker, to save a session state it could not save before
//     the answer (see Modes), append its records, prune and exit, and is
//     then killed. It does not keep the rest of the deadline, so a held
//     lock costs a call a quarter of a second, not the two seconds of the
//     observe deadline; and it is not cut off at a deadline that falls
//     inside those 250 ms, so a guard answer given just in time still gets
//     its record written (with a 150 ms deadline and many hooks at once
//     that was most of the answered calls). Its records wait for the
//     spool's lock until 50 ms before it would be killed and are then
//     written without it (spool.Writer.AppendBy: one O_APPEND write each,
//     unnumbered, into <stream>-unlocked-<date>.ndjson, which the daemon
//     reads like the other spool files and merges back by record time),
//     so a held lock costs the records their sequence numbers, not the
//     records.
//   - The supervisor touches the spool only after its reply is written.
//     Its health.error records (Reason* constants) are appended then, in
//     what is left of the wait: all of it when the worker never answered.
//     They wait for the spool's lock until 50 ms before the wait ends
//     (healthLockMargin) and are then written without it
//     (spool.Writer.AppendBy: one O_APPEND write, unnumbered, into
//     health-unlocked-<date>.ndjson, which the daemon reads like the other
//     spool files). A worker that answered and was killed before its
//     second marker (a starved machine, a file system that does not
//     answer) has used the whole wait and its records, or its session
//     state, are lost; its health record (hook_worker_timeout) is the only
//     count of that, so it is still written, without waiting for the lock.
//     A worker killed after its second marker lost nothing and is not
//     counted. The supervisor waits
//     for a health record being written without the lock at most
//     lateHealthWait (250 ms) past the end of the wait, or past the moment
//     it found the wait spent.
//   - A worker that evaluates rules (guard, in-hook detection) appends
//     after its answer, so one that is killed at the deadline or dies
//     before the answer has recorded nothing, and the calls that are slow
//     to judge would be the ones missing from the spool. For those the
//     supervisor, once it has answered, starts the worker a second time
//     with --record-only, side by side with its health append and inside
//     the same wait. That worker loads no rule and decides nothing: it
//     parses, applies privacy.exclude and appends, like observe mode
//     (without the spool's lock too, 50 ms before the wait ends). Its
//     records carry hook_recovered=1 and the configured hook_mode, and no
//     guard_reply, guard_rule or decision: what the agent was told is the
//     supervisor's answer, and the health record beside it says why. A
//     payload that crashes the parser crashes this worker too; that costs
//     the wait and leaves the health record only. Observe mode starts no
//     second worker: its worker appends right after parsing, and a second
//     attempt would meet whatever stopped the first.
//
// So a hook ends at the latest 250 ms after its answer, and its answer
// comes at the deadline at the latest (plus up to 250 ms for a killed
// worker that does not die at once). A health record still being written
// without the spool's lock, which only a starved machine or a file system
// that does not answer makes slow, can keep it up to 250 ms longer. The
// worker's own appends are bounded by stdinGrace past the deadline when it
// runs without a supervisor.
//
// The supervisor re-executes only itself (/proc/self/exe on Linux,
// os.Executable elsewhere) with os.StartProcess; nothing found on disk or in
// the payload is executed. Its failure path does not run the dialect parser
// that may have crashed the worker: it reads the event name with a
// non-recursive top-level scan.
//
// # Modes
//
//   - Observe (guard.mode off, sources.hooks.detect_in_hook off; the
//     default): no rules are loaded. Parse, stamp, append, exit. The reply
//     is empty.
//
//   - Guard (guard.mode advisory): the guard subset of the rules
//     (rules.Set.GuardSubset of embedded + installed bundle + rules.dirs,
//     minus rules.disable) is evaluated with session state carried through
//     the spool's state files (ImportSession, Eval, ExportSession). The
//     strongest response is the answer, capped by guard.max_response. An
//     evaluation that times out, rule content that cannot be loaded, a
//     payload too large or too deep to inspect, and a payload that did not
//     parse after the agent failed to close stdin in time answer "ask" on
//     an event the agent gates. Findings are not spooled in this mode (the
//     daemon re-detects from the activity); the activity records what the
//     agent was told (labels guard_reply, guard_rule; Outcome.Decision with
//     DecisionSource "hawkbell" when the reply carried the decision).
//
//     Hooks of parallel tool calls in one session run at the same time, so
//     session state is saved optimistically: under a lock file in the
//     state directory, and only when the state is still what this hook
//     loaded; otherwise the events are evaluated again on the newer state
//     (at most four rounds, the last holding the lock from load to save).
//     A flag one hook sets is never overwritten by a parallel hook's stale
//     copy. Before the answer a state is saved only under the lock. When
//     the lock cannot be had in time (another hook holds it longer, on a
//     loaded machine), or a newer state leaves no time or round to
//     evaluate again, the answer stands and the save moves to after it:
//     the events are evaluated again on the newest state, holding the lock
//     from load to save, in the time the hook has after its answer, before
//     its records (worker.go, finishState). So neither this hook's change
//     nor a parallel one's is dropped. A save under the lock does not wait
//     for the spool's lock (a prune scan takes the state lock before it
//     looks at state files), so appends of other hooks do not stretch how
//     long the lock is held. Only when the lock cannot be had in
//     that time either (a process that is not a hook of the session holds
//     it, or the machine is starved) is the state saved without it, and a
//     parallel save made the same way can then overwrite it; the records
//     carry hook_state=unlocked (hook_state=conflict when even that found a
//     newer state every time and this hook's state was not saved,
//     hook_state=rejected for a state file the engine refused).
//
//   - In-hook detection (sources.hooks.detect_in_hook, for daemonless,
//     container and CI use): the full rule set is evaluated and its findings
//     at or above rules.min_class (and, for findings and alerts,
//     privacy.Policy.ContextFor records when privacy.context_events > 0;
//     the same floor and context rule as the daemon) are appended to the
//     spool after privacy.Policy.Emit, without local content, with
//     integrity "user". A daemon reading the spool refuses
//     them (only activity is accepted from a user spool); they are for
//     consumers of a daemonless spool. Combined with guard, the full set
//     also answers the agent.
//
// Novelty blocks are inert in the hook: a one-shot process has no baseline,
// so every sighting would look like a first one. Detection.Enforced is set
// only on a finding whose rule produced the decision and only when the
// rendered reply actually carries that decision.
//
// # What "ask" and "block" mean per agent (honestly)
//
//	agent        deny/block                     ask                               guard timeout or crash
//	claude-code  permissionDecision deny        permissionDecision ask (prompts)  ask (prompts)
//	  a skill's  permissionDecision deny        permissionDecision ask; REFUSED   ask; REFUSED
//	  command
//	codex        JSON deny (see below)          systemMessage warning; PROCEEDS   warning; PROCEEDS
//	copilot-cli  permissionDecision deny        permissionDecision ask            ask
//	gemini-cli   decision deny                  systemMessage warning; PROCEEDS   warning; PROCEEDS
//	  with guard.gemini_confirm, a tool call:   decision ask (its own dialog)     warning; PROCEEDS
//	cursor       permission deny                permission ask                    ask
//
// So on Codex, and on Gemini as configured by default, a guard "ask"
// (including the answer to a timeout or a crashed worker) is a
// non-blocking warning and the action goes ahead; guard mode there blocks
// only on rules with response block and guard.max_response block. On
// events an agent does not gate, every decision is a no-op. Guard is
// advisory: agents also fail open on their own hook timeouts.
//
// The Gemini row describes what hawkbell sends by default, not all the
// agent can do: Gemini CLI has a confirmation of its own for a tool call,
// and hookio renders it when a decision asks for it
// (hookio.Decision.Confirm). guard.gemini_confirm (off by default) makes
// the worker ask for it, for a rule's "ask" and for a rule's "block" that
// guard.max_response turned into an "ask", on BeforeTool. It is opt-in
// because the dialog holds the call until somebody answers: a
// non-interactive Gemini session (gemini -p, a CI job) then waits for
// ever. For the same reason it is never asked for when the "ask" only
// stands in for a verdict: the supervisor's answer for a worker that was
// killed or crashed, rules that could not be loaded, a payload that could
// not be inspected, and an evaluation that ran out of time all stay
// warnings. A prompt (BeforeAgent) has no such dialog and gets the
// warning too. The decision "ask" is not in Gemini CLI's hook reference;
// it was seen to work in Gemini CLI 0.71.1 (package hookio).
//
// A skill's command (Claude Code's PreSkillShellCommand, 2.1.332 and
// later) is a shell command in the text of a skill or slash command, run
// while the text loads and outside the tool loop. Claude Code cannot prompt
// at that point, so it refuses the command on "ask" as it does on "deny":
// an ask rule, a guard timeout and a crashed worker all stop the command
// there. No allow is ever sent for it. The event is registered only for a
// Claude Code release that knows it (hookio.EventsFor); when the hook is
// called with it and the payload cannot be read, the name alone is enough
// for the "ask".
//
// Codex blocks: hookio renders a Codex block as the JSON form Codex accepts
// on exit 0 (PreToolUse: hookSpecificOutput.permissionDecision "deny" with
// a reason; UserPromptSubmit: decision "block" with a reason;
// PermissionRequest: hookSpecificOutput.decision.behavior "deny"),
// verified against openai/codex main (codex-rs/hooks/src/events/
// pre_tool_use.rs, user_prompt_submit.rs, permission_request.rs,
// engine/output_parser.rs, schema.rs) on 2026-11-12, and this package
// forwards it unchanged like every other dialect's reply. A dialect reply
// on a non-zero exit (hookio's panic fallback) is never forwarded; the
// supervisor answers instead. Codex CLI 0.172.0 accepts the JSON form: in
// a session of that release (2026-11-28) a guard block on PreToolUse kept
// the command from running and the model was told "Command blocked by
// PreToolUse hook". UNVERIFIED: which Codex release first accepted the JSON
// form; a Codex too old to parse it would fail open on a hawkbell block.
//
// # Privacy exclusions
//
// privacy.exclude drops a record before anything is written: nothing in the
// spool, nothing for the daemon to see. Accounts (users) are matched on the
// identity of the hook process. Paths and repositories are matched on where
// the session works, and the worker adds to privacy.Policy.Excluded what
// only a process on the machine can know:
//
//   - The directories of a record are its working directory and the
//     directory the session started in (CLAUDE_PROJECT_DIR,
//     GEMINI_PROJECT_DIR, CURSOR_PROJECT_DIR; for Cursor also the payload's
//     workspace_roots, at most eight). Each is matched under the name the
//     payload gives and under the name it has once symbolic links are
//     resolved, and a path pattern is also matched under the name its
//     leading directory resolves to (a "~/personal" that is a link to
//     another disk; "~" also as the home the OS reports).
//   - privacy.exclude.repos: no hook payload names a remote, so the
//     repository is found from the directory (package gitremote): the
//     nearest .git above it, a worktree's or submodule's "gitdir:" file
//     followed, and the URLs of the remote named origin (of every remote
//     when none is) read from that repository's config. No git is run.
//     Only a .git and a config owned by the account are used. Not read:
//     include files, url.*.insteadOf rewrites, the global and system
//     config, and the GIT_DIR and GIT_CONFIG environment of the agent.
//   - An excluded session stays excluded. Once one record of a session is
//     excluded for its path or repository, every later record of that
//     session is dropped too: after a cd out of the tree, for payloads
//     that name no directory, and for payloads that could not be parsed
//     but still name the session. The hook is a new process on every call,
//     so it keeps a note per excluded session in the account's spool
//     state: a file whose name is a hash of agent and session id and whose
//     content is the time it was written. It is written after the reply,
//     refreshed at most hourly while records keep coming, and deleted with
//     the other session state retention.spool after its last write. No
//     note is written for an account exclusion, and none is read or
//     written while no path or repository is excluded. While any path or
//     repository exclusion is configured, a note keeps its session
//     excluded even when the exclusion that wrote it has since been
//     removed (exclude.go dropExcluded): it errs on the private side.
//   - An excluded record gets no guard decision, in a session that is
//     noted as excluded as well: the reply is empty and the agent proceeds.
//     Exclusion is a decision not to look, so a session that began in an
//     excluded project is not gated after it leaves the project either.
//   - The lookups run before the reply and have no time bound of their
//     own. A session directory on a file system that does not answer costs
//     the worker its deadline; the supervisor then answers as for any hung
//     worker and notes the timeout, and the call itself is not recorded.
//
// What this does not cover: a session that starts outside an excluded tree
// and reads or writes a file inside it by path is not excluded (only the
// session's directories are examined, never tool targets). Two hooks of one
// session that run at the same moment decide independently, so a record
// from outside the tree can be written while the first record from inside
// is still being handled. The note is a file of the account: code running
// as that user can delete it (the session's records from outside the tree
// are then written again) or create one for a session id it knows, which
// hides that session's later hook records from the spool; the same user
// can already stop the hook from running. A payload without a session id
// is judged on its own directories only. The Windows ownership check of
// .git (owner SID, with the Administrators and SYSTEM SIDs accepted) is
// read from the code and has not been run on Windows.
//
// # Configuration
//
// A config file that cannot be read or parsed means the built-in defaults
// (observe mode); the records carry hook_config=invalid. A file that
// parses but fails config validation is kept: one bad value, often a
// daemon-only setting the hook never reads, must not drop guard mode,
// rules.dirs, rules.disable, privacy exclusions or sources.hooks.enabled:
// false. Of the values the hook reads, only invalid ones are replaced, in
// the direction that does not weaken the sensor: an unknown privacy
// profile becomes minimal, an unknown non-empty guard.mode becomes
// advisory, guard.max_response, rules.min_class and output.max_line_bytes
// take their defaults. The records still carry hook_config=invalid. A
// suppression's bare-date expiry runs through the end of that day (UTC),
// as in the daemon.
//
// # Kill switch
//
// platform.Disabled (<system config dir>/disabled) or a "disabled" file
// next to the config file the hook was pointed at makes `hawkbell hook` exit 0
// at once with an empty reply, before reading anything. A per-user location
// is deliberately not honoured: it would let the monitored user switch off
// a managed hook. sources.hooks.enabled: false has the same effect. Either
// way the hook also stops deleting expired spool files (see below).
//
// # Spool records and their consumers
//
// Activity records (and payload anomalies) are appended with their local
// content, as the spool contract requires, for the daemon to re-detect.
// Health records from the supervisor and findings from in-hook detection
// are also appended, but the daemon's spool reader accepts only activity
// from a user-writable spool and counts the rest as forged_kind. It reads
// every line it accepts as source hook, and counts a line that states
// another source as forged_source (spool reader.go). The health records
// and findings are meant for daemonless consumers (Fluent Bit on the
// spool, `hawkbell ci`).
// A daemonless shipper must not ship activity-*.ndjson from the spool: those
// lines are pre-redaction and carry local content.
//
// The worker deletes what no daemon deletes: the account's own files whose
// last write is older than retention.spool (default 72 h), after the reply,
// once its records are appended (or, when every event was excluded, in
// place of appending). Which directories (spool.Locate):
//
//   - With $HAWKBELL_SPOOL set: only that directory, record files, session
//     state and temporary files; only session state and temporary files
//     when it names the system spool. The home is not touched.
//   - With the system spool in use: its session state and temporary files,
//     never its record files (the daemon deletes those once it has read
//     them, and the hook does not delete records the daemon may not have
//     read); and record files, session state and temporary files in the
//     fallback spool in the home, which the hook used while the system
//     spool was unreachable or not installed.
//   - With the fallback spool in use: its record files, session state and
//     temporary files.
//
// A directory is scanned at most once an hour across all hook processes,
// more often when retention.spool is shorter or the previous scan stopped
// at its cap of 1,000 deletions (spool.MaybePrune). A scan holds the
// spool's lock and, while it looks at state files, the session-state lock
// too (without waiting; when another process holds it the state files are
// left for a later scan). A session's state is saved under the state lock
// (spool.SaveStateHeld), so a scan does not delete state saved while it
// runs. A save that could not get the state lock in time
// (hook_state=unlocked) uses spool.SaveState, which waits for the spool's
// lock at most 100 ms and then saves without it; a scan running at that
// moment can still delete what it saved (the session then starts from
// empty state). Nothing is pruned
// while the hook is switched off (kill switch, sources.hooks.enabled:
// false; the hook then exits before it looks at a spool), or for an
// account whose agents run no hook: their spools keep what they hold until
// a hook runs again.
//
// # Known gaps
//
//   - Copilot's camelCase payloads carry no event name; when the worker
//     fails, the supervisor can render a guard "ask" only if the name came
//     from --event or HAWKBELL_HOOK_EVENT (Copilot treats its own hook
//     timeouts as allow, so this matches the agent's behaviour).
//   - Session state of a hook lives in the user's spool: code running as
//     that user can clear its own flags (see the rules package), or hold
//     the state lock so saves run unlocked (labelled, see Modes); a guard
//     call then costs up to 100 ms more before its answer and 100 ms more
//     after it, the bounded waits for that lock.
//   - An agent that never closes stdin costs one stdin wait (half the hard
//     deadline) per call. A complete JSON payload is judged normally; in
//     guard mode a prefix that does not parse is answered "ask" on a gated
//     event, provided the event name is in the prefix (or comes from
//     --event or HAWKBELL_HOOK_EVENT; the installer writes only --agent). A
//     prefix cut before the event name gets no answer, because the reply's
//     shape depends on the event.
//   - On Windows the worker is not tied to its supervisor by a job object;
//     its own watchdog ends it at most one second after the hard deadline.
//   - While another process holds the spool's lock, every call waits
//     200 ms after its answer, then writes its records without the lock,
//     unnumbered, into the unlocked files. The records are kept; only
//     their per-stream sequence numbers are missing. The daemon merges
//     them back by record time within one poll; a record of a call read
//     in an earlier poll than a call that came before it is still handed
//     to the rules in read order.
//   - On a loaded machine a worker can need more than the 250 ms after its
//     answer to save a deferred session state and write its records (a
//     starved process waits for a CPU). It is then killed, what it had not
//     written is lost, and the call is counted as hook_worker_timeout. The
//     count is exact: a worker killed after it wrote everything (its
//     second marker) is not counted. A health record that is itself not
//     written within lateHealthWait (250 ms) past the wait is lost with the
//     hook process; see LATENCY.md for how often that was measured.
//   - Codex runs no hook for text typed into a running process
//     (write_stdin) and none for the code-mode "exec" wrapper itself; its
//     hooks fire for the calls the wrapper's script makes. So guard cannot
//     stop typed text on Codex, and no hook record shows it. With direct
//     tools the daemon learns of it from the session's rollout file, after
//     the fact; in code mode nothing records it (package transcript).
//
// Measured latency is in LATENCY.md next to this file.
package hookcmd
