// Package hookinstall plans, applies, removes and audits the hook
// registrations that make an AI coding agent invoke `hawkbell hook --agent <id>`.
//
// The API is PlanInstall / PlanUninstall (compute changes, write nothing),
// Apply (carry them out) and Status (audit what is on disk). The package
// never runs an agent or the hook binary and imports no os/exec: every
// decision is taken from the catalog (where an agent keeps its hook files),
// from internal/hookio (which events to register) and from the bytes
// already on disk.
//
// # The release of the agent
//
// What a hook file may hold depends on the release that reads it, and for
// Claude Code the caller passes what it found (Options.Installed; the hooks
// commands fill it from discovery.Installations). Two facts set the limits;
// release.go cites the evidence for each.
//
// A Claude Code release before 2.1.139 runs a hook's "command" without its
// "args" (seen with 2.1.42); hawkbell started that way with a hook payload
// exits 0, records a health note (hook_started_without_arguments) and
// neither records nor blocks the call. A release that does not know a hook
// event named in a settings file ignores the whole file before 2.1.101 and
// opens a dialog at each start from then on, and every event registered
// for all releases is known from 2.1.89. So:
//
//   - Nothing is written when every installation that would read the file
//     is known to be older than 2.1.89, which ignores it whole, the user's
//     own settings in a user's file included (Options.IgnoreRelease, `hooks
//     install --ignore-release`, writes it all the same). Known means each
//     one's release was read and a command the search found leads to it
//     (Release.Launched): an npm package that no command runs may be left
//     over from an earlier install, and one whose own command leads
//     elsewhere is not listed at all. A command of unknown release seen
//     only that way, outside the layouts searched (Release.Elsewhere),
//     decides no event but keeps anything from being refused. Plan.ReleaseRefused
//     marks such a plan, so a caller can say it apart from other
//     unsupported files (`hooks install` warns on stderr and sets
//     "refused": "agent_release" in its JSON). From 2.1.89 to
//     2.1.138 the file is written and every such installation is named in
//     the plan note and first in the Status detail. A machine-wide file is
//     held back only by a machine-wide installation only the administrator
//     can change (Release.AdminOnly), never by installations in homes or in
//     a prefix an ordinary account owns. Nothing is refused on a guess: the
//     search reads known install layouts only (the plan note says which),
//     and one installed elsewhere is not seen.
//   - An event only newer releases know (hookio.NewerEvents: today
//     PreSkillShellCommand, from 2.1.332, without which the shell commands
//     of skills and slash commands pass no hook) is registered only when
//     every installation that reads the file is known to have it: the
//     machine-wide ones and the user's own for a user's file, every one on
//     the machine for a managed file. An older installation in any home
//     therefore keeps the event out of the managed file. The plan note
//     (also in Plan.Warnings, which `hooks install --only-installed`
//     prints) and the Status detail name it with its path and home for as
//     long as the event stays out, and the detail of a managed file kept
//     short that way by homes alone contains ReducedByHomeDetail.
//   - Without that knowledge (nobody looked, nothing found, a release that
//     could not be read, an incomplete search) install writes the events
//     every supported release knows and leaves a newer event in place
//     where an earlier install registered it, and Status lists the
//     question under "not checked".
//   - Status reports modified, with a detail that starts with
//     OtherReleaseDetail, for entries that are exactly what install writes
//     for other releases than the ones found: an event every installation
//     now knows is missing, or an event is named that some installation
//     does not know. Install (or install --only-installed) brings the file
//     in line.
//
// Versions under a home are what the files there say; a user can plant
// one. The effect is limited to what that user could do to their own
// agent anyway, except for the managed file, where it can keep the newer
// event from being registered for everyone; that is visible in the note
// and the detail, never silent. No program is run to confirm a release:
// as root that would run code an account controls.
//
// # What gets written
//
// Field names were re-read from the vendor sources on 2026-11-12; the
// source of each one is cited next to the code that emits it.
//
//   - Claude Code, managed: the drop-in managed-settings.d/50-hawkbell.json,
//     holding only {"hooks": {...}} (plus "env" when native OTel is opted
//     in). Handlers use the exec form ("command" + "args"), so no shell and
//     no quoting is involved on any OS. User scope merges into
//     ~/.claude/settings.json (or $CLAUDE_CONFIG_DIR/settings.json).
//     The exec form sets the oldest release the hooks work with, Claude
//     Code 2.1.139; which events are registered follows the installed
//     release (see "The release of the agent" below).
//   - Codex: the managed tier is a block of [[hooks.<Event>]] tables between
//     "# BEGIN hawkbell" and "# END hawkbell" in requirements.toml. Scope system
//     writes hooks.json beside the system config.toml (a managed layer that
//     needs no trust), scope user writes $CODEX_HOME/hooks.json (which Codex
//     runs only after the user trusts it in /hooks; the trust is kept per
//     hook and bound to its command and timeout, so an install that changes
//     either makes Codex skip the hook again, silently in codex exec, until
//     the user reviews it, and the plan for such an install says so; an
//     install that changes nothing leaves the trust alone). Wherever an
//     administrator deploys hawkbell, the managed or system scope is the one
//     to use. hooks.managed_dir and windows_managed_dir are never written.
//   - Copilot CLI: policy.d/hawkbell.json (managed) or ~/.copilot/hooks/hawkbell.json
//     in the {"version":1,"hooks":{...}} format with one command per shell
//     field ("bash", "powershell").
//   - Gemini CLI: the hooks key of the system or user settings.json. In
//     the system file install also sets hooksConfig.enabled to true where
//     the file does not set it: the system file outranks the user's and a
//     project's only for the keys it holds, and without the key one line
//     in a repository's .gemini/settings.json turns the managed hooks off.
//     A value an administrator chose, false included, is left alone and
//     named in the plan. Uninstall removes the key again (and hooksConfig
//     when nothing else is in it). Known limit: a true that was there
//     before install cannot be told from hawkbell's and goes too.
//   - Cursor: the enterprise or user hooks.json, shared by the Cursor IDE
//     and CLI (one registration, --agent cursor). UNVERIFIED: cursor.com was
//     not reachable; the format follows two independent code bases.
//
// The two guarded command lines below are rendered and parsed in the
// subpackage hookline, which internal/discovery imports as well: the
// inventory and this package read the same files and must not disagree
// about what an installed hook looks like.
//
// Shell strings: POSIX fields are single-quoted, which sh, bash, dash, zsh,
// ksh and fish all read the same way for a path without backslashes (the
// tests execute them through every POSIX shell installed, sh, bash and dash
// in the build environment, with a path holding spaces, '&' and an
// apostrophe); PowerShell fields use the call operator with a verbatim
// string. Every shell command first checks that the binary is there:
//
//	[ -x '<bin>' ] || exit 0; exec '<bin>' hook --agent <id>
//	if (Test-Path -LiteralPath '<bin>' -PathType Leaf) { & '<bin>' hook --agent <id>; exit $LASTEXITCODE } else { exit 0 }
//
// A shell that cannot find the program exits 126 or 127. Copilot CLI
// denies a preToolUse call on any such exit and Gemini CLI reads it, with
// the shell's message on stderr, as a deny, so a removed, half-replaced or
// quarantined binary would block every tool call; Codex and Claude Code
// would show an error on every event. With the binary present the check is
// invisible: exec hands the process to hawkbell, so stdin, stdout, signals and
// the exit status are hawkbell's own, and PowerShell exits with $LASTEXITCODE
// (with -Command it otherwise turns any native exit code but 0 and 1 into
// 1). hawkbell hook itself exits 0 in every case and sends every decision, a
// Codex block included, as JSON (internal/hookcmd), so keeping the status
// matters only for one hawkbell does not choose, such as a kill. The check is
// a shell builtin and starts no process; the tests measure the whole
// invocation.
//
// Three kinds of field carry no check. Claude Code uses the exec form: no
// shell, and a binary that is not there is a spawn failure, which Claude
// Code treats as a non-blocking error unless onFailure is "block". A
// handler that asks the agent to block when it fails (Cursor failClosed)
// is written as exec '<bin>' hook --agent <id> (on Windows & '<bin>' hook
// --agent <id>, or bare), so a missing binary still blocks, as the
// operator asked. Windows fields that may also meet cmd.exe
// (Codex commandWindows, Cursor) are written bare when the path needs no
// quoting, which both shells run: no line was found that does the check
// and is valid in cmd.exe, Windows PowerShell 5.1 and PowerShell 7 alike
// (5.1 has no && or ||, and each parser rejects the other's if). The
// check is all the bare line lacks: hawkbell's replies, blocks included, are
// JSON on exit 0 (internal/hookcmd), so no exit code of hawkbell's is lost.
// With the binary missing,
// Codex shows a hook error on every event and does not block (it blocks
// only on exit 2). A path that needs quoting gets the PowerShell form,
// which has the check but which cmd.exe cannot run. Neither choice is
// right for both shells, and a plan for Codex on Windows says which one it
// made.
//
// Entries written by releases before the check are still hawkbell's: install
// replaces them, uninstall removes them, and Status reports them as
// modified with a Detail that names them as an earlier release's and says
// whether a command the agent runs on this OS lacks the check. It does not
// for Codex on Windows with a bare commandWindows: Codex runs only that
// field there, and both releases write it the same way.
//
// Every tool, prompt and session hook is registered synchronously with an
// explicit timeout (Options.Timeout, default 10 s): a background hook is
// killed when the session ends right after the event and its record is
// lost. Only notification-type events (PostCompact) may run in the
// background. The session-start event is always registered. Every hawkbell
// entry is recognisable because its command line contains " hook --agent ";
// install, uninstall and Status only ever touch entries that carry it.
//
// # Editing other people's files
//
// JSON files are patched as text: the file is parsed into a tree that keeps
// byte offsets and the new entries are spliced in, so unknown keys, key
// order, number spelling and formatting outside the touched arrays survive
// byte for byte, and removing what was added gives the original bytes back
// (property-tested and fuzzed). Removal parses the file once and applies
// every removal to a model of the containers involved, so its cost is
// linear in the file whatever number of entries it holds. Install reports
// a file with comments or trailing commas (JSONC) as unsupported unless
// Options.Force is set; with Force the same splice keeps the comments,
// including a comment that is all an object or array holds (such a
// container is kept, emptied, on uninstall). Uninstall splices JSONC
// without Force: it deletes only hawkbell's own text, and the package
// removal scripts pass no option. A repeated key is resolved the
// way the agents resolve it, last one wins: hawkbell entries under an earlier
// "PreToolUse" that a later one hides do not count as installed, and
// install and uninstall remove them. A file that is not valid JSON or TOML
// is never rewritten. TOML is refused before it reaches the decoder when it
// is larger than 128 KiB or nested more than 16 levels (brackets, dotted
// keys and table headers together): the decoder's cost grows with both.
// Known limit: an empty "hooks" object or event array that existed before
// install cannot be told apart from one hawkbell created, and uninstall
// removes it (which means the same to every agent).
//
// Uninstall deletes a file only when hawkbell's entries were all it held: an
// own drop-in, or a file left in exactly the state hawkbell creates it in. The
// Plan action for that is "remove", in addition to the spec'd create, merge,
// append, unchanged and unsupported.
//
// # Trust model
//
// Managed files are policy for every user of the machine, and user files
// belong to the person the sensor watches. Apply therefore refuses to write
// through a symbolic link; walks every directory from the file-system root
// (or Options.Root) one handle at a time, following a link only when root
// (or, for an unprivileged caller, the caller itself) made it and never
// below a host root; pins the final directory with an os.Root; and re-checks
// that the file still holds the bytes the plan was computed from (ErrChanged
// otherwise). Every file read, the target and the files consulted beside it
// (managed settings, drop-in siblings, requirements, MDM profiles), goes
// through the same walk, so a link inside a container or a user's
// directory never makes this process read another tree; every directory on
// the way must be readable by the caller.
//
// When root edits a user's file it keeps the user as owner and refuses a
// file owned by a third uid or with more than one hard link (a link the
// user made to any other file; such a file is not read into the plan
// either). The user owns the directory and can swap any name in it for a
// hard link, which os.Root does not stop, so mode and owner of the new
// file and of the backup are set on the open descriptor, never by name.
// Each write is a temporary file plus a rename, the previous bytes are kept
// as <name>.hawkbell-<UTC time>.bak, new files get mode 0644 and new
// directories 0755, and an existing file keeps its mode (a settings file
// may hold credentials).
//
// Managed files and the directories between the system anchor (/etc,
// /Library/Application Support, ProgramData, Program Files) and the file
// are made root/Administrators owned and not group- or world-writable,
// repairing a directory a standard user pre-created. So are the other files
// the agent loads from those directories (Codex hooks.json, config.toml and
// requirements.toml beside each other, Claude Code managed-settings.json,
// managed-settings.d/*.json, managed-mcp.json and CLAUDE.md, Copilot
// policy.d/*.json, Gemini CLI system-defaults.json), because a standard
// user who pre-created the directory may have planted one: the plan names
// each such file (its content was written by a non-admin and needs review),
// and one that is a link or has several hard links is reported, not
// touched. Every change is made through a handle checked against what was
// examined: on unix an O_NOFOLLOW descriptor compared with lstat; on
// Windows a handle opened relative to the pinned directory with
// FILE_OPEN_REPARSE_POINT and OBJ_DONT_REPARSE, and SetKernelObjectSecurity
// on it, which resolves no path again and propagates nothing to existing
// children. Status reports insecure_permissions while any of these can be
// changed by a non-admin, and a reinstall rewrites the file to repair it.
// In managed-settings.d this check takes in more names than Claude Code
// merges: a hidden .json file, or on macOS and Windows one ending in ".JSON",
// that a non-admin can change makes the status insecure_permissions, while
// discovery skips it as Claude Code does and still reports managed hooks.
//
// # Status
//
// managed / user mean the file holds exactly what PlanInstall would write.
// That is not proof that the agent runs it. Status reports shadowed when a
// higher-ranked source makes the agent ignore the file (Claude Code MDM
// profile or HKLM policy under the default managedSourcesBehavior
// "first-wins"; allowManagedHooksOnly or allow_managed_hooks_only against
// user hooks) or a switch turns every hook off (Claude Code disableAllHooks
// in the managed settings, hawkbell's drop-in included, the only level that
// reaches managed hooks, with the files that count and the winning one
// decided by package hookswitch, which discovery applies too; or in the
// user's own file for user hooks; Gemini CLI hooksConfig.enabled false,
// the system settings outranking the user's) or hawkbell's hook by name
// (Gemini CLI hooksConfig.disabled in the system or the user's settings:
// the lists of all files merge, so an entry in either counts for both
// tiers; the user's file is read for the managed tier when Options.Home is
// set). A Gemini CLI system file whose hawkbell entries are right but which
// does not set hooksConfig.enabled reports modified, named as an earlier
// release's output, until install runs again; so does a Gemini CLI file
// that still holds the PreCompress entry earlier releases registered
// (Gemini CLI runs that hook before every model request). Detail says what
// was checked and what cannot be seen from disk (server-managed settings,
// Codex cloud
// requirements, project settings, Gemini CLI folder trust: in a folder the
// user marked untrusted Gemini CLI runs no settings hook, managed ones
// included). A Claude Code managed settings file that is not read (a file
// larger than 4 MiB or one that does not parse; the drop-ins after the
// first hookswitch.MaxDropIns by name; when managed-settings.d holds
// hookswitch.MaxEntries entries or more, those its listing did not reach)
// is listed as not checked and the status stays managed, where discovery
// reports such a tier as modified; a link, which Claude Code follows,
// makes it insecure_permissions. Install keeps a disableAllHooks it finds
// in hawkbell's drop-in and says that the hooks are then off; in the user
// scope it says so as well when the user's settings.json or the managed
// files turn them off. For a Codex user-scope hooks.json, which Codex runs
// only once the user trusted it, the config.toml beside it is read for
// Codex's trust records (hooks.state): with none at all the status stays
// user and Detail says that Codex runs none of the hooks yet; with some,
// whether they still match the hooks is Codex's own hash and is listed as
// not checked.
// On macOS the Codex MDM
// profile (com.openai.codex under /Library/Managed Preferences) is looked
// for and its presence reported; its content is not parsed.
//
// # Not supported (reported, never silently skipped)
//
//   - Agents without a hookio dialect, and agents whose catalog entry has no
//     hook path for the requested OS and scope: Action "unsupported".
//   - Another sensor's handler (numbat, Agent Beacon, Snyk Agent Guard) in
//     any of the agent's hook files: nothing is written unless
//     Options.Coexist is set.
//   - Fail-closed hooks exist only for Claude Code (onFailure) and Cursor
//     (failClosed, UNVERIFIED) and only with Guard; other agents get a Note.
//     Copilot timeouts always fail open, even for policy hooks, while a
//     preToolUse hook that crashes or exits non-zero denies the tool call
//     (the missing-binary check keeps a missing binary from doing so).
//   - The missing-binary check is the shell's -x (PowerShell: a file
//     exists). In a POSIX shell a path that passes it but cannot run still
//     fails at exec: a directory, a truncated copy (dash even runs a
//     non-ELF file as a script, whose syntax error exits 2, a deny), or a
//     binary that Gatekeeper or an antivirus kills at exec. Replace the
//     binary by rename, never in place. fish before 3.0 has no ||. The
//     PowerShell lines are checked for shape by the tests but were not
//     executed in the build environment (UNVERIFIED by execution).
//   - A missing binary is now silent at the agent: Status audits the hook
//     files, not the binary they name, so the missing record of an active
//     agent (the coverage signal) is what shows it.
//   - Native OTel settings are written only when Options.OTel is set, only
//     for Claude Code, Codex and Gemini CLI, and are refused (a separate
//     unsupported Plan) when a telemetry destination is already configured:
//     in the file, in the managed settings, or for Codex user scope in the
//     system requirements.toml or config.toml. So that uninstall removes
//     only what install added, every member hawkbell writes must be absent
//     beforehand, except the owner's choices of Claude Code
//     OTEL_LOG_TOOL_DETAILS and Gemini logPrompts (kept as they are) and
//     the shared switch CLAUDE_CODE_ENABLE_TELEMETRY. Uninstall leaves that
//     switch in place while another OTEL_*_EXPORTER in env still needs it.
//     Known limit: a switch the user had set before install with nothing
//     using it, or OTEL_LOG_TOOL_DETAILS "1" / logPrompts false set before
//     install, is indistinguishable from hawkbell's and is removed too.
//   - A binary path containing '$' or '`' (agents substitute placeholders
//     before any shell sees the command), a backslash on unix, or bytes
//     that are not valid UTF-8 (JSON and TOML would carry U+FFFD instead).
//   - Higher-ranked policy sources that are not files (Claude Code
//     server-managed settings, Codex cloud requirements, MDM payloads on
//     another OS) cannot be seen from disk. Status says what it checked.
//   - Windows 8.3 short names are not normalised when paths are compared.
//   - The Windows DACL, registry and os.Root rename code is compiled and
//     vetted for windows but was not executed in the build environment
//     (UNVERIFIED).
package hookinstall
