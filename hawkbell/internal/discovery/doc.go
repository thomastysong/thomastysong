// Package discovery inventories AI agents and everything that configures
// them, and reports posture facts about both. Every record is an inventory
// event (Kind inventory, Type inventory.asset, Source scan) with an Asset,
// User set to the owner and Host and Container stamped; Integrity is left
// to the caller, which knows whether it ran privileged.
//
// # What is found
//
//   - Agents, desktop apps, AI IDEs, model runtimes (catalog fingerprints):
//     catalogued install paths, binaries in well-known bin directories
//     (looked up by name, links read but not followed), npm global
//     package.json files (system prefixes, /opt/*, nvm, fnm, volta, asdf,
//     mise, nodenv, bun, pnpm, yarn, and the prefix an npmrc file sets),
//     pipx venvs and uv tools, Homebrew Cellar and Caskroom, macOS
//     /Applications and ~/Applications Info.plist (XML and binary plists),
//     Linux .desktop files, Windows Uninstall registry keys, state
//     directories and, from Options.Processes, running processes. Each
//     source is an evidence class (Asset.Evidence); classes fall into four
//     channels (installer metadata, filesystem, state, runtime) and
//     Confidence is "high" only with two channels. An ambiguous binary name
//     (goose, q, amp ...) or a state directory several products share does
//     not identify anything alone. Versions come from metadata files only.
//     When the version is that of an npm package whose own command (the
//     link npm made in <prefix>/bin) leads to another installation, the
//     asset keeps it (the package is on disk and can be started directly)
//     and is marked Asset.Launched false, with Detail "launch" saying it is
//     not the version the agent's command runs; that command is not
//     followed by the inventory. On Windows npm's command files are not
//     read, so no package is marked there.
//   - Editor extensions: every VS Code-family extensions directory of the
//     catalogued editors (package.json publisher.name) and JetBrains plugin
//     directories (META-INF/plugin.xml, read from the plugin jar's zip
//     directory).
//   - Per agent and user, Asset.Telemetry (on a system-scope row, a
//     machine-wide install no account has a state directory for or agent
//     processes of an account whose home was not scanned, the hooks status
//     of the managed tier alone): hooks managed | user | missing |
//     modified | unsupported | disabled (is hawkbell's own hook entry present in
//     the managed file or the user file, does it name another agent, is the
//     managed file writable by non-administrators, is a hooks kill switch
//     set); transcript found | none | relocated; native OTel enabled |
//     disabled | unsupported (for Codex also from the machine-wide
//     config.toml, requirements.toml and managed_config.toml, read like
//     every managed file: no owner check, their ownership is posture). A
//     hook entry is hawkbell's only when every
//     command of the handler runs a hawkbell binary (hawkbell, hawkbell.exe) with
//     exactly "hook --agent <id>", in the exec form or one of the shell
//     shapes hookinstall writes; the words alone prove nothing. The two
//     lines that first check that the binary is there are read by the
//     package that renders them (internal/hookinstall/hookline) and count
//     only with the checked and the run path the same file and exactly
//     " hook --agent <id>" after it; words elsewhere are split on spaces
//     and tabs only, as a shell splits them. The binary is recognised by
//     its file name, not by its location: a line naming a hawkbell that
//     does not exist still counts here (doctor reports a missing hook
//     binary). For Gemini CLI
//     "disabled" follows the agent's own rules: hooksConfig.enabled as the
//     highest file that sets it says (the system file outranks the user's,
//     so a user's false is void where a managed install set it to true),
//     and hooksConfig.disabled, the merged list of hook names, naming
//     hawkbell's hook in the system or the user file. A project's settings
//     are reported on the project (hooks_disabled, and
//     project:hooks_disabled on the agent). Folder trust is not read: in a
//     folder the user marked untrusted Gemini CLI runs no settings hook,
//     and the status here does not show it. For Claude Code,
//     disableAllHooks in the managed files (managed-settings.json, then the
//     managed-settings.d drop-ins in name order; the last that sets it as a
//     boolean wins; which files count, how many and how large, decided by
//     internal/hookinstall/hookswitch as for hooks status) makes the status
//     "disabled", managed hooks included, and when set there voids the
//     user's own; a user's disableAllHooks turns off user hooks only. A
//     file in managed-settings.d that Claude Code does not merge (a hidden
//     name, or an extension other than ".json" in that letter case) is not
//     read for hooks either. hawkbell's managed hooks are reported
//     "modified", not "managed", when a managed file that takes part could
//     not be read (a link, which Claude Code follows; a file the scan
//     refuses or cannot parse, or larger than hookswitch.MaxFileSize), when
//     a non-administrator can change it or a directory it is in or would be
//     created in (checked as hooks status checks them; the
//     managed_policy_world_writable flag covers only the directories of
//     managed files that exist), or
//     when managed-settings.d holds more than hookswitch.MaxDropIns
//     drop-ins, hookswitch.MaxEntries entries or more, or cannot be listed:
//     hooks status reports a link or such a file or directory as
//     insecure_permissions and lists a file it did not read as not checked.
//     The switch is read once per scan and shared by every row. A drop-in
//     other than hawkbell's that a non-administrator can change raises no
//     managed_policy_world_writable flag. When an MDM policy is present,
//     hawkbell's entry in the drop-in is reported "modified" (Detail
//     hooks_shadowed_by=mdm_policy): with the default managedSourcesBehavior
//     first-wins the agent then ignores the file tier. A macOS profile that sets
//     managedSourcesBehavior to merge is honoured; the Windows policy value
//     is not read, and server-managed policy cannot be seen from disk.
//   - Settings posture: the catalog's Setting probes on managed, user and
//     project settings files, macOS managed preferences and Windows policy
//     keys. Hits add their flag to the agent's RiskFlags; hits in a project
//     file are added as "project:<flag>" (and to the project_config asset),
//     because a repository, not the user, chose them. Discovery adds
//     managed_policy_missing and managed_policy_world_writable (a managed
//     file, the directory holding it, or a directory between that and /etc
//     or /Library/Application Support, as hooks status checks them, is not
//     owned by root or is group or world writable; a sticky bit does not
//     excuse a drop-in directory).
//   - Files in an account's home that the owner rule refuses (see Safety):
//     a project_config asset each, risk flag untrusted_owner, with the
//     reason in Detail["untrusted_owner"] and no hash (never read), and a
//     failing posture.check HB-SCAN-001 on that asset (high when another
//     account wrote the file or it may be a hard link to a root file,
//     medium when only its mode lets others write it). The scanner emits
//     the check itself, on every scan, whatever rule set is loaded. At most
//     64 refusals are listed per home or project and 256 per account (a
//     file another account wrote displaces one with loose permissions);
//     the rest are one summary check on the directory.
//   - MCP servers from every catalogued config (user, managed, system,
//     project, plugin), parsed with mcpconf: Asset.MCP, the definition hash
//     as SHA256, mcpconf risk flags plus untrusted_location.
//   - Hooks declared in agent configs, one asset per handler, with the
//     definition hash, the command text in Event.Content (local only), shell
//     analyzer flags (hook_remote_fetch_exec, hook_encoded,
//     hook_runs_repo_script, hook_network_tool) and Detail["hawkbell"]="true"
//     on hawkbell's own entries. hook_runs_repo_script needs the analyzer to
//     see a repository file executed (./x.sh, "$CLAUDE_PROJECT_DIR"/x.sh,
//     %CLAUDE_PROJECT_DIR%\x.cmd); merely naming the project directory is
//     not enough.
//   - Skills (folder hash byte-compatible with uber/ADR), plugins (Claude
//     Code marketplace, version, commit pin and enabled state; Gemini CLI
//     extensions, one plugin asset per directory of ~/.gemini/extensions
//     with version, install type, source host or path, commit pin and
//     whether it is enabled for sessions started in the home directory),
//     subagents, commands and rules/instruction files, with hidden_unicode,
//     injection_markers, dropper_text and quarantined flags. What a plugin
//     or extension brings (MCP servers, hooks, skills, subagents, commands)
//     is reported with scope plugin and Detail["plugin"] naming it. A
//     linked Gemini CLI extension is read at its source only inside the
//     user's home; elsewhere it is named and its content left unread.
//   - Project control files (kind project_config) and CI agents in GitHub
//     workflows (ci_untrusted_trigger), for projects enumerated from the
//     agents' own state: ~/.claude.json and transcript cwds, Codex
//     [projects] and rollout cwds, VS Code-family workspaceStorage,
//     Copilot session-state, the Gemini project registry. The disk is never
//     crawled. MaxProjects keeps the most recently used projects, ranked by
//     per-project evidence only (newest transcript or rollout, the
//     workspace's state database, the Gemini marker); a registry key has no
//     time of its own, since the agent rewrites the whole file. The home
//     (or a directory above it) is never scanned as a project, by Scan or
//     ScanProject: its files are the user's own configuration. A
//     repository's .git/config is flagged (git_exec_key) for each key that
//     makes git run a program of the writer's choosing, judged as the
//     shell analysis judges "git config" and a config file an agent writes
//     (shellx.GitConfigRuns): ordinary editors, pagers, signing programs,
//     password prompts and credential helpers, and the filters git lfs
//     writes, do not count, unless the program's path is inside the
//     repository's own tree; core.hooksPath and includes always do.
//
// # Installed releases
//
// Installations answers a narrower question for one product: every place
// it is installed at, machine-wide and per home, with the release each
// place states (the package manifest, the version directory a launcher
// link points at, a Cellar or Caskroom directory). Hook registration asks
// it for Claude Code, whose settings format depends on the release. The
// inventory keeps one best release per owner; Installations keeps every
// place, at most 32 per owner, and says when its list may be partial. A
// place that does not state a release (a plain binary, a link out of its
// tree) is listed without one: no program is run to ask it.
//
// Installation.Launched says that a command the search found leads to the
// place: a link in a bin directory or on the searched PATH, or the link
// npm made for a package (<prefix>/bin/<name> for a global one,
// node_modules/.bin/<name> for a local one; on Windows npm writes command
// files, which are not read, so no package there counts as launched by
// them). An npm package whose own command leads somewhere else is left
// over from an earlier install and is not listed: the command is followed
// instead, as a bin directory entry would be, and when what it leads to
// states no release it is listed as Installation.Elsewhere, a place
// outside the layouts searched. Links are read, never followed further.
//
// A prefix set in an account's ~/.npmrc, and the directories of
// Options.SearchPath (the caller's PATH, when one account is searched),
// are that account's places wherever they lie; a prefix set in a global
// npmrc (/etc/npmrc, <prefix>/etc/npmrc) is machine-wide. A machine-wide
// place is Installation.AdminOnly when it, its manifest and every
// directory above it belong to root and nobody else can write them: a
// Homebrew or Linuxbrew prefix owned by an account is machine-wide but not
// the administrator's alone. Under Options.HostRoot the accounts are those
// of the root's /etc/passwd plus every directory under /home and /Users
// that it does not list (the owner stands for the account, as on a live
// host); without a readable /etc/passwd /root is added and the list counts
// as partial (HostUsers gives the same accounts to a caller). Layouts not
// listed here are not searched; SearchedLayouts says so in words.
//
// # Differential inventory
//
// With Options.Prev (asset id -> what the state store recorded) records
// carry Change new or changed; unchanged assets are returned only with
// Options.Full, or with Options.Reassess marked Asset.PostureOnly so that
// their inventory rules run again. For event.AssetKind.UserAuthored kinds
// the privacy stage keys or removes SHA256 before it is stored, so the
// scan compares Asset.ChangeDigest instead: an HMAC of SHA256 under
// Options.ChangeKey (the host's identity key), which the store keeps and
// returns in Prev and nothing ships. Without a usable key a random key
// drawn once per process is used: each such asset reads changed once in
// every such process, and once more in the first process that has the key
// again. Assets of Prev that a complete scan did not see are returned with
// Change removed (only the id is known, so Asset.Kind is empty: downstream
// joins on the id). A scan is complete only when the
// ledger shows no error, refusal or skip and it was not truncated: a
// deadline or exhausted budget, an unreadable home, a parse error, a
// config or item directory that became a symbolic link (dotfile and skill
// managers), a path that resolves outside its root, a file over its cap,
// another user's file, and every cap that cut an enumeration short
// (MaxProjects, the transcript and rollout samples, truncated listings and
// globs) all count. Prev holds ids only, so a gap cannot be matched to the
// assets it declared last time: any gap suppresses every removal, and the
// ledger says why. Absence that proves nothing is never reported as
// removal; on hosts that always have a gap (a symlinked config, more than
// MaxProjects projects), downstream reconciles from the Options.Full
// snapshot instead. SHA256 is the content or definition hash of
// declared items; for catalogued products it is a digest of the
// observation (version, path, evidence, risk flags, telemetry): binaries
// are not hashed.
//
// # Safety
//
// Every file access goes through one gate. On Linux opens use openat2 with
// RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS below a home or project root and
// RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS inside Options.HostRoot, so a link
// planted in a container never makes the node sensor read a node file; on
// other unix systems and on kernels without openat2 paths are walked one
// component at a time with O_NOFOLLOW; elsewhere os.Root confines them. On
// Windows a file confined by os.Root is then opened with FILE_SHARE_DELETE
// (platform.OpenNoFollow) and the handle's final path is checked against the
// root's: Go's own open shares only read and write, which would make an
// agent's rename-over of its own config fail while the scanner reads it.
// The final component is never followed, opens are non-blocking (a FIFO
// named like a config cannot hang the scan), only regular files are read,
// config files are capped at 20 MiB. Inside an account's home (the home and
// projects below it) a file is read only when the account or root owns it
// and nobody else can write it (not world-writable; group-writable only
// with a group nobody but the owner, the account and root is in, such as
// the umask 002 user-private-group setup), and a root-owned file there must have a single link (it may
// otherwise be a hard link the account made to a root file); this holds
// privileged or not, since the node sensor runs as an ordinary uid with
// read capabilities. A refused file is checked on the open descriptor, so
// none of its content is read, and is reported as a project_config asset
// with risk flag untrusted_owner (scope user, Parent the agent whose
// location holds it; scope project in a project) plus a failing posture
// check on it. A group-writable file passes when every account in its
// group is the owner, the account or root (root:account 0664 provisioned
// for the account to edit passes; a group shared with others does not). Outside the home (a
// project elsewhere), when privileged, a file must belong to the account.
// When privileged a directory must belong to the account before it is
// listed (checked on the open descriptor): another user's skill, plugin or
// extension names are not this user's assets. A skill is reported only
// after its SKILL.md was opened through that check. Personal directories
// (Documents, Desktop, Pictures, Mail, Messages, browser profiles, .ssh
// ...) are refused unless the catalog or an agent's project list points
// inside them (a project under ~/Documents is common; only its control
// files are read).
// Directory listings, ** walks, hashed bytes and the whole scan
// (Options.Deadline) are bounded; the listing and hashing budgets belong to
// each scope (the machine-wide pass, each home, each project), so one
// hostile home cannot starve the users scanned after it, and decoding
// Claude Code project names shares one cache of system listings and has a
// per-user listing budget. Decoders are measured before they run: TOML by
// a scanner that follows TOML's string and comment rules (nesting depth,
// dotted-key parts, value count: the TOML decoder recurses without a limit
// and its memory is quadratic in key parts), JSON on its comment-free text,
// YAML after parsing by its size, height and scalar bytes once aliases are
// followed (anchors are ordinary YAML and are read, expansion is bounded),
// binary plists by the string bytes each reference decodes to (shared
// objects are decoded once). Everything refused or skipped is counted in
// the Ledger. Names, versions and paths read from files are sanitized
// and credential-shaped text is redacted before it is emitted; config
// values are never emitted, only key names. Nothing found is ever executed:
// the package does not import os/exec (an import-graph test enforces it).
// Files are opened, read and closed in one step, so an agent's own rename or
// delete of a file is never blocked on Windows.
//
// # Not supported (reported as such, never guessed)
//
//   - Binary hashing and code-signature verification (Asset.Signer stays
//     empty).
//   - Browser extensions: browser profiles are personal directories.
//   - "env" settings probes: they describe a running process, not a file,
//     and nothing evaluates them yet (the process monitor reads the
//     catalog's marker variables only). A flag that only such a probe can
//     raise is never set; the catalog tests list those flags.
//   - POSIX ACLs (setfacl) that let another account write a file are not
//     read: the owner rule sees mode bits only.
//   - Windows: file ownership is not checked (ACLs, not uids), the
//     registry is read for Uninstall entries and policy-key existence only,
//     and the Windows code paths were compiled but not executed here.
//   - Options.HostRoot on Windows uses os.Root confinement (no openat2) and
//     plain os.Root opens (no FILE_SHARE_DELETE); Zone.Identifier is not
//     checked there.
//   - Download provenance (quarantined): the macOS quarantine xattr is read
//     on the gate's descriptor; the Windows Zone.Identifier stream is probed
//     by path (attributes only, sharing delete); Linux has no equivalent.
//   - Git worktrees whose .git is a file: their config is not followed.
//   - Codex hooks declared inside a project's config.toml are read; their
//     trust state (persisted per hook) is not. The same holds for a user's
//     hooks.json: hooks "user" says hawkbell's entries are there, not that
//     the user trusted them in /hooks, without which Codex skips them.
//   - Gemini CLI folder trust (trustedFolders.json) is not read, and of an
//     extension only the manifest, hooks, skills, subagents and commands
//     are: its context file, policies and themes are not inventoried.
//
// Data provenance: the skill folder hash and the negative-control and
// canary test methods follow uber/ADR (Apache-2.0); the CI agent action
// list is the catalog's (gha: packages), derived from uber/ADR's workflow
// extractor. No code was copied.
package discovery
