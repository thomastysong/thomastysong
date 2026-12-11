// Package daemon is `hawkbell run`: the long-running, privileged sensor that
// wires every collector to the detection pipeline and keeps the local stores
// (outbox, local ring, state database, checkpoints) within their limits.
//
// # Contract
//
// Run blocks until its context is cancelled, then stops the collectors,
// reads the hook spools one last time (at most two seconds), closes the
// pipeline (which processes what is queued, releases held records and
// writes a last heartbeat), flushes and closes the sinks and the state
// database, and returns. It stops the same way, and starts again in the
// same process, when it moves a damaged state database aside (see State).
// Status reads the same installation from disk for `hawkbell doctor`
// without talking to a running daemon.
//
// # What runs
//
//   - Hook spool: spool.Reader over every user's system spool directory
//     <data>/spool/<uid>/ (created 0700, owned by the user) and over the
//     user's own fallback spool (platform.UserDirs(home).Spool), which hooks
//     use when they cannot reach the system one. Identity comes from the file
//     owner; reader problems are counted per kind, hook supervisor failures
//     as hook_errors.<reason> for hookcmd's own reasons (among them
//     hook_started_without_arguments: a hook registration whose arguments
//     did not reach hawkbell) and hook_errors.other for anything else a
//     spool claims (its user can write any code there).
//     The readers' checkpoints are written only once the pipeline has
//     processed the lines of a poll and written what they produced
//     (Pipeline.Processed), so a kill in between makes the next start read
//     those lines again; a hand-off that waits for room in the queue
//     (Pipeline.IngestWait) loses nothing to a full queue. At a stop the
//     spools are read once more after the collectors stop, so hook errors
//     recorded since the last poll are in the last heartbeat rather than
//     the first one after the next start.
//   - Transcripts: transcript.Tailer with transcript.HomeRoots for every user
//     plus transcript.ConfigRoots for configuration homes the process monitor
//     sees in agents' environments (CLAUDE_CONFIG_DIR, CODEX_HOME, ...).
//     Files that exist when a root is first seen are started at their end:
//     no retroactive collection of what happened before hawkbell was deployed
//     (sources.transcripts.backfill opts into reading back). Only the new
//     root is primed: files created since in roots already followed are read
//     from their first line. A root is "first seen" once per data directory:
//     the admitted roots are remembered in the checkpoint directory, also
//     while they are not listed (a configuration home is listed again only
//     once the process monitor sees an agent using it after a restart), and
//     forgotten after seven days unlisted, so a restart does not skip what
//     was written while the daemon was down. A backlog is read in bounded
//     polls (4 MiB of log lines each, back to back while there is more)
//     and handed to the pipeline with back-pressure: the reader waits for
//     room in the queue instead of losing what does not fit. A file's
//     checkpoint moves only once the pipeline has processed and written
//     what was read, so a kill makes the next start read it again.
//   - Processes: procmon (Linux process connector, then osquery's evented
//     tables through internal/osqexec when sources.osquery_exec is enabled,
//     then polling). The monitor's agent table answers the pipeline's RootSaw
//     and supplies configuration-home overrides and project directories.
//     hawkbell's own hook processes are recognised by the running image
//     (procmon self.go) against the running binary and the installed
//     copies (/usr/bin/hawkbell, /usr/local/bin/hawkbell,
//     %ProgramFiles%\hawkbell\hawkbell.exe), each used only when only root can
//     change what its path names (platform.TrustedPath), and not reported.
//     The daemon's identity key (engine.IdentityKeyPath) also keys the
//     monitor's process.exec ids, so a restarted sensor gives the live
//     processes it reports again the ids they had (procmon.stable_ids),
//     and the scanner's change digests, so a restart does not report
//     unchanged MCP servers, hooks and rules files as changed.
//     The heartbeat counts procs_total and procs_unreadable (live
//     user-space processes, and those that refused the monitor with EACCES
//     or EPERM), procs_hidden (of those, pids /proc mounted hidepid=1 lets
//     it list but not read) and procs_protected (of those, system-account
//     processes that refuse a fully privileged sensor: Windows protected
//     processes, a sandbox's init). A sensor short of privilege shows it
//     there, and the processes surface is degraded (procs_unreadable)
//     whenever an unreadable process is not a protected one.
//   - OTel: the loopback otelrecv receiver when sources.otlp.enabled.
//     Telemetry of a session that a hook excluded (privacy.exclude) is
//     dropped on the note the hook keeps in the account's spool
//     (exclnotes.go, engine exclnote.go): the names of the notes in each
//     account's system and fallback spools are read every second (names
//     and sizes only, never following a link out of the spool, at most
//     4096 per account). A note in account A's spool drops a record that
//     names the session only when the record took A's account or took no
//     account and no other account has a live session with that id: the
//     worst a forged note does is hide telemetry of sessions the forger
//     could have attributed to itself, as it can by switching its exporter
//     off. Notes never drop hook or session-log records. Counted as
//     ingest.excluded and exclude.note_matched. A note counts whatever
//     privacy.exclude holds now, for as long as the file is there (the
//     hook deletes it retention.spool, default 72 h, after its last write).
//   - Adapters: numbat NDJSON files from sources.adapters, with the file
//     owner as the user. As for transcripts, files that exist when their
//     pattern is first looked at start at their end; files that appear later
//     (rotation, the other sensor starting after hawkbell, a file written while
//     the daemon was down) are read from their first line, and a renamed
//     file continues from its checkpoint. One pass reads at most 16 MiB of a
//     file, partial lines included.
//   - Scans: a full discovery.Scan at start and every scan.full_every,
//     differential scans every scan.interval (state.Snapshot as the previous
//     view), state.MarkScan after every complete scan, and discovery.ScanProject
//     for each new session working directory (from hook and transcript
//     records and from agent processes; at most once per directory in six
//     hours and 60 per account per hour; privacy exclusions honoured; only a
//     real directory owned by the session's account, whose files discovery
//     again refuses when another account owns them). The working directory
//     of an agent process is scanned only when the path means the same in
//     the sensor's file system view: the same mount namespace, or else the
//     path, resolved here, is the directory the process is in (device and
//     inode of /proc/<pid>/cwd). A shared root is not enough: systemd's
//     private namespace over the host's root keeps home directories but
//     gives the daemon its own /tmp under PrivateTmp=. In node
//     mode (the host's pid namespace, host_root empty) an agent in another
//     container names a path in its own namespace, which in the sensor's
//     names one of the sensor's directories; it is skipped and counted
//     (scan.project_foreign_ns).
//     When privacy.exclude.repos is set, the scanner also looks up the
//     repository of each collected record's directories before the
//     pipeline takes it (scan.go, package gitremote: the repository's own
//     files are read, only those the record's account owns, and no git is
//     run) and marks the records of an excluded repository, which the
//     pipeline then drops like any other excluded record. Not in host_root
//     mode, and for a process record only when its directory is the same
//     directory in the sensor's view (exclude.repo_foreign_ns).
//   - Hook state: hookinstall.Status per user, refreshed with the scans,
//     answers the pipeline's Hooked.
//   - Bundle: the installed signed bundle is loaded at start (embedded packs,
//     then the bundle, then rules.dirs, the same order the hook uses);
//     bundle.Pull runs every bundle.interval when bundle.url is set; any
//     change of the current bundle (a pull here, or `hawkbell bundle pull` from
//     the command line) is audited and hot-loaded: Pipeline.SetRules for rules
//     and lists, Catalog.LoadOverlay for catalog overlays.
//   - Outbox: sink.Files segments (dir root:<output.group> 0750 with the
//     set-group-id bit, files 0640) and optionally stdout (a failing stdout
//     is counted as output.stdout_errors, never as outbox loss). The daemon
//     prunes the outbox itself (the sink's own pruning is off): segments are
//     consumed when Fluent Bit's tail database(s) (output.fluent_bit.tail_db,
//     comma-separated paths or globs, read without writing anything beside
//     them: see readTailDB) and every configured shipper's checkpoint show
//     them read to the end. Read segments are pruned
//     by age; the hard byte cap removes read segments first, then segments of
//     streams no consumer reads, then unread data (activity first, detections
//     last), and every unread byte dropped is reported as a health.error with
//     reason outbox.dropped_unshipped and counted. The newest segment of a
//     stream is never removed by the cap, and by age only once its hour is
//     over (nothing is appended to it after that), under the same rule as
//     any other segment: read by every consumer of its stream, or read by
//     none. shipper_lag_bytes is the unread total.
//   - Shippers: sink.NewShipper over the outbox for output.forward and
//     output.otlp (experimental), checkpoints under the checkpoint directory.
//   - Local ring: sink.Files under <data>/local (0700, files 0600), pruned by
//     retention.local and retention.local_bytes. It is never tailed. The
//     last segment of a stream that has gone silent expires with its age
//     like the others; only retention.local_bytes always spares the newest
//     segment of each stream.
//   - State: state.Store at <data>/state.db; the pipeline applies records;
//     the daemon runs Prune on the heartbeat interval and MarkScan. A worker
//     round writes the outbox and then the state database; a kill between
//     the two would leave a finding shipped and missing from the table
//     Fleet reads. The daemon keeps a mark (checkpoints/outbox-state.json):
//     the end of the detection stream when the state database held all of
//     it, written at a clean stop and on maintenance passes once the
//     pipeline has caught up. At start, before any collector runs, the
//     findings after the mark (the newest 16 MiB at most, for at most five
//     seconds) are written to the state database where it lacks them, by
//     event id (state.Store.Replay); rows it holds are left alone. Nothing
//     is replayed without a mark, with the kill switch on, with an ocsf
//     outbox, or when an account was purged since the mark (the outbox
//     keeps purged accounts' lines). A replayed finding lacks the
//     deduplication key the pipeline stores, so it does not fold into an
//     earlier row of the same group.
//     A damaged file (SQLite quick_check, state.Store.QuickCheck) is looked
//     for at start, every 15 minutes, and about a minute after a write to
//     it failed (statedamage.go), on a fresh read-only handle because the
//     writer's page cache hides damage on disk. Osquery's auto table
//     construction reads the tables of a damaged file as fewer
//     rows or none, so a detections policy could pass on it. The file and
//     its -wal and -shm are renamed to state.db.damaged (one copy kept, the
//     previous one replaced) and a new database is made: at start before
//     anything is written, while running by stopping the daemon in order
//     and starting it again in the same process. Counted as state.damaged
//     (carried over that restart) with a health.error of reason
//     state.damaged; a check that could not run counts state.check_errors.
//     The new database is filled from the outbox: the whole retained stream
//     (the newest 16 MiB) when no account was ever purged, nothing when the
//     damaged file counted a purge after the mark, the findings after the
//     mark otherwise (the mark remembers a purge once it has seen one). A
//     file that cannot be moved aside (on Windows, read from the
//     code, while another process holds it open) is left alone; the daemon
//     runs without a state database, so every Fleet policy fails closed on
//     a heartbeat that ages, and retries on every maintenance pass.
//   - Pipeline: engine.New in daemon mode, Tick about every second.
//   - Memory: in a control group with a memory limit (cgroup v2 memory.max
//     or v1 memory.limit_in_bytes, the lowest along the group's path) the
//     Go runtime is given a soft limit of 80% of it (debug.SetMemoryLimit),
//     or of 90% of cgroup v2 memory.high (systemd MemoryHigh=, where the
//     kernel starts to throttle the group) when that is lower, unless
//     GOMEMLIMIT is set, so the garbage collector works harder near the
//     limit instead of the kernel throttling or killing the daemon. The
//     shipped unit (MemoryHigh=256M, MemoryMax=512M) gives about 230 MiB;
//     the start-up log line names the limit it follows (follows). cgroup v1
//     has no memory.high, and its memory.soft_limit_in_bytes is not read.
//     The memory.high path was measured only with emulated cgroup v2 files
//     on a cgroup v1 host, not on a real cgroup v2 host. On macOS and
//     Windows no limit is read and the runtime gets none unless GOMEMLIMIT
//     sets one (memlimit_other.go; read from the code).
//     A poll of the hook spools reads at most 8 MiB of lines and the line
//     that reaches it, with the unlocked lines up to the newest record it
//     read; the rest waits in the spool (spool.byte_limited), and the next
//     poll starts with the next account's spool.
//
// # Privilege
//
// platform.IsPrivileged (root, or on Linux both CAP_DAC_READ_SEARCH and
// CAP_SYS_PTRACE effective) decides what is read: every account's homes,
// spools and processes, and records stamped integrity root. Without it only
// the daemon's own account is followed. platform.IsAdmin (root) decides
// what is written for others: the per-account spool directories and the
// chown and chgrp of the layout. The Kubernetes node sensor (uid 65532 with
// the two capabilities) reads everything and makes a spool directory for
// its own account only.
//
// # Host identity
//
// platform.HostInfo, with config host_id over HAWKBELL_HOST_ID for the id.
// HAWKBELL_HOST_NAME overrides the host name: in a pod the kernel's host name
// is the pod's, and the DaemonSet sets both variables from spec.nodeName.
//
// # Files the daemon writes
//
// Only under the data directory (the systemd unit allows /var/lib/hawkbell and
// /run/hawkbell and nothing else). <data> itself is made traversable (0711) so
// that unprivileged hooks can reach their spool and read the bundle;
// <data>/bundle is 0755 with 0644 files (signed public content);
// <data>/spool is 0711, each <data>/spool/<uid> 0700 owned by that user;
// <data>/outbox 2750 root:<output.group>; <data>/local, <data>/checkpoints
// 0700; state.db 0600. An existing directory with a wrong mode or owner is
// repaired, a symbolic link where a directory belongs is refused.
//
// On Windows mode bits mean nothing: the daemon sets explicit protected DACLs
// through golang.org/x/sys/windows (SYSTEM and Administrators full control on
// every directory; Users read and execute on the bundle; the user modify on
// their own spool directory). The data directory itself keeps the ACL the
// installer gave it, because the hook reads its configuration there.
// Status (and so `hawkbell doctor`) judges its owner and access list, and
// those of hawkbell.yaml and the kill switch, with internal/platform/winacl
// (dirstat_windows.go). The running daemon makes the same judgement at
// start and again at the scan interval (permhealth.go): the heartbeat
// counts the objects an account other than SYSTEM and Administrators can
// change (permissions.insecure) and those it could not confirm as
// administrator-only (permissions.unconfirmed), and each problem is logged
// as a warning once, naming the path. Elsewhere nothing is judged and both
// counters are written as 0.
// UNVERIFIED: the Windows code is compiled and vetted only; it has not run
// on Windows hardware.
//
// # Kill switch
//
// While platform.Disabled() is true the collectors idle (no spool, transcript
// or adapter reads, no scans; the process monitor idles itself) and the
// pipeline writes only a heartbeat labelled status=disabled. When the switch
// is released transcripts and adapter files restart from their current end,
// so nothing written while the sensor was off is collected afterwards, and
// collectors hand records over again two seconds later: the pipeline caches
// its view of the switch for up to a second and would drop them.
//
// # Windows service
//
// When the process was started by the service control manager
// (svc.IsWindowsService), Run runs under svc.Run and stops on the SCM's stop
// and shutdown requests as well as on its context. On Linux and macOS the
// daemon is a plain foreground process for systemd and launchd.
//
// # Limits
//
//   - With host_root set (a containerised node sensor) user spools and
//     transcripts are not followed: user homes are not enumerated inside
//     another root. Processes and scans honour host_root.
//   - A catalog overlay is layered on the running catalog; an entry that a
//     later bundle removes stays until the daemon restarts, and the process
//     monitor's marker tables are built at start.
//   - Fluent Bit's tail database is matched by segment base name and inode,
//     so Fluent Bit may see the outbox under another path (a container).
//     A tail database reads the streams it has ever listed a segment of: a
//     stream that no tail database has ever listed is treated as having no
//     consumer, and a readable database that lists nothing (the activity
//     input under the minimal profile) reads nothing. Only a database that
//     cannot be read and has never listed anything holds everything back.
//   - Hook spools written under $HAWKBELL_SPOOL (containers, CI) are not known
//     to the daemon, nor are their exclusion notes.
//   - Delivery is at least once. A kill after a round's writes and before
//     the checkpoint moves makes the next start read those records again:
//     the state database stays the same (ids are stable, Apply keeps one
//     row per id), but the outbox gets the same line again, with the same
//     id. A shutdown that cuts a hand-off short does the same for the part
//     already handed over. A session-log or OTel record the pipeline holds
//     for its hook counterpart (up to engine.HoldFor) counts as processed
//     before it is written: a kill in that window loses it.
package daemon
