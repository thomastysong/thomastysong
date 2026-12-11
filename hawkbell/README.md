# hawkbell

hawkbell is a detection sensor for AI coding agents on developer machines and in containers. It sees what agents do through the agents' own hooks (Claude Code, Codex CLI, GitHub Copilot CLI, Gemini CLI and Cursor), their session logs, the processes they start and, where an agent exports them, its OpenTelemetry logs. It also inventories the 185 AI products in its catalog (72 of them agents and agent SDKs) with their MCP servers, hooks, skills, plugins and settings. 140 rules in 13 packs run on the endpoint and look for: credential access; remote scripts piped into an interpreter and other execution tricks; exfiltration, including a credential read earlier in the same thread (the main agent's or one subagent's) leaving in an outbound request; persistence; defense evasion, including changes to hawkbell's own files and to the agents' managed policy; destructive commands; offensive tools; supply-chain worm indicators; agents changing their own hooks, permissions, MCP servers or model endpoint; MCP server and configuration posture; and agents running without hawkbell's hooks. Results leave the host through an outbox and a state database. The daemon writes NDJSON segments to a root-owned outbox, which Fluent Bit tails and ships to any output it supports. With `output.stdout` set, as in containers, the daemon also writes the same records to standard output for the cluster's log agent; `output.forward` and `output.otlp` are experimental shippers of the outbox segments ([internal/config/config.go](internal/config/config.go)). The daemon also keeps a state database that osquery reads as nine `hawkbell_*` tables, through hawkbell's osquery extension or auto table construction. The repository ships Fleet labels, policies and reports over those tables. One static Go binary is the daemon, the hook, the osquery extension and the command line.

## Data flow

```mermaid
flowchart LR
  subgraph USER["Developer account: records are integrity user"]
    AG["AI agent"]
    HK["hawkbell hook<br/>supervisor + worker<br/>always exits 0"]
    SP[("per-user spool<br/>NDJSON, 0700")]
    TR[("agent session logs")]
  end
  subgraph ROOT["hawkbell run: root daemon"]
    SR["spool reader"]
    TT["transcript tailer"]
    PM["process monitor"]
    OR["OTLP receiver<br/>loopback, optional"]
    SC["discovery scans<br/>inventory, MCP, posture"]
    EN["engine: identity, correlation, coverage,<br/>rules: signal / finding / alert,<br/>privacy profile"]
    OB[("outbox<br/>NDJSON segments")]
    DB[("state.db<br/>SQLite")]
  end
  AG -->|"hook payload on stdin"| HK
  HK -.->|"guard mode: ask or deny as JSON"| AG
  HK --> SP --> SR
  AG -->|"writes"| TR --> TT
  AG -.->|"processes"| PM
  AG -.->|"native OTel logs"| OR
  SR & TT & PM & OR & SC --> EN
  EN --> OB --> FB["Fluent Bit tail<br/>filesystem buffering"] --> OUT["Splunk, S3, Elasticsearch,<br/>Loki, Kafka, OTLP, ..."]
  EN --> DB --> OSQ["osquery<br/>hawkbell extension or ATC"] --> FL["Fleet<br/>labels, policies, reports"]
```

- The hook is a supervisor that re-executes the binary as a worker under a deadline. It exits 0 on success, on a worker crash or timeout, and for guard decisions, which travel only in the JSON reply ([internal/hookcmd/doc.go](internal/hookcmd/doc.go)).
- The spool is writable by its user, so the daemon accepts only activity records from it, takes identity from the file owner and runs detection again ([internal/spool](internal/spool/spool.go)).
- The default privacy profile is `minimal`. Activity stays on the host, except a few preceding records of a session that travel with each finding as redacted context. Findings, inventory, posture, health and session summaries are shipped ([docs/PRIVACY.md](docs/PRIVACY.md)). In the state database, the tables derived from activity (`hawkbell_detections`, `hawkbell_sessions`) hold identifiers, the OS account, rule ids, titles, severities and counts, not commands or evidence values. The inventory, posture and process tables also hold install, configuration and executable paths and account names, and `hawkbell_posture` holds the observed value each failing check matched, cut to 256 bytes ([internal/state/tables.go](internal/state/tables.go)).
- The full component map, trust boundaries and design decisions are in [docs/DESIGN.md](docs/DESIGN.md).

## Coverage

### Agents by source

| Agent | Hooks, observe | Hooks, guard | Session logs | Process attribution | Native OTLP | Inventory and posture | Run with the real agent |
|---|---|---|---|---|---|---|---|
| Claude Code | yes (managed, user); release 2.1.139 or later ([releases](#claude-code-releases)) | ask prompts, deny blocks; `--fail-closed` available; a shell command in a skill or slash command (`PreSkillShellCommand`, 2.1.332 or later) is refused on ask as on deny | yes | yes | yes | yes | yes: 2.1.322 and 2.1.341 on Linux |
| Codex CLI | yes (managed, system, user) | deny blocks a tool call (no shipped rule denies; see Guard mode); Codex 0.172.0, the only release run, accepts the JSON deny, and which release first did is unverified; ask is a warning and the action proceeds; text typed into a running process (`write_stdin`) passes no hook and cannot be blocked | yes, including `.jsonl.zst` archives; in code mode (Codex 0.172.0's default for every bundled model but one) the commands, patches and MCP calls are read from the turn items, and text typed with `write_stdin` is not recorded | yes | yes | yes | not in the gated test; 0.172.0 on Linux in the second red team, against the release, with a local stand-in for the model API ([redteam/release-1e07b36/codex.md](redteam/release-1e07b36/codex.md)) |
| GitHub Copilot CLI | yes (managed, user) | ask and deny; its hook timeouts always fail open | yes | yes | no: exports traces and metrics only | yes | no |
| Gemini CLI | yes (managed, user); none in a folder the user marked untrusted (see below) | deny blocks (no shipped rule denies; see Guard mode); ask is a warning and the action proceeds, by hawkbell's choice: with `guard.gemini_confirm` (off by default) an ask on a tool call opens Gemini CLI's own confirmation, which a headless run waits on for ever | yes | yes | yes | yes | not in the gated test; 0.71.1 on Linux in the second red team, against the release, with a local stand-in for the model API ([redteam/release-1e07b36/gemini.md](redteam/release-1e07b36/gemini.md)) |
| Cursor CLI and IDE (one `hooks.json`) | yes; payload format unverified | ask and deny; `--fail-closed` unverified | no: history is in SQLite | CLI yes; IDE no (weak marker only) | no: exports nothing | yes | no |
| 67 other catalogued agents and SDKs (`hawkbell catalog list --kind agent`, the rows with an empty HOOKS column) | no hook dialect | no | no | where the catalog fingerprints the process | no | inventory; MCP servers and settings where catalogued | no |

- "yes" means built and covered by unit tests with fixture payloads ([internal/hookio/testdata](internal/hookio/testdata), [internal/transcript](internal/transcript/doc.go), [internal/otelrecv](internal/otelrecv/doc.go)). Only Claude Code has run through the whole pipeline in a test, with a local stand-in for the model API ([test/e2e/REAL-AGENT.md](test/e2e/REAL-AGENT.md)). Codex CLI 0.172.0 and Gemini CLI 0.71.1 were run against the release by the second red team; some of what they wrote is now test data: Codex's PostToolUse payloads and session logs, and the hook payloads and session log of one whole Gemini CLI session. Claude Code 2.1.332's PostToolUse of a Read and its PreSkillShellCommand payloads are captured too. The other fixtures, and the Copilot CLI and Cursor dialects, are written from vendor documentation and source ([docs/LIMITATIONS.md](docs/LIMITATIONS.md#agents)).
- Guard semantics per agent are in [internal/hookcmd/doc.go](internal/hookcmd/doc.go) ("What ask and block mean per agent"). The guard column says what each agent does with a reply; no shipped rule asks for a deny (see Guard mode). Guard mode is advisory, not prevention: agents' own hook timeouts fail open by default, and always on Codex CLI, Gemini CLI and Copilot CLI ([docs/LIMITATIONS.md](docs/LIMITATIONS.md#what-hawkbell-is-not)).
- A Codex user-scope `hooks.json` runs only after the user trusts it in `/hooks`. Codex keeps that trust per hook, bound to its command and timeout, so an install that changes either (another binary path, another `--timeout`) makes Codex skip those hooks again, without a message in `codex exec`, until the user reviews them; `hooks install` says so when it rewrites such entries, and `hooks status` says when nothing was ever trusted. The managed and system scopes need no trust, so use them where an administrator deploys hawkbell.
- Gemini CLI runs no settings hook, managed ones included, in a folder the user marked untrusted (`trustedFolders.json`; folder trust is on by default in 0.71.1): such a session reaches hawkbell through its session log only, and guard mode cannot answer for it. A managed install sets `hooksConfig.enabled` to true in the system settings, so a user's or a project's settings file cannot turn every hook off. A hook named in `hooksConfig.disabled` of any settings file, a project's included, still does not run: `hooks status` shows it as `shadowed` when the system or the user file names it, and the scan reports it (`disabled` in the agent's hook telemetry, `hooks_disabled` on a project).
- Process attribution uses the Linux process connector, then osquery's evented tables, then polling of `/proc` ([internal/procmon/doc.go](internal/procmon/doc.go)). Desktop apps and IDEs are not process roots.
- The OTLP receiver is optional and experimental: OTLP/HTTP JSON on loopback only. An optional, experimental adapter reads perplexityai/numbat records ([internal/adapter](internal/adapter/doc.go)).
- Inventory covers the whole catalog: `hawkbell catalog list` prints 185 products, including desktop apps, IDE extensions, model runtimes, CI agent actions and AI browsers ([internal/catalog/data](internal/catalog/data)).

### Platforms

| Platform | Status | Record |
|---|---|---|
| Linux x86-64 | Run end to end: daemon, hooks in observe and guard mode, Fluent Bit 5.2.0, Fleet 4.94.1 with osquery 5.19.0, Claude Code 2.1.322 and 2.1.341. deb and rpm installed, upgraded and removed in Debian bookworm and Rocky Linux 9 containers. Not run: the systemd unit (no systemd in those containers; the daemon was always started by hand or by a test). | [deploy/fleet/VERIFIED.md](deploy/fleet/VERIFIED.md), [deploy/fluent-bit/VERIFIED.md](deploy/fluent-bit/VERIFIED.md), [test/e2e/REAL-AGENT.md](test/e2e/REAL-AGENT.md), [packaging/README.md](packaging/README.md) |
| Linux arm64 | Compiles only | [packaging/README.md](packaging/README.md) |
| macOS amd64, arm64 | Compiles; `go vet ./...` for amd64 type-checks the tests. Unit tests have not run on macOS and nothing has run on a Mac. | [docs/LIMITATIONS.md](docs/LIMITATIONS.md#macos-and-windows) |
| Windows amd64, arm64 | Compiles; `go vet ./...` for amd64 type-checks the tests. Unit tests have not run on Windows and nothing has run on a Windows host. | [docs/LIMITATIONS.md](docs/LIMITATIONS.md#macos-and-windows) |
| Containers, Kubernetes | Run twice under a kubelet, the second run repeating the first (2026-11-27, commit 1e07b36: kind, Kubernetes 1.33.1, containerd 2.1.1, runc 1.3.0, cgroup v1, one node): the DaemonSet as committed then did not start (3 restarts in 45 s) and ran with `data_dir` moved to a subdirectory by hand. The manifests as changed since (data directory, `priorityClassName`, in-image entrypoint) have run under Docker 29.9.2 only (runc, overlayfs, cgroup v1), with the DaemonSet's pod spec reproduced as `docker run` flags and the data volume owned as a kubelet makes it. Not run: CRI-O, cgroup v2, AppArmor, SELinux, more than one node. | [deploy/kubernetes/VERIFIED.md](deploy/kubernetes/VERIFIED.md) |

The CI workflow (Linux, macOS and Windows jobs) is in `hawkbell/.github/workflows`, where GitHub does not run it, and it has never run ([.github/workflows/ci.yml](.github/workflows/ci.yml), header).

## Quick starts

### Build from source

Needs Go 1.26 or later ([go.mod](go.mod)).

```sh
make build                 # static binary in dist/hawkbell (make help lists every target)
make test                  # unit tests; no network, no docker
dist/hawkbell rules test   # every rule's inline tests
make cross                 # linux, darwin and windows, amd64 and arm64, into dist/<os>_<arch>/
```

### Linux package

```sh
make package                                # needs nfpm on PATH; deb and rpm for amd64 and arm64 in dist/
sudo dpkg -i dist/hawkbell_*_amd64.deb      # or: sudo rpm -i dist/hawkbell-*.x86_64.rpm
sudo hawkbell hooks install                 # managed scope: every agent hawkbell has a hook dialect for
sudo hawkbell doctor                        # one-screen health check
```

The package installs `/usr/bin/hawkbell`, creates the `hawkbell` group, `/etc/hawkbell/hawkbell.yaml` and `/var/lib/hawkbell`, and installs the systemd unit. Its post-install step rewrites only hook entries that are already there, which keeps them current on upgrade but registers nothing on a first install: run `hooks install` once. What the maintainer scripts do, and what was tested, is in [packaging/README.md](packaging/README.md). Without systemd, run the daemon in the foreground with `sudo hawkbell run`.

`doctor` rates each check ok, warn, fail or skip and exits 4 when one fails; `hawkbell doctor --help` lists them. Three of them read the daemon's last heartbeat in the outbox: `transcripts` warns on session-log record types the parsers do not know, compressed logs not read to the end and a log that no longer has the shape its parser expects (`schema_drift`); `hook_errors` warns when a hook command starts hawkbell without arguments (run `hooks install` again); `otlp` gives the receiver's events, requests and refusals, and warns on records dropped under a flood and, on Linux, on export requests whose sender's account could not be established.

### Hooks for one user (observe mode)

```sh
hawkbell hooks install --scope user --dry-run   # the plan and a diff of each file, nothing written
hawkbell hooks install --scope user             # Claude Code, Codex, Copilot CLI, Gemini CLI, Cursor
hawkbell hooks status --scope user
```

The hook runs the binary that installed it (or `--binary`), so put the binary where it will stay. Without the daemon, hook records stay in the user's spool (`~/.local/state/hawkbell/spool` on Linux; `~/Library/Application Support/hawkbell/spool` on macOS and `AppData\Local\hawkbell\spool` in the user's profile on Windows, from [internal/platform/dirs.go](internal/platform/dirs.go) and not run on either) until a hook deletes them, about 72 hours after their last write (`retention.spool`; [PRIVACY.md](docs/PRIVACY.md#retention) says when it is later, for example while the hook is switched off); `hawkbell detect ~/.local/state/hawkbell/spool` runs the rules over them.

`hooks status` reports `managed` when a file holds what install writes, which does not prove that the agent runs the hook; the detail says what could not be seen from disk. With `--scope managed` a managed file is audited as the caller's agent sees it, or the agent of the account that `--home` names: a user's own Gemini CLI settings can switch the system hooks off, which shows as `shadowed`. `--all-users` audits every tier and the home of every account it can see, and takes no `--scope` or `--home`; for each managed file it keeps the worst state any account gives and names the accounts. Under `--root` the accounts are those of the prefix (its `/etc/passwd` plus the directories under `/home` and `/Users`), never those of the machine running the command. `hooks uninstall` also removes hawkbell's entries from a settings file with comments or trailing commas (JSONC), deleting only hawkbell's own text; `hooks install` changes such a file only with `--force`.

### Claude Code releases

hawkbell writes Claude Code hook entries in the exec form (`command` plus `args`), which Claude Code reads from 2.1.139. A release from 2.1.89 to 2.1.138 loads the file but starts hawkbell without arguments: each call then leaves a health note (`hook_started_without_arguments`, which `doctor` reports under `hook_errors`) and is neither recorded nor blocked. A release before 2.1.89 ignores the whole settings file. `hooks install` reads the installed releases from disk (known install layouts only; it runs no program) and refuses a file only when every installation that would read it is known to be older than 2.1.89, which means its release was read and a command the search found leads to it. It then writes nothing, warns on stderr, sets `"refused": "agent_release"` in `--json` and exits 0, so a package's post-install step does not fail; `--ignore-release` writes the file all the same. Nothing is refused when the search is incomplete or found nothing, when a release cannot be read, or when a Claude Code command of unknown release was seen outside the layouts searched; a managed file is refused only when one of those installations is machine-wide and only an administrator can change it. The shell commands of skills and slash commands reach hawkbell only through `PreSkillShellCommand` (2.1.332 and later), which is registered only when every installation that reads the file is known to have it; for the managed file, an older installation in any account's home keeps it out. After Claude Code is updated, `hooks status` reports `modified` ("written for another release of the agent") until `hooks install` or `hooks install --only-installed` runs again. No release from 2.1.89 to 2.1.138 was run. Details: [docs/LIMITATIONS.md](docs/LIMITATIONS.md#agents).

### Guard mode

```sh
sudo hawkbell hooks install --scope managed --guard                # sets guard.mode: advisory in /etc/hawkbell/hawkbell.yaml
sudo hawkbell hooks install --scope managed --guard --fail-closed  # block when the hook itself fails: Claude Code and Cursor only
```

Guard mode is a setting in the machine configuration that every hook reads, not part of the hook registration. `hooks install --scope user --guard` registers the hooks, prints the change for an administrator and exits 5. In guard mode, rules whose response is `ask` or `block` answer the agent; the default deadline is 150 ms.

No shipped rule has response `block`: the 7 guard rules all answer `ask` (`hawkbell rules list --json`), and `guard.max_response` defaults to `ask`, which turns a `block` into an `ask` ([internal/config/config.go](internal/config/config.go), [internal/hookcmd/worker.go](internal/hookcmd/worker.go)). With the shipped rules, guard mode therefore never answers deny. Claude Code, Copilot CLI and Cursor get an ask; Claude Code refuses a skill's or slash command's shell command (`PreSkillShellCommand`) on an ask, because it cannot prompt there. On Codex CLI and Gemini CLI that ask is a warning and the action proceeds. On Gemini CLI that is hawkbell's choice: Gemini CLI 0.71.1 also honours an `ask` reply, which its hook reference does not list, with a confirmation dialog of its own. `guard.gemini_confirm: true` sends it for a rule's ask on a tool call; leave it off where Gemini CLI runs without a person (`gemini -p`, CI), because such a session waits on the dialog for ever. The ask that stands in for a guard timeout or a crashed worker stays a warning. A deny needs a rule of your own with response `block` and `guard.max_response: block`.

### Fleet

```sh
hawkbell export fleet --out fleet-content   # the deploy/fleet tree with this host's paths
```

Choose a tier first: Fleet's own `ai_tools` table with no hawkbell binary; hawkbell's state database (written by a scheduled `hawkbell scan --state` or by the daemon) read through auto table construction; or the daemon with hawkbell registered as an osquery extension. Auto table construction and the extension cannot be mixed on one host. Read [deploy/fleet/README.md](deploy/fleet/README.md) before you apply anything: Fleet replaces agent options as a whole.

### Fluent Bit

```sh
hawkbell export fluent-bit --out flb   # inputs, parsers and output fragments for this host's outbox
fluent-bit -c flb/hawkbell.yaml --dry-run   # standalone example: Splunk and S3, read from environment variables
```

Then set `output.fluent_bit.tail_db` in hawkbell's configuration, so the daemon's age pruning removes only segments Fluent Bit has read (past the 512 MiB size cap it still drops unread data, and reports it). Fragments for Splunk, S3, Elasticsearch, OpenSearch, Loki, Kafka, OTLP, HTTP, Chronicle, Sentinel and file outputs are in [deploy/fluent-bit/outputs](deploy/fluent-bit/outputs). The Elasticsearch and OpenSearch fragments need the index template next to them installed before the first record arrives: without it, 268 of 367 test records reached Elasticsearch 8.15.3 and the rest were sent again without end ([deploy/fluent-bit/VERIFIED.md](deploy/fluent-bit/VERIFIED.md#elasticsearch)). The OpenSearch fragment has not been run against an OpenSearch server. Settings and their reasons: [docs/FLUENT-BIT.md](docs/FLUENT-BIT.md).

### Kubernetes

```sh
make image   # node sensor image; push it and set it in deploy/kubernetes/kustomization.yaml
# on every Linux node:
install -D -m 0644 deploy/kubernetes/seccomp/node-sensor.json /var/lib/kubelet/seccomp/hawkbell/node-sensor.json
kubectl apply -k deploy/kubernetes
```

The node sensor sees processes, not hooks or session logs. It writes NDJSON to stdout for the cluster's log agent. For hooks and session logs from agents in containers, use in-image hook mode. Both modes, what they need and what is not supported: [deploy/kubernetes/README.md](deploy/kubernetes/README.md).

### Benchmarks

```sh
make bench   # scenario gate test, then the scenario report into dist/bench
go run ./internal/bench/cmd/benchrun -scenarios bench/scenarios -out /tmp/hb-bench
go run ./internal/bench/cmd/benchrun -replay ~/.claude/projects -home ~ \
    -labels bench/replay-labels.yaml -out /tmp/hb-replay   # your own Claude Code sessions as a benign corpus
```

The benchmark runner is not linked into the default build, to keep hook start-up fast. `go run -tags hawkbell_bench ./cmd/hawkbell bench --help` gives the same runner as a subcommand. The commands that made the committed reports are in [internal/bench/cmd/benchrun/main.go](internal/bench/cmd/benchrun/main.go).

## Measured results

Measured on Linux x86-64 VMs. The benchmark reports were generated again on 2026-12-10 with the 140 rules of the present tree (packs hash `bfee0fb17197`); the other figures are from 2026-11-12 unless a date is given. The conditions and limits are in each linked file.

- **Scenario benchmark** (synthetic corpus written by this project, so recall is an upper bound): 95/100 attacks detected as written; 94/100 detected as written and under every applicable mutation and variant (315 mutation and variant runs). Of 87 benign look-alikes, 0 raised an alert, 5 a finding and 14 a signal ([bench/results/scenarios.md](bench/results/scenarios.md)). Path-spelling variants: 16/16 detected on 2026-11-12 (same file, "After path canonicalisation").
- **Benign replay, release snapshot** (session logs of the Claude Code agents that built this project, replayed through the rules; 136 agent threads, 13,864 tool calls): 18 alerts, of which 4 red_team, 11 false_positive, 2 rule_bug and 1 not yet labelled (an HB-EVADE-003 alert that the shell analyser's reading of interpreter code added, on a staging copy of managed settings written by a Python script). As labelled that is 13 false alerts, 0.94 per 1,000 tool calls, Wilson 95% [0.55, 1.60]; if the new alert is false, 14, 1.01 per 1,000 [0.60, 1.69]. 70 finding-class hits ([bench/results/release-benign-replay.md](bench/results/release-benign-replay.md)).
- **Benign replay, earlier snapshot** (70 agent threads, 5,337 tool calls): 4 alerts, 1 red_team, 2 rule_bug and 1 not yet labelled, so 2 false alerts as labelled, 0.37 per 1,000, Wilson 95% [0.10, 1.37] (3, 0.56 [0.19, 1.65], if the new one is false) ([bench/results/benign-replay.md](bench/results/benign-replay.md)).
- **Benign replay, held out in time** (the same project's sessions after the release snapshot and before the second red team, on the same machine; 78 agent threads, 7,897 tool calls): 3 alerts with the release rules (the held-out lens's run of 2026-11-27), 0.38 false alerts per 1,000 [0.13, 1.12]; 2 with the present rules, both false_positive, 0.25 per 1,000 [0.07, 0.92]. The present column is not strictly held out, because the repairs were made knowing what the release rules raised there ([bench/results/heldout-replay.md](bench/results/heldout-replay.md)). All the replays are one workload on one machine, so the results do not transfer to a fleet without measuring there.
- **Blind benign set** (40 benign scenarios written by the second red team before it read the rules, kept outside this repository): with the release rules 1 raised an alert, 13 a finding and 12 a signal; with the present rules 0 (Wilson 95% [0.0, 8.8]), 12 and 12. The fixes were made with these scenarios known, so the present column is no longer blind. The set has no attack scenarios: no blind recall was measured ([bench/results/blind-benign.md](bench/results/blind-benign.md)).
- **Hook latency**, release build of 2026-11-12, p50 on a 4-vCPU VM: observe 10.42 ms direct, 10.97 ms through `sh -c` and 18.74 ms through `bash -lc`, against 1.33, 2.19 and 9.61 ms for an empty hook. Guard mode is 16.64 ms and in-hook detection 19.73 ms, direct ([internal/hookcmd/LATENCY.md](internal/hookcmd/LATENCY.md#current-figures-release-build-2026-11-12)). Spool pruning in the hook, added after those figures, moved observe mode by -0.06 to +0.28 ms at p50 when no scan was due and added 0.26 to 0.42 ms when a scan deleted three files (same file, "Spool pruning in the hook"). These figures were not measured again after the repairs of the second red team; the same file has rough checks of 2026-12-10 on a busy machine. The design target of "a few ms" over an empty hook is not met.
- **Hook cost inside Claude Code 2.1.322** (earlier build, loaded host): 12 to 15 ms per event over a hook that only drains stdin, 18 to 23 ms in guard mode ([test/e2e/REAL-AGENT.md](test/e2e/REAL-AGENT.md#7-hook-overhead-inside-the-agent)).
- **Fleet**: `deploy/fleet/verify.sh` against Fleet 4.94.1 (Free) and plain osquery 5.19.0 on 2026-12-11, on the tree after the second red team's repairs, with Codex CLI and Gemini CLI next to Claude Code, all three with hawkbell's managed hooks: in the last full run 336 checks, 336 passed, both tiers, including a heartbeat 6 hours ahead and a state database replaced by a file that is not SQLite, which fail every policy. With Claude Code's hooks turned off by a managed `disableAllHooks`, exactly the managed-hooks and configuration-failure policies failed, as they should ([deploy/fleet/VERIFIED.md](deploy/fleet/VERIFIED.md#final-runs-on-the-repaired-tree-2026-12-11)). No agent ran a hook: Codex CLI and Gemini CLI were package manifests only, Claude Code's process was a stand-in, and the `hook` scenario feeds a recorded Claude Code payload to `hawkbell hook`.
- **Fluent Bit 5.2.0**, shipped configuration: 5,000 of 5,000 records delivered after Fluent Bit was killed with SIGKILL while the destination was down. The memory-buffering control delivered 0 of 5,000 ([deploy/fluent-bit/VERIFIED.md](deploy/fluent-bit/VERIFIED.md#rerun-after-the-rename-2026-11-12)).
- **Real agent**: Claude Code 2.1.322 on Linux, with a local stand-in for the model API. A `curl ... | sh` tool call reached Fluent Bit as an HB-EXEC-001 finding, and in guard mode the model was shown the refusal ([test/e2e/REAL-AGENT.md](test/e2e/REAL-AGENT.md#rerun-after-the-rename-2026-11-12)). On 2026-12-10 the same test and a second one ran with Claude Code 2.1.341 in a loopback-only network namespace, on a tree of the fourth repair wave: a `.env` read with the Read tool and then sent with `curl` raised HB-EXFIL-001, and in guard mode a project slash command and a project skill carrying `curl ... | sh` were refused through `PreSkillShellCommand`, so the script was never fetched ([test/e2e/REAL-AGENT.md](test/e2e/REAL-AGENT.md#rerun-with-a-network-namespace-and-two-more-flows-2026-12-10)).
- **Rules**: `hawkbell rules test` runs 956 tests over 140 rules, 0 failed (packs hash `bfee0fb17197`, run 2026-12-10).

**Second red team.** From 2026-11-27 the built release (commit 1e07b36) was attacked from 14 angles, one of which (PowerShell attack spellings) was stopped before it reported, and then from 3 more, with the real Claude Code, Codex CLI and Gemini CLI, osquery and Fleet, Fluent Bit and Elasticsearch, a kubelet and PowerShell 7; an independent verifier re-ran every finding against the release binary. Of its 103 findings, 93 were confirmed, 9 were already stated in the documentation and 1 was refuted. Of the 102 confirmed or already stated, 79 are fixed, 13 partly fixed and 10 documented only as of commit 8c335fe; of the 24 rated high after verification, 22 are fixed and 2 partly fixed. A review of the repairs from 13 angles raised 77 more, of which 4 were refuted and 4 were duplicates; of the other 69, 66 are fixed, 2 documented only and 1 open. An audit of the requests fixers left for one another produced 15 repair items, all fixed, and the fixers met 49 more defects and test gaps while repairing (44 fixed, 5 partly fixed). Four more turned up after the repairs, all fixed: a dry scan while preparing the final live Fleet run found that machine-wide agent installs had no hooks status (lead-systemhooks), and a review of that fix found that every scan re-reported unchanged hooks, MCP servers and rules files as changed (lead-changereemit), that HB-POST-020 carried an unkeyed hash (lead-post020evidence) and that Claude Code's managed `disableAllHooks` was not read (lead-disableallhooks). Not measured: blind attack recall (the blind lens's attack scenarios were never written) and how well the analyser follows PowerShell attack spellings. Every finding with its verdict and fix status: [redteam/release-1e07b36/README.md](redteam/release-1e07b36/README.md); what stays open: [docs/LIMITATIONS.md](docs/LIMITATIONS.md#left-open-by-the-second-red-team).

## Documentation

- [docs/ARTICLE.md](docs/ARTICLE.md): the write-up: what already existed, what the red team broke, the design that survived and what was measured
- [docs/DESIGN.md](docs/DESIGN.md): components, trust boundaries, data per privacy profile, decisions
- [docs/RULES.md](docs/RULES.md): the rule language, signed bundles and the catalogue of shipped packs
- [docs/EVENTS.md](docs/EVENTS.md): the record format and its JSON schema
- [docs/PRIVACY.md](docs/PRIVACY.md): what is collected, what leaves the host in each profile, retention
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): what hawkbell does not see, does not prevent and has not been tested on
- [docs/COMPARISON.md](docs/COMPARISON.md): hawkbell next to related open-source projects and Fleet's own tables
- [docs/ASSUMPTIONS.md](docs/ASSUMPTIONS.md): the design assumptions, the red-team review and its evidence
- [design/](design/), [redteam/](redteam/) and [research/](research/): historical design records of 2026-11-11 (the first design and decision ledger, the build specifications, the nine red-team notes at the top of `redteam/` and the research reports); the design records and those red-team notes use the working name spoor, and the research reports were written before the project had a name (`research/fleet.md` uses the placeholder `aiguard`, `research/fluentbit.md` and `research/standards.md` use `agentwatch`); they describe prototypes and plans, not the release
- [redteam/release-1e07b36/README.md](redteam/release-1e07b36/README.md): the second red team, against the built release (commit 1e07b36), with real Claude Code, Codex CLI and Gemini CLI agents: every finding, its verdict and its fix status
- [SECURITY.md](SECURITY.md): reporting a vulnerability
- [CONTRIBUTING.md](CONTRIBUTING.md): building, testing and changing rules

## License and status

hawkbell is licensed under the Apache License 2.0 ([LICENSE](LICENSE)). [NOTICE](NOTICE) carries the project's copyright line and the notices of linked Apache-2.0 modules. [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES) reproduces the license texts of every linked module, and `hawkbell licenses` lists each linked module with its version and license name.

Status: early, and not released. There is no version tag, and `make build` stamps `0.0.0-dev`. No binaries, packages or container images are published. Binaries are unsigned. The name was changed from the working name "spoor" on 2026-11-12. Run records made before the change use the old name and say so.
