# Contributing to hawkbell

Thank you for helping. Bug reports, detection rules, false-positive reports, agent support and documentation fixes are all welcome. For security problems, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

## Licence and sign-off

hawkbell is licensed under the Apache License 2.0 ([LICENSE](LICENSE)); contributions are accepted under the same licence (section 5 of the licence). There is **no contributor licence agreement**. A [Developer Certificate of Origin](https://developercertificate.org/) sign-off (`git commit -s`) is welcome but optional. Third-party code or data you bring in must be compatible with Apache-2.0 and credited in [NOTICE](NOTICE).

## Building

Go as named in `go.mod` (the `go` command downloads that toolchain when yours is older). Everything is pure Go: `CGO_ENABLED=0` always, no C toolchain.

```
CGO_ENABLED=0 go build -o hawkbell ./cmd/hawkbell     # or: make build  (writes dist/hawkbell)
./hawkbell version
```

To install from source without a checkout:

```
CGO_ENABLED=0 go install github.com/thomastysong/thomastysong/hawkbell/cmd/hawkbell@<commit>   # or @<branch>
```

On Linux, `CGO_ENABLED=0` gives a statically linked binary that reads `output.group` from `/etc/group`, as the release builds do. It is not the same binary as a release build: those also build with `-trimpath`, strip symbols and stamp the version through `-ldflags` (`Makefile`, `.goreleaser.yaml`). Without `CGO_ENABLED=0`, Go enables cgo whenever a C compiler is present: the binary is then dynamically linked and resolves `output.group` through NSS instead of `/etc/group`.

The module is `github.com/thomastysong/thomastysong/hawkbell`: the code lives in the `hawkbell/` directory of the `thomastysong/thomastysong` repository. For a module in a subdirectory the go command resolves a version such as `@v1.2.3` only from a tag named `hawkbell/v1.2.3`, so version tags of hawkbell take that form until it moves to its own repository (the module path changes then). No version is tagged yet, so name a commit or a branch; the repository's `main` branch holds `hawkbell/`, so `@main` works. The go command resolves either to a pseudo-version.

`make build` stamps the version from the latest `hawkbell/v*` tag (`0.0.0-dev` without one) and builds reproducibly (`-trimpath`, no VCS stamp, empty build id). `make help` lists every target:

```
  help              list the targets
  build             build dist/hawkbell for this machine
  test              unit tests (no network, no docker)
  vet               go vet on every package
  fmt-check         fail when a Go file is not gofmt-formatted
  lint              gofmt, go vet, staticcheck when installed, rule lint and tests
  licenses-check    fail when THIRD_PARTY_LICENSES no longer matches the linked modules
  rules             hawkbell rules lint (errors fail) and every rule's inline tests
  bench             scenario benchmark gate and report (bench/results is committed)
  e2e               end-to-end tests that need only the local machine (CLI, extension)
  e2e-container     container, package, Fluent Bit and Fleet-script tests (docker, local images, nfpm)
  cross             build every release platform into dist/<os>_<arch>/
  package           deb and rpm for PKG_ARCHS with nfpm (packaging/linux/nfpm.yaml stages dist/package/hawkbell)
  image             node sensor image from the Dockerfile (file capabilities applied in the build stage)
  image-binary      the bare binary through the Dockerfile's `binary` target, into dist/image/
  release-snapshot  goreleaser dry run: archives, packages, checksums (no signing, no publishing)
  clean             remove dist/
```

The binary must build for linux, darwin and windows on amd64 and arm64. `make cross` builds all six:

```
$ make cross
linux/amd64
linux/arm64
darwin/amd64
darwin/arm64
windows/amd64
windows/arm64
```

Windows and macOS builds are cross-compiled and the unit tests run on Linux; behaviour on Windows and macOS hardware is not verified ([docs/LIMITATIONS.md](docs/LIMITATIONS.md)). Do not write platform claims you have not tested.

## Tests

```
go vet ./...
go test ./...          # or: make test
make fmt-check         # gofmt
make lint              # fmt-check, vet and `make rules`, then staticcheck when installed
```

`.github/workflows/ci.yml` runs `go vet`, `go test`, `make fmt-check` and `make rules`, plus cross builds, `make licenses-check`, `make bench`, the package build and the CLI, container, package, Fluent Bit and Fleet-script end-to-end suites; it does not run `make lint` or staticcheck. It has not run on GitHub yet: it sits under `hawkbell/`, where GitHub does not look for workflows (see the note at its top). Run the targets locally.

Unit tests must not use the network or Docker, must write nothing outside `t.TempDir()`, and skip (rather than fail) what needs root. They are table-driven and include hostile input (huge, deeply nested, invalid UTF-8, path traversal, symbolic links, FIFOs where relevant): every input hawkbell reads (hook stdin, transcripts, configuration, command lines, rule packs) is attacker-controlled somewhere. A new parser or reader comes with tests of that kind.

To run `hawkbell hook` by hand, point `HAWKBELL_SPOOL` at a scratch directory. Use one that does not exist yet (the hook creates it with mode 0700), or one you own with mode 0700. On Linux and macOS a directory that another account owns, or that has group or other permission bits, is refused: the records are dropped and the hook still exits 0 (`checkPrivate` in `internal/spool/os_unix.go`). Changing `HOME` is not enough. On Linux and macOS the hook takes the home directory from the account database (`/etc/passwd` on Linux, Open Directory on macOS). It reads `$HOME` only when the account has no entry there or its home is not an existing directory (`CurrentUser` in `internal/platform/users_unix.go`). On Windows it never reads `HOME`: it takes the profile directory from the registry's ProfileList entry for the account, then from the process token, and only then from `%USERPROFILE%` (`currentIdentity` in `internal/platform/users_windows.go`). With only `HOME` changed, the hook writes to `<data_dir>/spool/<uid>/` when that directory exists, is yours and has mode 0700, and otherwise to the fallback spool in your real home (`~/.local/state/hawkbell/spool` on Linux); either way it deletes your own expired files from that fallback spool (`Locate` in `internal/spool/prune.go`). While `HAWKBELL_SPOOL` is set, the hook neither writes to the home nor deletes from it. On Linux this was run on 2026-11-12, with `HOME` set to a scratch directory in a private mount namespace: the record went to the spool in the account's real home and the scratch directory stayed empty. macOS and Windows are read from the code.

Some files are generated, and their tests fail until they are regenerated:

| Change | Regenerate | Checked by |
|---|---|---|
| `internal/event` (the record types), the profile names in `internal/privacy/policy.go`, or the fields the skeleton writers set (`skeleton` in `internal/sink/shrink.go`, `skeleton` and `buildSkeleton` in `internal/privacy/emit.go`) | `go test ./internal/event -run TestSchema -update` (writes `docs/schema/event.schema.json` and the field reference in `docs/EVENTS.md`); a new field without a doc comment also needs a note in `fieldNotes` (`internal/event/schema_test.go`), and a new profile an entry in `neverWritten` there | `go test ./internal/event`, which also validates `docs/schema/examples/*.ndjson` |
| record shapes the binary writes | `sudo env "PATH=$PATH" docs/schema/examples/regen.sh`, then update the examples quoted in `docs/EVENTS.md` | same |
| `internal/rules/packs/*.yaml`, `internal/rules/lists.yaml` | `go generate ./internal/rules` (writes `packs/embedded.cache`) | `go test ./internal/rules` |
| the shipped packs | the catalogue in `docs/RULES.md` (jq program shown there) | review |
| `go.mod` (a dependency added, removed or bumped) | `go run ./tools/licensegen -repo . -out THIRD_PARTY_LICENSES`; it stops on a license text it has not seen, so read the new text and extend its reviewed table, and `moduleLicenses` in `cmd/hawkbell/version.go` | `make licenses-check` and `go test ./cmd/hawkbell` |

## Detection rules

Rules are the most useful contribution and the easiest to get wrong. The language, the workflow and the precision rules for the shipped packs are in [docs/RULES.md](docs/RULES.md). In short:

1. Write the rule in the relevant pack under `internal/rules/packs/` (or try it first in a directory of your own with `--dir`), with framework tags, references, false positives, a remedy, at least one positive and two negative inline tests built from benign look-alikes.
2. `go generate ./internal/rules`, then `make rules` (lint errors fail; every inline test must pass):

   ```
   $ make rules
   ...
   140 rules: 0 error(s), 58 warning(s)
   dist/hawkbell rules test
   956 tests over 140 rules, 0 failed
   ```

3. Measure it, do not assert it. Add attack scenarios and benign look-alikes under `bench/scenarios/` and run the scenario benchmark (`make bench`, or `go run ./internal/bench/cmd/benchrun -scenarios bench/scenarios -out <dir>`); if you can, replay real agent sessions you are allowed to use (the command is in the "Reproducing" section of `bench/results/benign-replay.md`). Report false positives with the rule id and a synthetic reproduction.
4. Shell rules match parsed facts (`shell.*`, `any_command`), never command text: lint rejects text matching on `target.command`. If the fact you need does not exist, the fix belongs in `internal/shellx` or `internal/features`.

## Credential literals

Never commit a credential in a provider's real format, not even a fake one: test fixtures that matched provider formats have been rejected by push protection, and a scanner cannot tell a fixture from a leak. This covers AWS access key ids (`AKIA`/`ASIA` followed by 16 characters) and 40-character secret access keys, GitHub tokens (`ghp_`, `gho_`, `github_pat_` at full length), Anthropic, OpenAI and Slack token formats, PEM private key blocks, and JWTs with real-looking signatures.

- In Go tests, build such values at run time from a prefix and seeded random characters, as `internal/discovery/fixture_test.go` (`"AKIA" + randString(...)`) and `internal/privacy/canary_test.go` do.
- In YAML, Markdown and fixtures, use a generic high-entropy secret in a `password=`, `token=` or `Bearer` context, which the classifiers still detect, or a visibly broken form.
- Check before you push:

  ```
  grep -rnE \
    -e 'A(KIA|SIA)[0-9A-Z]{16}' \
    -e 'aws_secret_access_key *[=:] *[A-Za-z0-9/+]{40}' \
    -e 'gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}' \
    -e 'sk-ant-[a-z]+0[0-9]-[A-Za-z0-9_-]{40,}|sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ' \
    -e 'xox[abposr]-[0-9A-Za-z-]{20,}|xapp-[0-9]-[0-9A-Za-z-]{20,}' \
    -e 'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}' \
    -e '-----BEGIN [A-Z ]*PRIVATE KEY' \
    <changed paths>
  ```

  It must print nothing. One pattern per format above: AWS key ids and `aws_secret_access_key` assignments (a 40-character secret under another name is not caught), GitHub tokens, Anthropic and OpenAI keys, Slack tokens, JWTs and PEM private key headers. Except for the PEM header, they match full-length values only, so a prefix with a short or run-time tail (`"sk-ant-api03-" + rnd(...)`) passes. Over every file of the tree that git does not ignore it printed nothing on 2026-12-10 (a built binary, which git ignores, matches: its string data runs the classifiers' token prefixes together with neighbouring strings).

The same goes for real data: no real prompts, transcripts, hostnames or user names in fixtures or bug reports.

## End-to-end tests

The end-to-end suites live in `test/e2e`, behind the `e2e` build tag, and run real processes. Each gated suite skips (with the reason) unless its environment variable is set and what it needs is present. The `go test` suites run on Linux and, run on their own, write nothing outside `t.TempDir()`, Docker and the Go caches. Two exceptions: `deploy/fleet/verify.sh` is not a `go test` suite and changes a live Fleet server for the length of the run (it applies content and deletes it again, and writes its work files under `$WORK`); and when `verify.sh` runs the Fleet harness, the harness writes to the paths `verify.sh` gives it (`HAWKBELL_FLEET_OUT`, `HAWKBELL_FLEET_DB`; see the header of `test/e2e/fleet_test.go`).

| Suite | Command | Needs |
|---|---|---|
| CLI: build the binary, install user hooks into a fake home, pipe real-shaped hook payloads through the installed command, run the daemon, check outbox, local ring, state database and `hawkbell doctor --json`; one hook call made while the test holds the spool's lock must land in the stream's `-unlocked-` file and not be counted as lost; a daemon that does not stop is stopped with SIGQUIT, which writes its goroutines to the log; `ci exec`; osquery extension dispatch; process findings for two containers. As root also the `TestCLIDaemon*` tests, in a private mount, PID and network namespace (`/root` and `/home` empty, `/etc` an overlay): `privacy.exclude` by path, by repository and across a restart; prompt words never shipped; `[WITHHELD]` evidence; SIGKILL of the daemon right after a finding; doctor's `hook_errors` and `otlp` checks; a state database with damaged pages (doctor fails, the daemon moves the file to `state.db.damaged`, refills a new one from the outbox and counts `state.damaged`, doctor then warns); the heartbeat written at a stop counts hook errors recorded since the last spool poll, and the next start does not count them again. About 2 minutes as root (116 s, 13 tests, on 2026-12-10) | `make e2e` (`go test -tags e2e ./test/e2e -run CLI -count=1 -v`); `HAWKBELL_E2E_BIN=<binary>` runs the `TestCLIDaemon*` tests against a binary built elsewhere | Linux. As root the daemon sees the whole machine read-only. The `TestCLIDaemon*` tests need root, `unshare`, `nsenter` and overlayfs and skip without them, so CI (not root) skips them. |
| Fluent Bit: tags and event time per stream, the kill test (output down, restart, 5,000 of 5,000 delivered), head-of-line blocking with one-input and memory-buffered controls, rejected chunks kept, HTTP 400/401/413/503, a lost tail database, a tail database locked by `db.locking: true`, API start-up timing, an oversized record, records dated year 1, 1970, 2099 and 9999 through the daemon (delivered with their own `ts` as event time), the Kubernetes fragment (CRI and Docker framed logs, lines that are not records, restarts), a restart with records waiting in every other `rewrite_tag` emitter, with no "emitter cycle detected" line in Fluent Bit's log, the no-binary rung against the http, splunk and opentelemetry outputs over TLS; with `HAWKBELL_E2E_ELASTICSEARCH=<image>` also the Elasticsearch fragment with and without its index template. About 8 minutes (on 2026-12-10: 459 s for 14 tests without Elasticsearch, 494 s with it) | `HAWKBELL_E2E_FLUENTBIT=1 go test -tags e2e ./test/e2e -run FluentBit -v -timeout 20m` (go test stops a run after 10 minutes by default) | Docker and the `fluent/fluent-bit:5.2.0` image present locally, or the image `HAWKBELL_E2E_FLUENTBIT_IMAGE` names (the tests never pull). For the Elasticsearch test, an Elasticsearch 8 image present locally and about 1.5 GB of memory (its data is on a tmpfs). |
| Containers and packages: the Kubernetes node sensor in Docker (`--pid=host`, two capabilities, planted symlinks refused) on a data volume owned as a kubelet makes it (a tmpfs owned by root, mode 0777), in-image hook mode, the image of `deploy/kubernetes/in-image/Dockerfile.example` on three volume layouts (no volume; a read-only root with an emptyDir-like volume; the same with `fsGroup`), and with `data_dir` on the mount point, where the container must stop; deb and rpm install, upgrade, remove and purge | `HAWKBELL_E2E_CONTAINER=1 go test -tags e2e ./test/e2e -run 'Container\|Package' -v` | Docker with `mirror.gcr.io/library/redis:7` (and `mirror.gcr.io/library/rockylinux:9` for rpm) present locally, the Dockerfile's base images; nfpm (`HAWKBELL_NFPM` or on `PATH`) for the package tests, which skip without it; root for the ptrace probe. |
| Fleet harness: generated Fleet content, state databases written through the daemon's writer, the Fleet install scripts in a container | `HAWKBELL_E2E_FLEET=1 go test -tags e2e ./test/e2e -run Fleet -v` | Docker with `mirror.gcr.io/library/redis:7` for the install scripts. |
| Fleet, live: applies the content to a running Fleet server, runs every `hawkbell_*` table and policy as a live query on an enrolled osquery host, restores the server's agent options | `deploy/fleet/verify.sh` (read its header first: it lists the environment variables, such as `FLEET_HOST` and `HAWKBELL_BIN`). The output of a run is `deploy/fleet/VERIFIED.md`; its last full run (run D2, 2026-12-11) passed 336 of 336 checks on both tiers and exited 0. Since a change on 2026-11-12 it exits nonzero when a check fails or the restored agent options differ from the saved copy (`TestVerifyShExitStatus`); runs recorded before that change exited 0 whatever the count, and the live runs of 2026-12-11 exited 1 with failed checks and 0 without ([deploy/fleet/VERIFIED.md](deploy/fleet/VERIFIED.md#final-runs-on-the-repaired-tree-2026-12-11)). | A Fleet server you may change temporarily, `fleetctl` logged in, one enrolled osquery host; Go and `jq` on the machine that runs it (it builds its state databases with the Fleet harness above). It never runs `fleetctl gitops` for real and deletes what it applied. |
| Real agent: a real Claude Code process (`claude -p`) against a local stand-in for the model API, with the hooks `hawkbell hooks install` registered, the daemon, Fluent Bit when available, then guard mode; a `.env` read with the Read tool and then sent with `curl` (HB-EXFIL-001); and, with Claude Code 2.1.332 or later, the shell commands of a project slash command and a project skill refused through `PreSkillShellCommand` in guard mode | `HAWKBELL_E2E_AGENT=1 go test -tags e2e ./test/e2e -run RealAgent -v` | Linux, root (private mount, PID and network namespaces: the agent reaches only the local stand-ins on the namespace's loopback), `unshare`, `nsenter`, `curl`, overlayfs, Claude Code and node (`HAWKBELL_E2E_CLAUDE`, `HAWKBELL_E2E_NODE`, `PATH` or `/opt/node22/bin`) not installed under `/root` or `/home`; Docker and the `fluent/fluent-bit:5.2.0` image present locally for the optional Fluent Bit step. No model API key: the model is a local stand-in. |

`make e2e-container` runs the container, package, Fluent Bit and Fleet-script suites together. Results of these suites on real software are kept as hand-written run records: `deploy/fluent-bit/VERIFIED.md`, `deploy/fleet/VERIFIED.md`, `deploy/kubernetes/VERIFIED.md`, `test/e2e/REAL-AGENT.md`, and the run-log sections of `packaging/README.md` for the deb and rpm package suites. No command regenerates them. When your change affects one, rerun the suite and append a dated rerun section with the commands and results (as the "Rerun after the rename (2026-11-12)" sections do); do not rewrite earlier sections.

## Code and documentation conventions

- Pure Go, `CGO_ENABLED=0`, building for all six release platforms. Adding a module dependency needs a discussion first: the allowed set is pinned in `go.mod` and kept small on purpose (the hook is a process per tool call, and every linked package's initialisation costs every invocation).
- Treat every input as hostile: bound sizes, depth and time; never follow symbolic links out of the tree being read; open with no-follow and non-blocking flags and check the type and owner on the descriptor; never execute a discovered binary or start an MCP server; never build a file name from an untrusted id without hashing it; never panic across a package boundary.
- Never emit secret values. Names of variables and headers are fine. A digest of content is keyed (HMAC with the tenant key) or not written at all.
- The hook must never break the agent: no stderr output, exit 0, bounded time (see `go doc ./internal/hookcmd`).
- Comments explain why (the constraint), not what. No stubs for behaviour a feature promises: return an explicit "unsupported" result and document it.
- Documentation states what the code does. Run a command before you document it and paste its real output; give measured numbers with their conditions; cite the source for any claim about another project; mark anything you could not verify. Records and examples in the docs come from the binary, never from an editor.
