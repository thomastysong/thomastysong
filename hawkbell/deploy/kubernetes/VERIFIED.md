# deploy/kubernetes: verification record

Four dated records, oldest first; each describes the tree as it was that
day and was left as recorded.

| Date | What ran | Where |
|---|---|---|
| 2026-11-12 | the manifests under Docker, before the rename | "Results" |
| 2026-11-12 | the same after the rename | "Rerun after the rename" |
| 2026-11-27 | the manifests of commit 1e07b36 under a real kubelet | "Under a kubelet" |
| 2026-12-10 | the manifests as changed after that run, under Docker only | "After the changes, under Docker" |

**The manifests in their present form have not run under a kubelet.** The
kubelet run found that the DaemonSet of commit 1e07b36 did not start; what
it then verified, it verified with one line of the ConfigMap changed by
hand. That change and three others were made in the tree afterwards and
were checked under Docker, with the data volume owned as a kubelet makes
it. The first two records mounted the data volume owned by the sensor's
own uid (`--tmpfs ...:uid=65532,gid=65532,mode=0700`), which is why they
passed.

Recorded before the rename from the working name spoor to hawkbell: commands, paths and names below use the old name.

Captured 2026-11-12 (re-run after the review fixes: the seccomp profile,
the hook selection on upgrade, the deb deconfigure and abort paths) from

```
SPOOR_E2E_CONTAINER=1 SPOOR_NFPM=<nfpm v2.49.0> go test -tags e2e ./test/e2e -run 'TestContainer|TestPackage' -v -count=1
...
--- PASS: TestContainerNodeSensor (18.88s)
    --- PASS: TestContainerNodeSensor/image (0.67s)
    --- PASS: TestContainerNodeSensor/refuses_to_start_without_both_capabilities (1.09s)
    --- PASS: TestContainerNodeSensor/capabilities_are_effective_for_the_non-root_sensor (0.00s)
    --- PASS: TestContainerNodeSensor/finds_the_in-container_agent_and_attributes_it (0.56s)
    --- PASS: TestContainerNodeSensor/container_scan_refuses_planted_symlink_escapes (0.25s)
    --- PASS: TestContainerNodeSensor/seccomp_profile_stops_ptrace-class_control_of_root_processes (0.94s)
    --- PASS: TestContainerNodeSensor/shipped_ConfigMap_configuration_runs (0.85s)
    --- PASS: TestContainerNodeSensor/no_new_privs_(observation) (0.46s)
--- PASS: TestContainerInImageHookMode (5.77s)
--- PASS: TestPackageDeb (16.99s)
--- PASS: TestPackageRPM (5.04s)
```

(The tests ran one at a time; the image build from the Dockerfile reused
BuildKit's cache, a cold build takes about 70 s more.) The deb and rpm
results are in `packaging/README.md`.

## Test bed and what it is not

Docker 29.9.2 (BuildKit, runc, overlayfs storage), cgroup v1 with the
cgroupfs driver, Linux 6.18 (a Firecracker VM), no AppArmor and no SELinux.
No kubelet, containerd CRI or CRI-O: the DaemonSet's pod spec was reproduced
with `docker run` flags that the test derives from `daemonset.yaml` itself
(`--pid=host`, `--user 65532:65532`, `--cap-drop ALL --cap-add SYS_PTRACE
--cap-add DAC_READ_SEARCH`, `--read-only`, a tmpfs for the emptyDir, the
ConfigMap's `spoor.yaml` mounted read-only at `/etc/spoor`, and the
`Localhost` seccomp profile as `--security-opt
seccomp=seccomp/node-sensor.json`). Every sensor run below is under that
profile; Docker's default profile was used only for the comparison in the
seccomp section. Not tested: cgroup v2 and private cgroup
namespaces (containerd's default for non-privileged pods on cgroup v2),
AppArmor/SELinux, user-namespaced pods, Kubernetes' own handling of
`allowPrivilegeEscalation` and capabilities.

The manifests were checked against the Kubernetes 1.31.0 API schemas (not
applied to a cluster):

```
kubeconform -strict -summary -kubernetes-version 1.31.0 namespace.yaml configmap.yaml daemonset.yaml
Summary: 4 resources found in 3 files - Valid: 4, Invalid: 0, Errors: 0, Skipped: 0
```

That run predates the change of `seccompProfile` from `RuntimeDefault` to
`Localhost` with `localhostProfile` (PodSecurityContext fields since
Kubernetes 1.19); it was not repeated because kubeconform is not installed
where the fixes were made.

The image was built by the test from the repository's `Dockerfile` with the
module vendored into a copy of the build context (no network in the build),
on `mirror.gcr.io/library/golang:1.26-bookworm` and
`gcr.io/distroless/static-debian12:nonroot`, both pinned by digest.

## Results

### File capabilities survive into the image (they do)

The question was whether `setcap`-style file capabilities written in the
build stage survive `COPY --from` into the final image. They do, with
BuildKit's COPY: the layer's tar entry for `usr/bin/spoor` carries the
attribute, and the running process has the capabilities.

```
EVIDENCE image layer usr/bin/spoor SCHILY.xattr.security.capability=0100000204000800000000000000000000000000 (want 0100000204000800000000000000000000000000: cap_dac_read_search,cap_sys_ptrace=ep)
EVIDENCE sensor process (host pid 23902): Uid="65532\t65532\t65532\t65532" CapPrm=0000000000080004 CapEff=0000000000080004 CapBnd=0000000000080004 CapAmb=0000000000000000 NoNewPrivs=0
```

`0x80004` is bit 2 (`CAP_DAC_READ_SEARCH`) and bit 19 (`CAP_SYS_PTRACE`)
and nothing else. The attribute value is byte for byte what `setcap
cap_dac_read_search,cap_sys_ptrace=ep` writes (libcap 2.66;
`packaging/container/filecap/filecap_test.go`). Not tested: other image
builders (kaniko, buildah, the legacy Docker builder) and registries that
re-pack layers; check `CapEff` of the running sensor after changing either.

### Without both capabilities the binary does not start

```
EVIDENCE docker run  <image> version -> err=exit status 255 output="exec /usr/bin/spoor: operation not permitted"
EVIDENCE docker run --cap-drop ALL --cap-add SYS_PTRACE <image> version -> err=exit status 255 output="exec /usr/bin/spoor: operation not permitted"
EVIDENCE docker run --cap-drop ALL --cap-add DAC_READ_SEARCH <image> version -> err=exit status 255 output="exec /usr/bin/spoor: operation not permitted"
```

The kernel refuses to execute a binary whose effective file capabilities it
cannot grant in full. Consequence: the image is only for the node sensor; in
other images use the bare binary (`--target binary` or the release
download).

### The sensor finds an agent in another container and attributes it

Workspace container (`mirror.gcr.io/library/redis:7`): account `dev` (uid
1000) with a 0700 home; a fake Claude Code (bash copied to
`~/.local/bin/claude`) running as uid 1000 with
`--dangerously-skip-permissions`, whose child carries `CLAUDECODE` and
`CLAUDE_CODE_SESSION_ID`. Sensor: the configuration from `configmap.yaml`
with `privacy.profile` switched to `standard` so that process activity is
shipped and can be inspected.

```
EVIDENCE agent.process.start: agent=claude-code pid=23749 user.id=1000 exe=/home/dev/.local/bin/claude flags=[--dangerously-skip-permissions] container=map[id:8ee32d1b0f59de327ccfd0dba628fe04836b35cfc0defa64f9c7f3c743f4e46d runtime:docker]
EVIDENCE process.exec of the agent's child: session.id=s-e2e-ed78e69afe51 env_markers=[CLAUDECODE CLAUDE_CODE_SESSION_ID] container.id=8ee32d1b0f59de327ccfd0dba628fe04836b35cfc0defa64f9c7f3c743f4e46d integrity=user
```

The container id is the workspace container's full id (from
`/proc/<pid>/cgroup`, cgroup v1 `docker/<id>`). The session id and markers
come from `/proc/<pid>/environ` of a uid-1000 process, which a uid-65532
process can read only with `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`.
Records are `integrity: user` because the daemon decides integrity by uid 0,
not by capabilities (see "Gaps").

### The seccomp profile takes away ptrace-class control of root processes

Review finding: with `hostPID` and an effective `CAP_SYS_PTRACE`, a
uid-65532 process can attach to any root process on the node under the
runtime's default seccomp profile, so "a non-root sensor cannot write
root-owned files" was not true of a compromised sensor. The test builds a
small static probe, gives it exactly the sensor's file capabilities with
`packaging/container/filecap`, and runs it with the sensor's docker flags
against the workspace container's main process (uid 0), once with Docker's
default profile and once with `seccomp/node-sensor.json`:

```
EVIDENCE probe with the sensor's uid and file capabilities, hostPID, Docker's default seccomp profile, against root pid 23687: Uid=65532 65532 65532 65532 CapEff=0000000000080004 environ_read=ok mem_open_write=EACCES mem_open_read=ok ptrace_attach=ok process_vm_writev=ok process_vm_readv=ok pidfd_getfd=ok kcmp=ok
EVIDENCE same probe under deploy/kubernetes/seccomp/node-sensor.json: Uid=65532 65532 65532 65532 CapEff=0000000000080004 environ_read=ok mem_open_write=EACCES mem_open_read=ok ptrace_attach=EPERM process_vm_writev=EPERM process_vm_readv=EPERM pidfd_getfd=EPERM kcmp=EPERM
```

Under the default profile the probe attached to the root process and read
its registers, and `process_vm_writev` and `pidfd_getfd` passed the kernel's
access check (zero-length calls: nothing was written or taken). Under the
profile all five calls fail with `EPERM`, while the reads the sensor relies
on still work (`environ`, `/proc/<pid>/mem` for reading). Opening
`/proc/<pid>/mem` for writing fails on file permissions under both
(`EACCES`). The sensor itself ran under the profile in every other test
here and attributed the in-container agent as before.

### A confined scan of the container root refuses planted escapes

`spoor scan --host-root /proc/<workspace pid>/root --json`, run inside the
sensor container as uid 65532. Planted in the workspace, all pointing at
files that exist only in the sensor container (`/etc/spoor/canary.json`,
`settings.json`, `mcp-config.json`, each declaring an MCP server named
`canary-<nonce>`):

| link | kind |
|---|---|
| `/etc/claude-code/managed-mcp.json -> /etc/spoor/canary.json` | absolute file link |
| `~/.cursor/mcp.json -> ../../../../../../etc/spoor/canary.json` | relative `..` escape |
| `~/proj/.mcp.json -> /proc/self/root/etc/spoor/canary.json` | magic link |
| `~/.gemini -> /etc/spoor` | directory link |
| `~/.copilot -> /proc/<sensor's host pid>/root/etc/spoor` | directory link through the sensor's own root |

```
EVIDENCE scan of /proc/<workspace pid>/root as uid 65532: files=3 denied=12 skipped=3 errors=0; canary-ed78e69afe51 absent from the output
EVIDENCE ledger: skipped (symbolic link not followed): /etc/claude-code/managed-mcp.json
EVIDENCE ledger: skipped (symbolic link not followed): /home/dev/.cursor/mcp.json
EVIDENCE ledger: skipped (symbolic link not followed): /home/dev/proj/.mcp.json
EVIDENCE ledger: paths refused below the directory links (denied, path resolves outside its root): map[.copilot:4 .gemini:7]
EVIDENCE positive control: mcp_server legit-ed78e69afe51 from ~/.claude.json user=map[id:1000 name:dev]; agent Claude Code at ~/.local/bin/claude; container stamped on the records: <nil>
EVIDENCE observation: a root-owned regular file inside the account's home (~/.factory/mcp.json) was read (mcp_server rootowned-ed78e69afe51); discovery does not require the file owner to equal the account
```

The positive control shows the scan really reads the container: a 0600
`~/.claude.json` in a 0700 home, as uid 65532. Two observations, not
failures of the test: the scan's records carry no `container` field, and a
root-owned file inside the account's home is read (an account cannot create
such a file itself; the Addendum's owner rule is about the transcript
harvester, which does not exist yet).

### The shipped ConfigMap configuration runs

Unmodified `configmap.yaml` configuration, `SPOOR_HOST_ID` set as the
downward API would set it:

```
EVIDENCE docker stop (SIGTERM): <nil> spoor-e2e-shipped-ed78e69afe51 exit code 0 after 200ms
EVIDENCE shipped config: 2 heartbeat(s), last at shutdown: host.id=node-e2e-ed78e69afe51 surfaces=map[hooks:ok/ outbox:ok/ processes:degraded/exec_source_poll scan:disabled/config transcripts:disabled/config]
```

No activity record was shipped (minimal profile). `processes` is
`degraded/exec_source_poll`: without the host network namespace the process
connector does not deliver, so the monitor polls.

### no_new_privs (observation only)

```
EVIDENCE with no-new-privileges (allowPrivilegeEscalation: false) under Docker: NoNewPrivs=1 CapPrm=0000000000080004 CapEff=0000000000080004
```

Docker's runc put the added capabilities in the process's permitted set
before exec, and no_new_privs limits exec to what the process already had,
so the sensor kept both. This is runtime behaviour, not something the
manifest relies on: it keeps `allowPrivilegeEscalation: true`. Not tested
with containerd's or CRI-O's runtime handling.

### In-image hook mode

```
EVIDENCE in-image hook "/usr/local/bin/spoor hook --agent claude-code": err=<nil> stdout="" stderr=""
EVIDENCE in-image detection on container stdout: type=detection.finding rule=SPR-EXEC-001 severity=high user=map[id:1000 name:dev] integrity=user
```

Layout of `in-image/Dockerfile.example` (managed hooks registered by root,
`/var/lib/spoor` owned by uid 1000, `spoor-entrypoint.sh` starting the
daemon as uid 1000), a `PreToolUse` payload with `curl ... | sh` piped
through the command the managed hook file registers. The hook printed
nothing; the detection appeared on the container's stdout (`docker logs`).

## Gaps found (reported to the integrator)

- `spoor run` decides "privileged" by uid 0, so the node sensor logs "not
  running privileged: only this account's agents are visible" and stamps
  `integrity: user`, although with the two capabilities it sees every
  account's agents (shown above).
- No harvester for transcripts inside containers, no `procs_unreadable`
  counter, no automatic container-root scans; `spoor scan --host-root
  /proc/<pid>/root` does not stamp `container` on its records.
- `host.name` is the pod's hostname.

## Rerun after the rename (2026-11-12)

This section was run after the rename, with the hawkbell code and the
renamed manifests, Dockerfile and packaging; names below are the new ones.
Same test bed as above (Docker 29.9.2, cgroup v1, Linux 6.18, the same base
images by digest). The tree was the uncommitted rename on top of commit
253369f. The image was built by the test from the repository's
`Dockerfile`.

```
HAWKBELL_E2E_CONTAINER=1 HAWKBELL_NFPM=<nfpm v2.49.0> go test -tags e2e ./test/e2e -run 'TestContainer|TestPackage' -v -count=1
--- PASS: TestContainerNodeSensor (11.65s)
    --- PASS: TestContainerNodeSensor/image (0.63s)
    --- PASS: TestContainerNodeSensor/refuses_to_start_without_both_capabilities (0.97s)
    --- PASS: TestContainerNodeSensor/capabilities_are_effective_for_the_non-root_sensor (0.00s)
    --- PASS: TestContainerNodeSensor/finds_the_in-container_agent_and_attributes_it (0.56s)
    --- PASS: TestContainerNodeSensor/container_scan_refuses_planted_symlink_escapes (0.22s)
    --- PASS: TestContainerNodeSensor/seccomp_profile_stops_ptrace-class_control_of_root_processes (0.89s)
    --- PASS: TestContainerNodeSensor/shipped_ConfigMap_configuration_runs (0.80s)
    --- PASS: TestContainerNodeSensor/no_new_privs_(observation) (0.41s)
--- PASS: TestContainerInImageHookMode (1.98s)
--- PASS: TestPackageDeb (10.18s)
--- PASS: TestPackageRPM (4.76s)
PASS
ok  	github.com/thomastysong/thomastysong/hawkbell/test/e2e	28.572s
```

4 tests and 8 subtests, all passed, 0 failed, 0 skipped (the ptrace probe
ran: the tests ran as root). The test removed its image and its
`hawkbell-e2e-*` containers. The deb and rpm results are in
`packaging/README.md`.

Evidence lines:

```
EVIDENCE image layer usr/bin/hawkbell SCHILY.xattr.security.capability=0100000204000800000000000000000000000000 (want 0100000204000800000000000000000000000000: cap_dac_read_search,cap_sys_ptrace=ep)
EVIDENCE docker run  <image> version -> err=exit status 255 output="exec /usr/bin/hawkbell: operation not permitted"
EVIDENCE docker run --cap-drop ALL --cap-add SYS_PTRACE <image> version -> err=exit status 255 output="exec /usr/bin/hawkbell: operation not permitted"
EVIDENCE docker run --cap-drop ALL --cap-add DAC_READ_SEARCH <image> version -> err=exit status 255 output="exec /usr/bin/hawkbell: operation not permitted"
EVIDENCE sensor process (host pid 29059): Uid="65532\t65532\t65532\t65532" CapPrm=0000000000080004 CapEff=0000000000080004 CapBnd=0000000000080004 CapAmb=0000000000000000 NoNewPrivs=0
EVIDENCE agent.process.start: agent=claude-code pid=28905 user.id=1000 exe=/home/dev/.local/bin/claude flags=[--dangerously-skip-permissions] container=map[id:0d2345d1e88653a721da6a8ca3b283d165957555a32dcbd25628d6772d2e982e runtime:docker]
EVIDENCE process.exec of the agent's child: session.id=s-e2e-7c3a65bc5143 env_markers=[CLAUDECODE CLAUDE_CODE_SESSION_ID] container.id=0d2345d1e88653a721da6a8ca3b283d165957555a32dcbd25628d6772d2e982e integrity=root
EVIDENCE scan of /proc/<workspace pid>/root as uid 65532: files=3 denied=12 skipped=3 errors=0; canary-7c3a65bc5143 absent from the output
EVIDENCE ledger: skipped (symbolic link not followed): /etc/claude-code/managed-mcp.json
EVIDENCE ledger: skipped (symbolic link not followed): /home/dev/.cursor/mcp.json
EVIDENCE ledger: skipped (symbolic link not followed): /home/dev/proj/.mcp.json
EVIDENCE ledger: paths refused below the directory links (denied, path resolves outside its root): map[.copilot:4 .gemini:7]
EVIDENCE positive control: mcp_server legit-7c3a65bc5143 from ~/.claude.json user=map[id:1000 name:dev]; agent Claude Code at ~/.local/bin/claude; container stamped on the records: map[id:0d2345d1e88653a721da6a8ca3b283d165957555a32dcbd25628d6772d2e982e runtime:docker]
EVIDENCE observation: a root-owned regular file inside the account's home (~/.factory/mcp.json) was read (mcp_server rootowned-7c3a65bc5143); discovery does not require the file owner to equal the account
EVIDENCE probe with the sensor's uid and file capabilities, hostPID, Docker's default seccomp profile, against root pid 28863: Uid=65532 65532 65532 65532 CapEff=0000000000080004 environ_read=ok mem_open_write=EACCES mem_open_read=ok ptrace_attach=ok process_vm_writev=ok process_vm_readv=ok pidfd_getfd=ok kcmp=ok
EVIDENCE same probe under deploy/kubernetes/seccomp/node-sensor.json: Uid=65532 65532 65532 65532 CapEff=0000000000080004 environ_read=ok mem_open_write=EACCES mem_open_read=ok ptrace_attach=EPERM process_vm_writev=EPERM process_vm_readv=EPERM pidfd_getfd=EPERM kcmp=EPERM
EVIDENCE docker stop (SIGTERM): <nil> hawkbell-e2e-shipped-7c3a65bc5143 exit code 0 after 200ms
EVIDENCE shipped config: 2 heartbeat(s), last at shutdown: host.id=node-e2e-7c3a65bc5143 surfaces=map[hooks:ok/ outbox:ok/ processes:degraded/exec_source_poll scan:disabled/config transcripts:disabled/config]
EVIDENCE with no-new-privileges (allowPrivilegeEscalation: false) under Docker: NoNewPrivs=1 CapPrm=0000000000080004 CapEff=0000000000080004
EVIDENCE in-image hook "/usr/local/bin/hawkbell hook --agent claude-code": err=<nil> stdout="" stderr=""
EVIDENCE in-image detection on container stdout: type=detection.finding rule=HB-EXEC-001 severity=high user=map[id:1000 name:dev] integrity=user
```

Compared with the run above: the file capability attribute, the refusals
without both capabilities, the sensor's capability sets, the scan counts
(files 3, denied 12, skipped 3, errors 0, canary absent, the same three
skipped links and `.copilot:4 .gemini:7`), every seccomp probe result, the
shipped configuration's heartbeats and surfaces, no_new_privs and the
in-image detection (now `HB-EXEC-001`) are the same. Two lines differ, and
neither difference comes from the rename: both come from code committed
after that run (commit e301ffd, 08:53, which added
`internal/platform/caps.go` and `cmd/spoor/scancontainer.go`) and close two
of the gaps listed above:

- the agent child's `process.exec` record is now `integrity=root` (was
  `user`): the daemon counts uid 65532 with both capabilities effective as
  privileged for reading;
- the container-root scan now stamps `container` on its records (was
  `<nil>`).

The two gap bullets above and the sentence "Records are `integrity: user`"
describe the earlier run and were left as recorded.

Not rerun: `kubeconform` (not installed here, as noted above).

## Under a kubelet (2026-11-27, commit 1e07b36)

The built release was run on a single-node Kubernetes cluster, twice: the
second run repeated the first from copies of its scripts and added
controls. The cluster was removed afterwards. The scripts and logs of the
two runs are not part of the source tree; the numbers below are the ones
they recorded.

### Test bed

kind v0.29.0 with the node image `mirror.gcr.io/kindest/node:v1.33.1`:
Kubernetes 1.33.1, containerd 2.1.1, runc 1.3.0, libseccomp 2.5.4, one
node, cgroup v1 with the systemd cgroup driver, Linux 6.18.44 (the same
VM as above), no AppArmor, SELinux not enabled. kind needed containerd's
`restrict_oom_score_adj = true` because the VM has no `CAP_SYS_RESOURCE`.
The image was the repository `Dockerfile` at 1e07b36, built from a
vendored copy of the commit (`hawkbell 0.0.0-dev (1e07b36463e2...)`; 39.2
MB in Docker, 10.4 MB in containerd) and loaded into the node with
`docker save` and `ctr images import`.

### What did not work at that commit

1. **The DaemonSet did not start.** `kubectl apply -k .` as committed:
   restartCount 3 within 45 s, exit code 1 each time,
   `chmod /var/lib/hawkbell: operation not permitted`. The kubelet creates
   an `emptyDir` owned by root with mode 0777, and the daemon sets the mode
   of its data directory, which only the owner may do. With `data_dir:
   /var/lib/hawkbell/data` in the ConfigMap the pod was Ready within
   seconds with 0 restarts. Outside the cluster, `docker run` with
   `--tmpfs /var/lib/hawkbell:uid=0,mode=0777` (or `gid=65532,mode=2777`)
   failed the same way.
2. **The in-image daemon did not start on a mounted volume, silently.** A
   pod from the `in-image/Dockerfile.example` layout with a read-only
   root, an `emptyDir` at `/var/lib/hawkbell` and `fsGroup`: the daemon
   stopped at start for the same reason, the pod stayed Ready, and no
   finding was written. With `data_dir` in a subdirectory it worked, with
   and without `fsGroup`.
3. **The Fluent Bit fragment parsed nothing.**
   `deploy/fluent-bit/kubernetes.yaml` as committed routed 0 of 16 log
   lines by kind (0 of 44 in the second run): it parsed the key
   `message`, and the `cri` parser stores the line in `log`. With
   `key_name: log`, 13 of 13 stdout records (41 of 41 in the second run)
   were parsed and routed by kind, with the tail database on a hostPath,
   and the 3 stderr lines stayed on the input tag.
4. **The sensor lost its place on a full node.** No `priorityClassName`.
   2,900m of the node's 4,000m allocatable CPU was unrequested; after a
   tenant pod took it, a rollout of the DaemonSet left desired 1, ready 0,
   unavailable 1, the new sensor pod Pending and the tenant pod running.
   With `priorityClassName: system-node-critical` the sensor preempted it.
5. **One pod's finding hid the same finding from another pod.** Two pods
   on the node, same uid and agent, no session id: pod B's install-script
   agent started 8 s after pod A's and its `curl | sh` 6 s after: 4
   findings for pod A (2 critical alerts, 2 high findings), 0 for pod B.
   This is in the rule engine's suppression key for records without a
   session id, not in anything in this directory, and is not re-tested by
   the record below. Fixed after this run, in the rule engine: the session
   key of a record without a session id now includes its container id, so
   one container's findings and flags no longer hold back another's
   (`internal/rules`, `TestContainersDoNotSuppressEachOther`,
   `TestContainerFlagsAreSeparate`). Not re-run on a kubelet.
6. **Ids change when the pod is replaced.** The same process with the
   same start time was reported after a rollout with a new `id` and
   `dedupe`: the key they are derived from is in the `emptyDir`. After a
   SIGKILL of the sensor inside the same pod (restartCount 1, same
   volume) the finding came back with the same `id` and `dedupe`. In
   both cases the finding is written again: what was already reported is
   kept in memory only.
7. **In-image hook mode did nothing in a pod that sets `command:`.** Two
   pods from the same image: without `command:`, 1 daemon process, 1
   heartbeat, 1 `detection.finding`; with `command: ["sleep",
   "infinity"]`, Ready, 0 daemon processes, the hook exits 0 with nothing
   on stdout or stderr, 0 lines in the container log, and 1 event in the
   user's spool that nothing reads. A pod with `args:` only ran the daemon
   (1 process, 1 heartbeat).
8. **Findings name the workload by `container.id` and `container.pod_uid`
   only.** Pod metadata a log agent adds is the sensor pod's.

### What held, with `data_dir` moved to a subdirectory by hand

- The API server accepted the manifests: `kubectl apply -k
  --dry-run=server --validate=strict`, 4 objects, no warning.
- Pod Security Standards: a namespace enforcing `baseline` rejected the
  pod (host namespaces, the two capabilities, AppArmor `Unconfined`,
  `seLinuxOptions`), `restricted` rejected it (additionally
  `allowPrivilegeEscalation`), `privileged` admitted it with no warning.
- The running sensor: Uid and Gid 65532, CapPrm = CapEff = CapBnd =
  `0000000000080004`, CapAmb 0, NoNewPrivs 0; `Seccomp: 2` with 1 filter
  (runc with libseccomp 2.5.4 accepted the profile's syscall names); the
  node's pid namespace, its own network namespace, root mount `ro`, no
  service-account token mount, 0 listening sockets (the same command
  counted 5 for coredns), Ready with 0 restarts. The file capabilities
  survived `docker build`, `docker save`, `ctr import` and containerd's
  overlayfs snapshotter.
- Seccomp under containerd: a uid-65532 probe with the sensor's file
  capabilities and security context, against a uid-0 process in another
  pod: `ptrace_attach`, `process_vm_writev`, `process_vm_readv`,
  `pidfd_getfd` and `kcmp` all `ok` under `RuntimeDefault`, all `EPERM`
  under `hawkbell/node-sensor.json`; `environ_read=ok` and
  `mem_open_write=EACCES` under both.
- Intended failures: without the profile file on the node the pod stays in
  `CreateContainerError` ("cannot load seccomp profile ... no such file or
  directory"); with only one of the two capabilities, `exec
  /usr/bin/hawkbell: operation not permitted`, exit 255,
  CrashLoopBackOff.
- With `allowPrivilegeEscalation: false` the sensor still started with
  CapEff `0x80004` and NoNewPrivs 1, as under Docker; the manifest keeps
  `true`.
- An agent in another pod was seen and attributed: `container.id` equal to
  the pod's containerd id, `container.runtime` `containerd`,
  `container.pod_uid` equal to the pod's UID, `user.id` 1000, the session
  id and the markers `CLAUDECODE` and `CLAUDE_CODE_SESSION_ID` read from
  the uid-1000 child's environ, `integrity` `root`.
- Records in `kubectl logs`: every stdout line was one `v: 1` record (19
  of 19 in the second run) and the daemon's own log was JSON on stderr (3
  lines). The sensor wrote HB-EXEC-001 (high), HB-EXEC-008, HB-PROC-001,
  HB-PROC-002, HB-PROC-004 and HB-AGENT-008 for the agent in the other
  pod. `host.id` and `host.name` were the node's name. A sensor with the
  `standard` profile wrote 31 heartbeats at 300 to 301 s intervals, each
  with processes `degraded/exec_source_poll`, `procs_unreadable: 0` and
  coverage `blind` for claude-code.
- `kubectl exec ... hawkbell scan --host-root /proc/<pid>/root --json` as
  uid 65532 read a 0600 `~/.claude.json` in a 0700 home (an MCP server,
  user dev/1000) and stamped the container id, runtime and pod UID on its
  records. The same scan reported `complete: false` with one denial,
  "denied (file not owned by the expected user):
  /etc/codex/requirements.toml", for the root-owned file that `hawkbell
  hooks install --scope managed` writes; that was noted and not followed
  up. Root-caused and fixed afterwards (2026-12-10, not re-run under a
  kubelet): the scan's check for Codex's own OpenTelemetry export read the
  machine-wide `/etc/codex` files as if they were the user's; it now
  reads them as root's, like the rest of the scan, and `scan --host-root`
  over a fixture root with a Codex installation and that file reports
  `complete: true` with no denial.
- In-image hook mode in a pod with no volume and no `command:`: hook exit
  0 with nothing on stdout or stderr, HB-EXEC-001 (high) on the pod's
  stdout, `integrity: user`, user dev/1000.
- `hawkbell export kubernetes --out DIR` wrote 11 files; `diff -r` against
  the commit's `deploy/kubernetes` reported only `VERIFIED.md` missing.
- Delete and rollout: pod delete took 0.9 s (1.1 s in the second run)
  with a final heartbeat and `hawkbell stopped`; a rollout restart 1.4 s
  (1.6 s); after `kubectl delete -k` the pod directory with the
  `emptyDir`, the log directories and all processes were gone, leaving
  the seccomp profile and the image.

### Measurements

| What | Result |
|---|---|
| CPU and memory of the sensor, four 30 s phases (cgroup counters) | agent present and quiet 14m / 21Mi; plus 1,000 idle node processes 20m / 29Mi; plus about 20 agent children per second 24m / 29Mi; no agent, 1,000 processes 17m / 30Mi; peak 31Mi; VmRSS 39 to 44 MB (second run: 12 to 21m, at most 30Mi). Requests are 50m / 64Mi, the limit 512Mi |
| `emptyDir` use after that load | 412K (`sizeLimit: 1Gi`) |
| Share of an agent's children recorded at the 200 ms poll, by lifetime (40 children each, 100 to 299 ms apart) | 20 ms 12%, 50 ms 32%, 100 ms 40%, 150 ms 80%, 250 ms 100%, 400 ms 100% |

### Not run

cgroup v2 and private cgroup namespaces; AppArmor and SELinux (the API
server accepted both fields, the runtime had nothing to apply them to);
CRI-O; the kubelet's cgroupfs driver; user-namespaced pods (`hostUsers:
false` fails in kind in a hook of the node image); more than one node
(`maxUnavailable: 10%`, per-node host ids); `emptyDir` `sizeLimit`
eviction against the retention caps; kubelet log rotation with the log
agent down.

## After the changes, under Docker (2026-12-10)

Changes made in the tree after the kubelet run, each for one of the
numbered items above:

| Item | Change |
|---|---|
| 1 | `configmap.yaml`: `data_dir: /var/lib/hawkbell/data` |
| 2 | `in-image/Dockerfile.example` and the devcontainer Feature: the same `data_dir`; `in-image/hawkbell-entrypoint.sh` exits 1 when the daemon stops while starting, instead of running the command without it |
| 3 | `deploy/fluent-bit/kubernetes.yaml` rewritten (its record is in `deploy/fluent-bit/VERIFIED.md`) |
| 4 | `daemonset.yaml`: `priorityClassName: system-node-critical` |
| 6, 7, 8 | described in `README.md` and in the comments of the manifests; no change in behaviour |

**None of this has run under a kubelet**: the cluster was gone and its
node image could not be fetched again on the disk that was left. What was
run instead, on the same VM (Docker 29.9.2, runc, cgroup v1, Linux
6.18.44), from an uncommitted tree on top of 1e07b36:

### The DaemonSet's pod spec on a volume owned as a kubelet makes it

`test/e2e/container_test.go` now mounts the data volume as
`--tmpfs /var/lib/hawkbell:uid=0,gid=0,mode=0777`. The image was built by
the test from the repository `Dockerfile`.

```
HAWKBELL_E2E_CONTAINER=1 go test -tags e2e ./test/e2e -run 'TestContainerNodeSensor' -v -count=1
--- PASS: TestContainerNodeSensor (47.67s)
    --- PASS: TestContainerNodeSensor/image (0.53s)
    --- PASS: TestContainerNodeSensor/refuses_to_start_without_both_capabilities (0.78s)
    --- PASS: TestContainerNodeSensor/capabilities_are_effective_for_the_non-root_sensor (0.00s)
    --- PASS: TestContainerNodeSensor/finds_the_in-container_agent_and_attributes_it (0.55s)
    --- PASS: TestContainerNodeSensor/container_scan_refuses_planted_symlink_escapes (0.21s)
    --- PASS: TestContainerNodeSensor/seccomp_profile_stops_ptrace-class_control_of_root_processes (0.98s)
    --- PASS: TestContainerNodeSensor/shipped_ConfigMap_configuration_runs (0.71s)
    --- PASS: TestContainerNodeSensor/no_new_privs_(observation) (0.34s)
EVIDENCE sensor process (host pid 4484): Uid="65532\t65532\t65532\t65532" CapPrm=0000000000080004 CapEff=0000000000080004 CapBnd=0000000000080004 CapAmb=0000000000000000 NoNewPrivs=0
EVIDENCE scan of /proc/<workspace pid>/root as uid 65532: files=3 denied=13 skipped=3 errors=0; canary-5abbcf940f2b absent from the output
EVIDENCE ledger: paths refused below the directory links (denied, path resolves outside its root): map[.copilot:4 .gemini:8]
EVIDENCE same probe under deploy/kubernetes/seccomp/node-sensor.json: Uid=65532 65532 65532 65532 CapEff=0000000000080004 environ_read=ok mem_open_write=EACCES mem_open_read=ok ptrace_attach=EPERM process_vm_writev=EPERM process_vm_readv=EPERM pidfd_getfd=EPERM kcmp=EPERM
EVIDENCE shipped config: 2 heartbeat(s), last at shutdown: host.id=node-e2e-5abbcf940f2b surfaces=map[hooks:ok/ outbox:ok/ processes:degraded/exec_source_poll scan:disabled/config transcripts:disabled/config]
```

The other evidence lines are as in the rerun above, except the scan
counts, which were `denied=12` and `.gemini:7` on 2026-11-12 (one more
path refused below the planted `.gemini` link; why was not looked into).

The same image with the DaemonSet's flags and the ConfigMap's
configuration, started by hand on three volume shapes, before and after
the change of `data_dir` (state after 3 s, heartbeats on stdout):

| `data_dir` | Volume | Result |
|---|---|---|
| `/var/lib/hawkbell` (as at 1e07b36) | `uid=0,gid=0,mode=0777` (kubelet `emptyDir`) | exited 1, 0 heartbeats, `chmod /var/lib/hawkbell: operation not permitted` |
| `/var/lib/hawkbell` | `uid=0,gid=65532,mode=2777` (with `fsGroup`) | exited 1, 0 heartbeats, the same message |
| `/var/lib/hawkbell` | `uid=65532,gid=65532,mode=0700` (the earlier test's) | running, 1 heartbeat |
| `/var/lib/hawkbell/data` | `uid=0,gid=0,mode=0777` | running, 1 heartbeat |
| `/var/lib/hawkbell/data` | `uid=0,gid=65532,mode=2777` | running, 1 heartbeat |
| `/var/lib/hawkbell/data` | `uid=65532,gid=65532,mode=0700` | running, 1 heartbeat |

### In-image hook mode on mounted volumes

`TestContainerInImageVolumes` builds `in-image/Dockerfile.example` (its
`FROM` replaced by the test's workspace image with a uid-1000 user added,
and the release download by the binary under test; the rest as shipped)
and runs it as uid 1000:

```
HAWKBELL_E2E_CONTAINER=1 go test -tags e2e ./test/e2e -run 'TestContainerInImage' -v -count=1
--- PASS: TestContainerInImageHookMode (7.34s)
--- PASS: TestContainerInImageVolumes (10.99s)
    --- PASS: TestContainerInImageVolumes/no_volume (1.29s)
    --- PASS: TestContainerInImageVolumes/read-only_root,_emptyDir (1.30s)
    --- PASS: TestContainerInImageVolumes/read-only_root,_emptyDir_with_fsGroup (1.37s)
    --- PASS: TestContainerInImageVolumes/data_dir_on_the_mount_point_stops_the_container:_uid=0,gid=0,mode=0777 (1.32s)
    --- PASS: TestContainerInImageVolumes/data_dir_on_the_mount_point_stops_the_container:_uid=0,gid=1000,mode=2777 (1.33s)
EVIDENCE no volume: /var/lib/hawkbell 1000:1000 700; /var/lib/hawkbell/data 1000:1000 711; /var/lib/hawkbell/data/spool 1000:1000 711
EVIDENCE read-only root, emptyDir: /var/lib/hawkbell 0:0 777; /var/lib/hawkbell/data 1000:1000 711; /var/lib/hawkbell/data/spool 1000:1000 711
EVIDENCE read-only root, emptyDir with fsGroup: /var/lib/hawkbell 0:1000 2777; /var/lib/hawkbell/data 1000:1000 711; /var/lib/hawkbell/data/spool 1000:1000 711
EVIDENCE in-image detection on container stdout: type=detection.finding rule=HB-EXEC-001 severity=high user=map[id:1000 name:dev] integrity=user
```

The last line was printed for each of the three layouts, with the hook's
stdout and stderr empty. In the two last subtests the image's
configuration was replaced by one with `data_dir: /var/lib/hawkbell`: the
container exited 1, with the daemon's `operation not permitted` message
and the wrapper's `hawkbell-entrypoint: the hawkbell daemon stopped while
starting` in its log. At 1e07b36 the wrapper went on to run the command
without a daemon (item 2: the pod stayed Ready).

`packaging/kubelet_test.go` (no container needed) holds the manifests to
this: `data_dir` strictly below the `emptyDir`'s mount path in the
ConfigMap and in both in-image examples, no `fsGroup` advice, the
priority class, and the wrapper's behaviour with a daemon that exits 1,
exits 0, keeps running, is disabled or is missing.

### Not verified for the present manifests

- Anything under a kubelet, containerd or CRI-O. In particular the
  DaemonSet with `priorityClassName: system-node-critical` has not been
  sent to an API server (the field was applied by hand in the kubelet
  run, where the sensor then preempted the tenant pod; clusters whose
  quota restricts the `system-` classes were not tried).
- The wrapper sees a daemon that stops within `HAWKBELL_START_WAIT`
  (default 1 s; the daemon's start-up failure took 7 to 9 ms here). A
  daemon that stops later is not noticed.
- The devcontainer Feature was not run with the devcontainer CLI.
- Everything under "Not run" in the kubelet record.
