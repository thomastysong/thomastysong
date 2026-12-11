# hawkbell on Kubernetes and in containers

Two ways to watch AI coding agents that run in containers, and a list of
places where neither works. Two kinds of run stand behind what is stated
here as verified; the captured results of both are in `VERIFIED.md` next to
this file in the source tree.

- **Under a kubelet, on 2026-11-27**: the manifests of commit 1e07b36 on a
  single-node kind cluster (Kubernetes 1.33.1, containerd 2.1.1, runc
  1.3.0, cgroup v1 with the systemd cgroup driver, no AppArmor or SELinux).
  The DaemonSet as it was then did not start (the data directory, below);
  with `data_dir` moved to a subdirectory it ran, and what this page marks
  "under a kubelet" was seen in that run.
- **Under Docker 29.9.2** on a Linux 6.18 VM (runc, overlayfs, cgroup v1,
  no AppArmor or SELinux), with `test/e2e/container_test.go`: the test
  reproduces the pod spec with `docker run` flags it reads from
  `daemonset.yaml` (`--pid=host`, the user, the added capabilities,
  `--read-only`, the seccomp profile) and mounts the data volume with the
  owner and mode a kubelet gives an `emptyDir` (root, 0777).

The manifests changed after the kubelet run: the data directory, the
`priorityClassName` and the in-image entrypoint. **In their present form
they have run under Docker only, not under a kubelet.** Nothing has run on
CRI-O, on cgroup v2, with AppArmor or SELinux enforcing, with the kubelet's
cgroupfs driver, or on more than one node.

`packaging/packaging_test.go` and `packaging/kubelet_test.go` check the
manifests and load the ConfigMap's configuration with the daemon's own
loader. A Kubernetes 1.33.1 API server accepted the manifests of commit
1e07b36 (`kubectl apply -k --dry-run=server --validate=strict`: 4 objects,
no warning); the `priorityClassName` field added since has not been
through an API server. `appArmorProfile` needs Kubernetes 1.30 or later.

```
# on every Linux node first (section 1, "Seccomp profile"):
install -D -m 0644 seccomp/node-sensor.json /var/lib/kubelet/seccomp/hawkbell/node-sensor.json
kubectl apply -k .            # namespace.yaml, configmap.yaml, daemonset.yaml
```

`hawkbell export kubernetes --out DIR` writes these files from the binary
(all of this directory except `VERIFIED.md`). Build the image with `make
image` (`docker build`, this machine's platform, tagged
`hawkbell:<version>`) or `docker buildx build --platform
linux/amd64,linux/arm64 ...` (the Dockerfile's header), push it to your
registry and set it in the `images:` block of `kustomization.yaml`; no
image is published yet.

## 1. Node sensor (DaemonSet)

One pod per node runs `hawkbell run` read-only and writes one NDJSON record per
line to its stdout, which the cluster's log agent collects
(`deploy/fluent-bit/kubernetes.yaml`).

### What it sees

Every process on the node, through the host pid namespace: agent roots
(`agent.process.start`: agent id, pid, uid, executable, risky flags such as
`--dangerously-skip-permissions`), their children (`process.exec` with the
agent's session id and marker variables read from `/proc/<pid>/environ`),
and the container each one runs in (`container.id`, `container.runtime` and
the pod's UID in `container.pod_uid`, from `/proc/<pid>/cgroup`). Rules run on
these records; detections, sensor health with per-agent coverage, and session
summaries go to stdout. With the default `minimal` privacy profile process
activity stays in the pod's local ring; `standard` ships it, redacted.
A record without a session id (an agent's process start, a child whose
markers could not be read) keeps its flags, counters and suppression of
repeats per container: a finding in one pod does not suppress the same
finding in another pod of the node (`internal/rules`, `SessionKey`;
unit-tested, not re-run under a kubelet). A record with a session id is
keyed by its account, agent and session id without the container, as a
hook inside the container keys it.

A record names the workload by those three fields and nothing else: no pod
name, namespace or labels. The sensor has no API token to look them up, and
a log agent's Kubernetes metadata describes the pod whose log it reads,
which is the sensor's. Join `container.pod_uid` (or `container.id`) with
the pod inventory your SIEM already has: the pod UID is `metadata.uid` in
the Kubernetes API, and Fluent Bit's `kubernetes` filter documents it as
`kubernetes.pod_id` on the workload's own logs. No such join was run here.

Verified (VERIFIED.md): a fake Claude Code running as uid 1000 inside another
container was reported with its container id, uid, risky flag, and the
session id and markers of its child, by a sensor running as uid 65532 with
only the two capabilities below. Under a kubelet (commit 1e07b36 with the
data directory moved): the same for an agent in another pod, with
`container.id` equal to the pod's containerd id, `container.runtime`
`containerd` and `container.pod_uid` equal to the pod's UID.

### Why the pod spec looks like this

| Setting | Why |
|---|---|
| `hostPID: true` | the sensor must see other containers' processes. |
| `runAsUser: 65532`, `runAsNonRoot` | a uid-0 sensor owns every root-owned file it reaches through `/proc/<pid>/root` in other containers, so it can write them even with every capability dropped. A non-root sensor cannot pass file permission checks for writing (`CAP_DAC_READ_SEARCH` bypasses read and search checks only), so it cannot write root-owned files through the file system. That alone does not make it write-safe: see `seccompProfile`. |
| `seccompProfile: Localhost`, `hawkbell/node-sensor.json` | `CAP_SYS_PTRACE` with `hostPID` lets a process attach to any process on the node, root ones included, and rewrite its registers and memory (`ptrace`, `process_vm_writev`) or take its open files (`pidfd_getfd`); the runtime default profile allows those calls to a holder of the capability (Docker's, verified; containerd's default is built from the same list, UNVERIFIED here). Verified with Docker's default profile: a uid-65532 probe with exactly the sensor's capabilities attached to a root process in another container and read its registers. The sensor needs the capability only for the kernel's access checks on `/proc/<pid>/{environ,root,cwd}` reads, never those calls, so its profile is the default one without them (below). Verified: under it the same probe gets `EPERM` from `ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd` and `kcmp`, while reading the root process's `environ` still works and the sensor attributes the in-container agent as before. |
| capabilities `drop: [ALL]`, `add: [SYS_PTRACE, DAC_READ_SEARCH]` | reading another uid's `/proc/<pid>/environ` and `/proc/<pid>/root` needs `CAP_SYS_PTRACE`; reading 0700 homes and 0600 transcripts needs `CAP_DAC_READ_SEARCH`. hostPID alone gives other processes' `cmdline` and `cgroup`, not their `environ`, so the session ids and markers of every non-root agent would be missing. Verified: with the two capabilities a uid-65532 sensor read them from a uid-1000 agent's child. |
| file capabilities on the binary | for a non-root process, exec grants capabilities only from the binary's file capabilities (or the ambient set), so `add` alone leaves the effective set empty. The image's `/usr/bin/hawkbell` carries `cap_dac_read_search,cap_sys_ptrace=ep`, set in the Dockerfile's build stage (`packaging/container/filecap`). Verified: the attribute survives `COPY --from` into the final image, and the running sensor has CapPrm = CapEff = `0x80004` (exactly those two). |
| `allowPrivilegeEscalation: true` | `false` sets no_new_privs, which is meant to stop exec from granting file capabilities. Under Docker the sensor still got both (runc had put them in the permitted set before exec, and no_new_privs intersects with it); that is a runtime detail this deployment does not rely on. |
| both capabilities in the bounding set, or no start | with the effective bit set, the kernel refuses to execute a binary whose file capabilities it cannot grant in full. Verified: without them, or with only one, `exec /usr/bin/hawkbell: operation not permitted`. A misconfigured sensor crash-loops instead of running blind. |
| `readOnlyRootFilesystem`, `emptyDir` at `/var/lib/hawkbell` (`sizeLimit: 1Gi`), `data_dir: /var/lib/hawkbell/data` | the kubelet creates an `emptyDir` owned by root with mode 0777 (root and the group with mode 2777 under `fsGroup`), and the daemon sets the mode of its data directory, which only the owner may do. With `data_dir` on the mount point the daemon stopped at every start with `chmod /var/lib/hawkbell: operation not permitted` (under a kubelet at commit 1e07b36: 3 restarts in 45 s). So the data directory is a subdirectory the daemon creates for itself (mode 0711, owner 65532; run in this form under Docker on a root 0777 mount, not under a kubelet). The outbox, local ring, state database and the key that record ids are derived from live as long as the pod; records leave through stdout. A new pod (rollout, eviction, node drain) starts with a new key: findings it reports again for agent processes that are still running have a new `id` and `dedupe`, so a destination that deduplicates on `id` keeps both. A container restart inside the same pod keeps the volume and the ids (under a kubelet: same `id` and `dedupe` after a SIGKILL of the sensor). |
| `priorityClassName: system-node-critical` | without a priority class the sensor pod has priority 0 and no claim to its node. Under a kubelet at commit 1e07b36, on a node whose spare CPU a tenant pod had taken, a rollout left the new sensor pod Pending (desired 1, ready 0) while the tenant pod ran; with `system-node-critical` the sensor preempted it. The class is built in and is what node agents such as kube-proxy use. A `ResourceQuota` scoped to priority classes can refuse it in a namespace: the pod is then not created at all, so check that the DaemonSet's `numberUnavailable` is 0 after `kubectl apply` (clusters that restrict the `system-` classes outside `kube-system` were not tried here; a `PriorityClass` of your own with a high value does the same job). |
| no `hostPath`, `automountServiceAccountToken: false`, `hostNetwork: false` | nothing of the node's file system is mounted, the pod holds no API token, and nothing listens. Without the host network namespace the Linux process connector does not deliver, so the sensor polls `/proc` (200 ms while an agent runs, 2 s otherwise; heartbeat surface `processes: degraded/exec_source_poll`): processes shorter than the poll interval can be missed. |
| `appArmorProfile: Unconfined`, `seLinuxOptions.type: spc_t` | container default profiles allow ptrace-class reads only toward peers under the same profile, which would hide other containers' `environ` (containerd's AppArmor template). UNVERIFIED: the test node has neither AppArmor nor SELinux. |
| namespace labelled `pod-security.kubernetes.io/enforce: privileged` | hostPID and these two capabilities are outside the Pod Security Standards' baseline. Keep nothing else in the namespace. |
| `HAWKBELL_HOST_ID` and `HAWKBELL_HOST_NAME` from `spec.nodeName` | the container has no machine id of its own, and its kernel host name is the pod's name. With both set, `host.id` and `host.name` in records are the node's name (internal/platform/hostid.go; under a kubelet both were the node name). Pod metadata a log agent adds is the sensor pod's, not the watched workload's ("What it sees"). The container test set `HAWKBELL_HOST_ID` only; `HAWKBELL_HOST_NAME` is also covered by unit tests. |

### What a compromised sensor can do

Read: every file and every process's memory on the node (`CAP_DAC_READ_SEARCH`
and `CAP_SYS_PTRACE` exist to read other users' files and `/proc` entries,
and `/proc/<pid>/mem` opens for reading with them). Treat the sensor's
image, configuration and namespace like any other node-level agent.

Write: with the seccomp profile, what uid and gid 65532 may write under the
kernel's file permission checks: world-writable files, and, through
`/proc/<pid>/root` and `/proc/<pid>/mem`, the files and the process memory
of any other workload on the node that runs as 65532 (`/proc/<pid>/mem` is
mode 0600 and owned by the process's uid; `CAP_SYS_PTRACE` passes the
ptrace access check; the profile allows `openat` and `pwrite64`), plus
files group-writable for gid 65532. Distroless `:nonroot` images, this
image's base included, run as 65532. Opening a root process's
`/proc/<pid>/mem` for writing fails on file permissions (verified:
`EACCES`, VERIFIED.md); the recorded probe used only a root target, so
other uids were not probed there. A uid and gid that no other workload on
the node uses would leave only world-writable files and the sensor's own;
only 65532 was run, and `packaging/packaging_test.go` holds the shipped
manifest to it. With `RuntimeDefault` instead, or `Unconfined`, a
compromised sensor is equivalent to root on the node.

### Seccomp profile

`seccomp/node-sensor.json` is the default profile Docker applies to a
container with exactly these two capabilities on amd64 and arm64
(moby/profiles `seccomp/v0.1.0`, `default.json`, Apache-2.0), without
`ptrace`, `process_vm_readv`, `process_vm_writev`, `pidfd_getfd`, `kcmp`,
`process_madvise` and `open_by_handle_at` (the last one opens files by
handle outside the mount namespace with `CAP_DAC_READ_SEARCH`; hawkbell does
not use it). It is written in the plain OCI form, without moby's
`includes`/`excludes` conditions: those are not part of the OCI format, and
a runtime that reads only the OCI fields would drop the conditions and allow
every capability-gated call (UNVERIFIED which runtimes do: only Docker ran
here). `packaging/packaging_test.go` checks the form and the removed calls.

Kubernetes reads `Localhost` profiles from the kubelet's seccomp directory
(`/var/lib/kubelet/seccomp` unless the kubelet's root directory moved), so
the file must be on every Linux node before the DaemonSet starts: put it in
the node image or the node bootstrap, or distribute it with the Security
Profiles Operator (a `SeccompProfile` with the same rules; then set
`localhostProfile` to the path the operator reports; the operator was not
run here). Under a kubelet (commit 1e07b36, containerd 2.1.1, runc 1.3.0
with libseccomp 2.5.4) the profile was applied in filter mode, and a
uid-65532 probe with the sensor's capabilities got `EPERM` for `ptrace`,
`process_vm_readv`, `process_vm_writev`, `pidfd_getfd` and `kcmp` against a
root process in another pod, where containerd's `RuntimeDefault` allowed
all five. A pod on a node without the file stayed in
`CreateContainerError` ("cannot load seccomp profile ... no such file or
directory"), which is the intended failure.
Switching to
`type: RuntimeDefault` works everywhere and makes a compromised sensor
root-equivalent on the node (above); do it only knowingly.

### What the node sensor does not do yet

Stated plainly, because a quiet gap would read as "clean":

- **Transcripts inside containers are not read.** The daemon's transcript
  tailer follows homes in its own file system, so the ConfigMap switches it
  off. A harvester that follows each agent root through
  `/proc/<pid>/root` (openat2 `RESOLVE_IN_ROOT`, owner of the file = the
  agent's uid, non-blocking opens, checkpoints keyed by container id, pid
  start time and in-container path) is not part of this release.
- **Inventory and posture inside containers are not scanned by the daemon**
  (`sources.scan` is off for the same reason). A one-off confined scan of a
  container works: `kubectl exec -n hawkbell <sensor pod> -- /usr/bin/hawkbell scan
  --host-root /proc/<pid>/root --json`, with `<pid>` a process of that
  container as the node sees it. Verified: it found the agent and a 0600 MCP
  declaration in a 0700 home as uid 65532, and refused five planted links
  (absolute, relative `..`, `/proc/self/root` magic link, and two directory
  links, one through the sensor's own `/proc/<pid>/root`); the canary
  behind them never appeared. Its records carry the container's id and
  runtime in `container` (cmd/hawkbell/scancontainer.go; seen in the run
  after the rename, VERIFIED.md).
- **A blinded sensor shows it only in counters.** A sensor that lacks the
  capabilities does not start at all (above). One blinded some other way
  (an LSM denying ptrace reads) reports agents without session ids and
  markers. The heartbeat counts the processes that refused it with EACCES
  or EPERM (`procs_unreadable`, next to `procs_total`;
  internal/daemon/daemon.go), but on the node sensor the processes surface
  already reads `degraded/exec_source_poll`, which takes precedence over
  the `procs_unreadable` reason, so watch the counter. Not tested here (no
  LSM on the test node).
- Hook spools written inside containers are not collected by the node
  sensor; use in-image hook mode (below), which runs its own daemon.

## 2. In-image hook mode

For images you build (devcontainers, agent images, CI images): the agents'
hooks are registered at build time and a hawkbell daemon inside the container
collects them.

- `in-image/Dockerfile.example`: bare binary (release download with
  `ADD --checksum`, or the Dockerfile's `binary` target; never the node
  sensor's binary, which does not start without the two capabilities),
  `hawkbell hooks install --scope managed` (root-owned policy files), a small
  configuration (`output.stdout: true`), a data directory owned by the
  workspace user, and `in-image/hawkbell-entrypoint.sh` as the entrypoint.
- `in-image/hawkbell-entrypoint.sh`: starts `hawkbell run` next to the image's
  command so the daemon's stdout is the container's log. If the daemon
  stops while starting (an unusable data directory, a configuration it
  rejects) the wrapper prints why and exits 1 instead of running the
  command without a sensor; it waits `HAWKBELL_START_WAIT` seconds
  (default 1) to see that, and does not watch the daemon afterwards.
  `HAWKBELL_DISABLE=1` runs the command without hawkbell.
- `in-image/devcontainer-feature/`: the same as a devcontainer Feature
  (SKETCH, not run with the devcontainer CLI). **The Feature does not fail
  closed**: the devcontainer tooling runs a Feature's entrypoint as one line
  of its own start script and keeps the container running whatever it
  returns, so a daemon that stops while starting leaves the container
  running without the sensor. The wrapper says exactly that in the
  container log (a test runs it inside the start script the devcontainer
  CLI 0.80.0 composes). Check the log, or `pgrep -f 'hawkbell run'` in the
  container, after a rebuild.

**The daemon runs only if the wrapper does.** A pod that sets `command:`,
or `docker run --entrypoint`, replaces the image's ENTRYPOINT: no daemon
starts, the hooks still exit 0 and append to a spool nobody reads, and the
container log stays empty (under a kubelet at commit 1e07b36: no daemon, no
finding). Three ways to keep it:

- set `args:` only (it replaces the image's CMD; the wrapper still runs.
  Under a kubelet at commit 1e07b36 such a pod ran the daemon);
- put the wrapper first in `command:`:
  `["/usr/local/share/hawkbell/hawkbell-entrypoint.sh", "your", "command"]`;
- or do without a daemon: `sources.hooks.detect_in_hook: true` makes each
  hook evaluate the rules itself and append its findings to the spool
  (`go doc ./internal/hookcmd`, "Modes"), and `hawkbell ci exec`
  (experimental) wraps one CI command. Neither puts records on the
  container's stdout: something has to collect the spool. Not run in a
  container here.

Hook stdout is the agent's control channel (Claude Code adds plain stdout to
the model's context for some events), so hooks never write records there:
they append to a spool under the daemon's data directory and the daemon
re-detects with the full rule set. Verified (VERIFIED.md): with the layout
above, running as uid 1000, a `curl ... | sh` tool call piped through the
exact command the managed hook file registers produced
`detection.finding` (HB-EXEC-001, high) on the container's stdout; the hook
printed nothing.

This is telemetry, not a tamper-proof control: anyone who runs commands in
the container as its user can stop the daemon or change what it reads, and
its records are `integrity: user`. Records of the last second can be lost
when the container's main command exits.

With a read-only root file system, mount a writable volume at
`/var/lib/hawkbell` and leave `data_dir` on the subdirectory the examples
use (`/var/lib/hawkbell/data`): the daemon creates it, owned by the user
it runs as. A Kubernetes `emptyDir` belongs to root, `fsGroup` changes its
group and not its owner, and the daemon does not start on a data directory
it does not own. At commit 1e07b36 the examples put `data_dir` on the
mount point, and in a pod with a read-only root, an `emptyDir` and
`fsGroup` the daemon stopped at start while the pod stayed Ready with no
sensor (seen under a kubelet). Run under Docker in the present form, on
mounts owned as a kubelet makes them (root 0777, and root with the group
2777): a finding on the container's stdout in both, and with `data_dir`
put back on the mount point the container exits 1 with the reason in its
log.

Experimental alternatives: `output.forward` / `output.otlp` shippers to a
collector Service (not run here); `hawkbell ci exec` for CI jobs.

## 3. Not supported

- microVM runtimes (Kata Containers, Firecracker, gVisor) and sandboxes such
  as Docker Sandboxes or Apple's container: the node sees the VM, not the
  agent. Use in-image hook mode inside them.
- Docker Desktop, Colima, OrbStack and other VM-backed engines on macOS and
  Windows: containers run in a VM the host sensor cannot see into.
- Fargate, GKE Autopilot and other platforms without host namespaces.
- Windows containers and Windows nodes.
- NFS- or other network-backed home directories (root squash, no
  `CAP_DAC_READ_SEARCH` across the mount): not tested.
- Vendor-hosted agents (cloud sandboxes run by the agent vendor).
- Jobs shorter than the poll interval, on the node surface.
- Remote-SSH and Codespaces: the laptop's sensor sees an editor, not the
  agent; put in-image hook mode in the remote image.
