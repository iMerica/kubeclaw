# W0-P05: gVisor Compatibility Spike — Evidence Report

- **Phase**: `W0-P05`
- **Date**: `2026-11-21`
- **Baseline commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Test cluster (ephemeral, cleaned up)**: `kind` cluster `w0-p05-gvisor` (`kind v0.33.0`, `kindest/node:v1.35.0@sha256:cf1d8a817f85226f8b256fca15fb0eebcb82ebc8598f496b9f9290f6cffb4688`, `linux/arm64`, `containerd://2.2.0`, Docker Desktop `29.9.3` on kernel `7.0.14-linuxkit`)
- **Pinned gVisor release**:
  - Version: `runsc version release-20261102.0` (`spec: 1.2.1`), `platform = "systrap"` (no `/dev/kvm` required)
  - Download URL (`aarch64`): `https://storage.googleapis.com/gvisor/releases/release/20261102.0/aarch64/gvisor.tar.bz2`
  - SHA512: `574b5775b4417618f63c8506e6bb237e370df85722832a5d0c3831382155e55e59d4cfa993a1e9bbe1b1cf04346ffd48b20aaa879c6ed9a52c680f762fd19980`
  - SHA256: `909c95f245a46000d3bb0d5285f07dde23597056e7c3a4aab758b218e95bdab0`
  - Required binaries extracted from tarball: `runsc`, `containerd-shim-runsc-v1`, and `gvisor-bin/` (`checkpointgofer`, `gvisor-proc-umounter`, `gvisor-sentry-prewarmer`, `gvisor_sentry`, `runsc-fd-parking`, `runsc-metric-server`)
- **Reproducible artifacts created**:
  - [README.md](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/gvisor/README.md)
  - [setup-kind-gvisor.sh](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/gvisor/setup-kind-gvisor.sh)
  - [runtimeclass-gvisor.yaml](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/gvisor/runtimeclass-gvisor.yaml)
  - [test-workloads.yaml](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/gvisor/test-workloads.yaml)
  - [run-gvisor-spike.sh](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/gvisor/run-gvisor-spike.sh)

---

## 1. Executive Summary

1. **OpenClaw runs cleanly under gVisor Sentry**: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` (`node v24.16.0`) started `node /app/dist/index.js gateway` and passed `node /app/dist/index.js health` under `runtimeClassName: gvisor` with `readOnlyRootFilesystem: true`, `runAsNonRoot: true` (`1000:1000`), `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, PVC state, and pod-to-pod ClusterIP DNS/HTTP/WebSocket traffic.
2. **W0-P08 open question resolved — Chromium internal sandbox WORKS inside gVisor (`20261102.0`, `systrap`)**: Both `chromedp/headless-shell:latest` (`Chrome/159.0.8154.13`, `sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`) and `zenika/alpine-chrome:124` (`sha256:26d54593b9a85e76d0a21729ca6f039dd1063e7261129776f27c9b91ef4dfef6`) ran **without `--no-sandbox`**, with `seccompProfile: RuntimeDefault`, `capabilities.drop: [ALL]`, `readOnlyRootFilesystem: true`, and `/dev/shm` (`512Mi`). Chromium's zygote `CLONE_NEWUSER` + renderer `Seccomp: 2` filter initialized inside gVisor Sentry and completed live CDP `Page.navigate` + `Runtime.evaluate` via a same-pod sidecar on `127.0.0.1:9222`. **`--no-sandbox` is not required under gVisor `20261102.0` (`systrap`).**
3. **Important Agent Substrate architectural distinction**: Inspecting `/tmp/agent-substrate` confirms Agent Substrate does **not** schedule WorkerPool pods with Kubernetes `runtimeClassName: gvisor` (`containerd-shim-runsc-v1`). Instead, `atelet` caches `gvisor.tar.zstd` (`20261102.0`) via `SandboxConfig` and `ateworker-gvisor` invokes `runsc` directly inside WorkerPool pods using delegated cgroups and `runsc` checkpoint/restore. Standard pods (e.g., standalone pods or Browser Sandbox pods outside `ateworker-gvisor`) use `runtimeClassName: gvisor`.
4. **Real gVisor / Kubernetes incompatibilities observed**:
   - `kubectl port-forward` to `runtimeClassName: gvisor` pods fails with `connection refused` on `127.0.0.1` inside the CNI network namespace (even when listening on `0.0.0.0`) because Sentry handles loopback in userspace.
   - `git` (`2.39.5`) fails with `fatal: detected dubious ownership` at the root of Kubernetes `emptyDir`/`PVC` mounts (`uid 0`, `fsGroup 1000`); repositories must live in a `uid 1000`-owned subdirectory or configure `safe.directory`.
   - `/proc/sys/fs/inotify/max_user_watches` and `AF_NETLINK`/`NETLINK_ROUTE` bind (`EOPNOTSUPP`) are unsupported in Sentry (non-fatal for Node `fs.watch` and Chromium).

---

## 2. Cluster Provisioning & Sentry Execution Proof

### 2.1 Node & Containerd Setup

- Installed `runsc`, `containerd-shim-runsc-v1`, and `gvisor-bin/` into `/usr/local/bin` on `w0-p05-gvisor-control-plane`. (Note: gVisor `20261102.0` fails if `gvisor-bin/` sidecar binaries are omitted.)
- Configured `/etc/containerd/runsc.toml` (`platform = "systrap"`) and `/etc/containerd/config.toml` (`plugins."io.containerd.grpc.v1.cri".containerd.runtimes.runsc` with `runtime_type = "io.containerd.runsc.v1"`), restarted `containerd`, and applied `RuntimeClass` `gvisor` (`handler: runsc`).
- Verification commands captured prior to cluster teardown:

```text
$ kubectl --context kind-w0-p05-gvisor get runtimeclass
NAME     HANDLER   AGE
gvisor   runsc     12m

$ kubectl --context kind-w0-p05-gvisor get nodes -o wide
NAME                          STATUS   ROLES           AGE   VERSION   INTERNAL-IP   EXTERNAL-IP   OS-IMAGE                         KERNEL-VERSION    CONTAINER-RUNTIME
w0-p05-gvisor-control-plane   Ready    control-plane   14m   v1.35.0   172.20.0.8    <none>        Debian GNU/Linux 12 (bookworm)   7.0.14-linuxkit   containerd://2.2.0
```

### 2.2 Proof Workloads Executed Inside gVisor Sentry (Not Host `runc`)

Inside `gvisor-openclaw` (`runtimeClassName: gvisor`):

```text
Linux gvisor-openclaw 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016 aarch64 GNU/Linux
Linux version 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016
[    0.000000] Starting gVisor...
...
[    2.608445] Ready!
```

Node-side verification confirmed the active `runsc` sandbox process (`PID 7513`, `running`) via `/usr/local/bin/runsc --root=/run/containerd/runsc/k8s.io list`. Host kernel `7.0.14-linuxkit` was completely isolated from the pod.

---

## 3. Workload Matrix & Observed Results

| Test Area | Workload / Probe | Security Context / Mounts | Observed Result |
|---|---|---|---|
| **OpenClaw Gateway** | `ghcr.io/openclaw/openclaw:2026.6.10` (`node v24.16.0`), `node /app/dist/index.js gateway` + `health` | `runtimeClassName: gvisor`, `runAsNonRoot: true` (`1000:1000`), `fsGroup: 1000`, `readOnlyRootFilesystem: true`, `cap-drop: [ALL]`, `RuntimeDefault` seccomp | **PASS**: Pod Ready in ~20s; `health` returned `Gateway event loop: ok max=95ms p99=23ms util=0.033 cpu=0.117`. |
| **Rootfs Immutability** | `touch /usr/ro-test` | `readOnlyRootFilesystem: true` | **PASS**: Denied (`Permission denied`). |
| **Filesystem / Symlinks / FIFO** | Write, `ln -s`, `ln` (hardlink), `mkfifo` on PVC (`/home/node/.openclaw`) & `emptyDir` (`/tmp`, `/workspace`) | `PVC` (`standard`, `1Gi`) + `emptyDir` | **PASS**: All operations succeeded; PVC data & `git-pvc` repo survived Pod delete + recreate (`gvisor-pvc-verify`). |
| **Inotify (`fs.watch`)** | Node.js `fs.watch` on `/workspace` (`emptyDir`) and `/home/node/.openclaw` (`PVC`) | Same pod | **PASS**: Both emitted `["rename:watch-probe.txt","change:watch-probe.txt"]`. |
| **Git Operations** | `git init/add/commit` in `/workspace` root vs `/workspace/repo` and `/home/node/.openclaw/git-pvc` | `emptyDir` & `PVC` (`uid 0`, `fsGroup 1000` mount root) | **PASS (with subdir)**: Root `/workspace` hit `fatal: detected dubious ownership` (`git 2.39.5` safe.directory check); `uid 1000`-owned subdirs committed cleanly. |
| **Cluster Networking (DNS/HTTP/WS)** | `gvisor-net-client` (`gvisor`) -> `gvisor-openclaw-svc` (`10.96.74.175:18789`, `gvisor`) | Two separate gVisor Pods | **PASS**: CoreDNS resolved `gvisor-openclaw-svc` & `kubernetes.default.svc`; `HTTP GET /` returned `200` (`10316` bytes); WebSocket upgrade returned `101` + OpenClaw `connect.challenge` frame. |
| **Chromium 159 (Internal Sandbox)** | `chromedp/headless-shell:latest` **without `--no-sandbox`** + sidecar `cdp-probe` | `runtimeClassName: gvisor`, `RuntimeDefault` seccomp, `cap-drop: [ALL]`, `readOnlyRootFilesystem: true`, `/dev/shm` `512Mi` | **PASS**: `DevTools listening on ws://127.0.0.1:9222/...`; zygote `CapEff: 0000000000200000` (new userns) and gpu/broker/renderer `Seccomp: 2` active; sidecar `cdp-probe` ran `Page.navigate` + `Runtime.evaluate` -> `<html><head></head><body><h1>gvisor-159-cdp-sandbox-ok</h1></body></html>`. |
| **Chromium 124 (Internal Sandbox)** | `zenika/alpine-chrome:124` `--dump-dom` **without `--no-sandbox`** | `runtimeClassName: gvisor`, `RuntimeDefault` seccomp, `cap-drop: [ALL]`, `readOnlyRootFilesystem: true`, `/dev/shm` `512Mi` | **PASS (exit 0)**: Output `<html><head></head><body><h1>gvisor-124-sandbox</h1></body></html>`. |
| **Missing `RuntimeClass` Fail-Closed** | Pod with `runtimeClassName: gvisor-missing` | API admission | **PASS (rejected)**: `Forbidden: pod rejected: RuntimeClass "gvisor-missing" not found`. |
| **Unconfigured Handler Fail-Closed** | `RuntimeClass` pointing to `handler: runsc-missing` | Kubelet/containerd | **PASS (blocked)**: `FailedCreatePodSandBox: no runtime for "runsc-missing" is configured`. |

---

## 4. Reproducible Incompatibilities & Caveats

All items below are directly reproducible via `hack/spikes/gvisor/run-gvisor-spike.sh` or the commands in §3:

1. **`kubectl port-forward` fails against `runtimeClassName: gvisor` pods (`kind` + `containerd-shim-runsc-v1`)**:
   - Observed on both `127.0.0.1:9222` (`gvisor-chrome159-sandbox`) and `0.0.0.0:8080` (`gvisor-pf-test`): `failed to execute portforward in network namespace ... dial tcp4 127.0.0.1:8080: connect: connection refused`.
   - **Cause**: gVisor Sentry implements loopback (`127.0.0.1`) in userspace rather than in the CNI Linux network namespace; kubelet `nsenter` port-forwarding dials `127.0.0.1` inside the CNI netns.
   - **Impact**: `ClusterIP` Services, Pod-to-Pod IP (`eth0`), Gateway/Ingress, and same-pod sidecars (such as the W0-P08 CDP Broker on `127.0.0.1:9222` -> `0.0.0.0:9443`) work normally; `kubectl port-forward` must not be relied upon to reach gVisor pods directly.
2. **`/proc/sys/fs/inotify/max_user_watches` absent & `AF_NETLINK` `NETLINK_ROUTE` unsupported**:
   - Chromium logs `Failed to read /proc/sys/fs/inotify/max_user_watches` and `Could not bind NETLINK socket: Operation not supported (95)`, then continues cleanly. Workloads that fail fatally on `NETLINK_ROUTE` monitoring will need fallback handling.
3. **`/proc/self/status` shows `Seccomp: 0` on pod root processes despite `seccompProfile: RuntimeDefault`**:
   - Observed inside `gvisor-openclaw` and `gvisor-chrome159-sandbox`: outer processes show `Seccomp: 0` inside Sentry (Sentry itself enforces the syscall surface and implements guest `SECCOMP_SET_MODE_FILTER`, shown by Chromium renderer `Seccomp: 2`).
4. **Kubernetes `emptyDir`/`PVC` root ownership vs `git` (`2.39.5`)**:
   - Kubernetes mounts volumes with `uid 0`, `fsGroup 1000`; `git` rejects `/workspace` root unless commands operate in a `uid 1000`-owned subdirectory (`/workspace/repo`) or set `safe.directory`.
5. **Docker Desktop macOS `DOCKER_DEFAULT_PLATFORM=linux/amd64` + Rosetta trap**:
   - If `DOCKER_DEFAULT_PLATFORM=linux/amd64` is set on Apple Silicon, `kind` boots an `amd64` node container under Rosetta where Debian 13 `systemd-executor` crashes with `255/EXCEPTION` (`$$use_rosetta$$`). `setup-kind-gvisor.sh` overrides `DOCKER_DEFAULT_PLATFORM` to native architecture.

---

## 5. Agent Substrate + gVisor Integration Findings

Inspected `/tmp/agent-substrate` (`manifests/ate-install/sandboxconfig-gvisor.yaml`, `api/infra/k8s/ate/v1/workerpool_types.go`, `cmd/ateworker-gvisor/{main,runsc,flags,fscheckpoint}.go`, `internal/ocispec/gvisor.go`, `cmd/atecontroller/internal/controllers/workerpool_apply.go`):

1. **Direct `runsc` execution, not K8s `RuntimeClass`**:
   - `WorkerPool.Spec.SandboxClasses` selects `gvisor` (or `microvm`), resolving a cluster-scoped `SandboxConfig` (`ate.dev/v1`, e.g. `gvisor-default` pinning `20261102.0` `gvisor.tar.zstd`).
   - `atelet` DaemonSet fetches/caches `runsc` + `gvisor-bin/` on the node; `ateworker-gvisor` runs inside WorkerPool pods, delegates pod cgroups (`cgroup.Delegate`), shapes OCI specs (`ShapeGVisor`), and spawns `runsc` directly (`-no-root-container`, `--cpu-num-from-quota`, `--allow-suid`, `--host-settings=ignore`).
2. **WorkerPool pod security requirements (non-`restricted` PSA)**:
   - Because `ateworker-gvisor` invokes `runsc` (which `pivot_root()`s and nests cgroups/userns), `workerpool_apply.go` sets `runAsUser: 0`, `privileged: false`, `allowPrivilegeEscalation: false`, `appArmorProfile: Unconfined`, `seccompProfile: Unconfined`, and adds 9 Linux capabilities (`NET_ADMIN`, `SYS_ADMIN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`, `CHOWN`, `NET_RAW`, `SETFCAP`).
   - **Implication**: Agent Substrate's `ate-system` / worker namespace cannot enforce Kubernetes `PodSecurityAdmission: restricted` on the outer WorkerPool pods (even though actor code inside `runsc` is isolated by gVisor Sentry). Standalone K8s pods using `RuntimeClass: gvisor` *can* enforce PSA `restricted`.
3. **Snapshotting / checkpointing caveats (`VOLUMES`, `ROOTFS`, `MEMORY`)**:
   - Requires gVisor >= `20261019.0` (commits `b79256080dec` for separate `rootfs/` + `fs/` `fscheckpoint.pb` bundles and `29b97c66d945` for `-no-root-container` restore).
   - **Version-lock**: `MEMORY` restore requires the **exact same gVisor release** that created the checkpoint (`sandboxconfig-gvisor.yaml`).
   - **Mount invariance**: `/tmp` tmpfs sizing (`size=mem/2`) and durable-dir `tmpfs` mount options (`dev.gvisor.spec.mount.<v>.type=tmpfs`, `mode=0777`) must remain identical across `MEMORY` restores.
   - **Active sockets**: `runsc start` uses `-allow-connected-on-save` so open TCP sockets do not abort checkpointing; durable state must still be persisted outside memory snapshots per `OVERVIEW.md`.

---

## 6. Managed-Cluster Prerequisites & Unsupported Local Cases

| Environment | Support Status | Required Setup / Prerequisites |
|---|---|---|
| **GKE Standard / Autopilot (GKE Sandbox)** | **Supported (Reference Prod)** | Enable GKE Sandbox (`--sandbox type=gvisor`) on a dedicated node pool (`Container-Optimized OS` with containerd); exposes built-in `RuntimeClass: gvisor`. For Agent Substrate `ateworker-gvisor`, nodes also require unprivileged userns / `CAP_SETFCAP` and `atelet` DaemonSet privileges; `system-cluster-critical` `ResourceQuota` is required in `ate-system` on GKE (`atelet.yaml`). |
| **EKS / AKS / Bare-Metal Linux** | **Supported with node provisioning** | Linux kernel >= 4.14 (5.8+ recommended for unprivileged overlay whiteouts and `systrap` performance), `containerd` configured with `io.containerd.runsc.v1` + `runsc` + `gvisor-bin/`, `RuntimeClass: gvisor` (`handler: runsc`), and (for `microvm` alternative) KVM or `systrap` enabled. Standard managed EKS/AKS node pools do **not** ship `runsc` by default — requires a DaemonSet/AMI/node-image bootstrapper. |
| **`kind` on macOS / Linux (Docker Desktop / Docker Engine)** | **Supported for spikes & controller tests (`systrap`)** | Requires installing `runsc` + `containerd-shim-runsc-v1` + `gvisor-bin/` into the `kind` node container, configuring `containerd` `runtimes.runsc` with `platform = "systrap"`, and applying `RuntimeClass: gvisor`. Native arch must match host (avoid Rosetta `amd64` on arm64 Macs). |
| **Unsupported / Fail-Closed Cases** | **Rejected by Preflight** | Standard Docker Desktop Kubernetes (`docker-desktop` context), default `k3d`/`minikube`/`microk8s` without `runsc` configured, and Windows nodes lack `RuntimeClass: gvisor` / `runsc`. `kubeclaw` preflight **must fail closed** (`kubectl get runtimeclass gvisor` + capability probe pod) rather than falling back to `runc`. |

### Fail-Closed Preflight Contract

1. Verify `kubectl get runtimeclass gvisor` exists and maps to an active handler (for `RuntimeClass`-mode workloads such as standalone Browser Sandbox pods or non-Substrate K8s runs).
2. For Agent Substrate mode, verify `SandboxConfig` (`gvisor` class) resolves on `WorkerPool.status.sandboxClasses` and `atelet` DaemonSet is Ready on target nodes.
3. Never silently omit `runtimeClassName: gvisor` or fall back to `runc` when gVisor is requested by `isolation.level: sandboxed` or `tools.browser: true`.

---

## 7. Verification Summary

- `kubectl --context kind-w0-p05-gvisor get runtimeclass`: `gvisor` (`handler: runsc`).
- `kubectl --context kind-w0-p05-gvisor get nodes -o wide`: `w0-p05-gvisor-control-plane Ready v1.35.0 7.0.14-linuxkit containerd://2.2.0`.
- `./hack/spikes/gvisor/run-gvisor-spike.sh`: Exited `0` (verified Sentry kernel, OpenClaw health, `readOnlyRootFilesystem`, PVC + `emptyDir`, `fs.watch`, `git`, pod-to-pod DNS/HTTP/WS, Chromium 159 internal sandbox + live CDP DOM evaluation, and fail-closed missing `RuntimeClass`).
- `shellcheck -S warning -x hack/spikes/gvisor/*.sh`: Exited `0` (info `SC2016` on in-pod single-quoted `sh -c` script).
- Temporary cluster cleanup: `kind delete cluster --name w0-p05-gvisor` completed; `docker ps -a --filter name=w0-p05-gvisor` empty.
