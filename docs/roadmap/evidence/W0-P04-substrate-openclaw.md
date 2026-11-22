# W0-P04: Agent Substrate OpenClaw Spike Evidence

- **Phase**: `W0-P04`
- **Date**: 2026-11-21
- **Status**: Executable proof complete on isolated `kind` cluster (`kind-substrate`)
- **Pinned OpenClaw image**: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
- **Tested Agent Substrate release**: `v1.0.1` (tag commit `20778a6dbb01f13024642851bb592bf67c9fec05`; `origin/main` at clone time was `6a57479a7c6e9efb757da92419356edacaafe132`)
- **Spike kube context (kept running for W0-P06, W0-P07, W0-P10)**: `kind-substrate`
- **Spike artifacts**: [`hack/spikes/substrate/`](../../../hack/spikes/substrate/) (`workerpool.yaml`, `actor-template.yaml`, `ws-probe.mjs`, `spike.sh`, `README.md`)

---

## 1. Upstream Inspection (`github.com/agent-substrate/substrate`)

| Property | Observed Value |
|---|---|
| Repository | `https://github.com/agent-substrate/substrate.git` (cloned to `/tmp/agent-substrate`) |
| License | Apache License 2.0 (`LICENSE`) |
| Tested Release / Commit | `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`); `main` HEAD at clone `6a57479a7c6e9efb757da92419356edacaafe132` |
| Pre-built Release Images | `ghcr.io/agent-substrate/substrate/<component>:v1.0.1` (`linux/amd64` + `linux/arm64`) |
| Kubernetes CRDs (`ate.dev/v1`) | `csidriverconfigs.ate.dev` (Cluster), `sandboxconfigs.ate.dev` (Cluster), `workerpools.ate.dev` (Namespaced) |
| Control-Plane gRPC API | `substrate.ateapi.v1.Control` (`api/ateapi/v1/ateapi.proto`) backed by PostgreSQL (`ate-api-server`) |
| CLI / Installer | `cmd/ate-setup` (`install.ate.dev/v1alpha1`), `cmd/kubectl-ate` (`v1.0.1+dirty`, `darwin/arm64`) |
| Sandbox Runtime | Direct `runsc` (`release-20261102.0`, `systrap`) inside `ateworker-gvisor` pods via `SandboxConfig` (`gvisor-default`); **no** Kubernetes `RuntimeClass` object |
| Hard Cluster Requirements | Kubernetes `PodCertificateRequest` (`certificates.k8s.io/v1beta1`), `ClusterTrustBundle`, `ClusterTrustBundleProjection` feature gates; `net.ipv4.conf.all.proxy_arp=1` on nodes for gVisor loopback/pod networking; object store (S3/`rustfs` or GCS) + PostgreSQL |

### Why `docker-desktop` (`v1.34.3`) Could Not Be Used

Probing the existing `docker-desktop` context (`desktop-control-plane`, `v1.34.3`) failed immediately on missing certificate APIs:

```text
$ kubectl --context docker-desktop get clustertrustbundles
error: the server doesn't have a resource type "clustertrustbundles"
$ kubectl --context docker-desktop get podcertificaterequests
error: the server doesn't have a resource type "podcertificaterequests"
```

`cmd/podcertcontroller` requires `certificates.k8s.io/v1beta1` (`PodCertificateRequest` + `ClusterTrustBundle`), and every Substrate control-plane pod mounts `podCertificate` and `clusterTrustBundle` projected volumes. Therefore an isolated `kind` cluster (`kind-substrate`, `kindest/node:v1.37.0` `linux/arm64`) was provisioned via Substrate's `hack/create-kind-cluster.sh` with `ClusterTrustBundle: true`, `ClusterTrustBundleProjection: true`, `PodCertificateRequest: true`, and `certificates.k8s.io/v1beta1: "true"`.

---

## 2. Cluster Provisioning & `ate-system` Deployment

- **Cluster**: `KIND_CLUSTER_NAME=substrate` (`kind-substrate`), `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` (`linux/arm64`), `containerd://2.3.4`, `kind-registry` on `127.0.0.1:5001`.
- **Platform trap discovered**: The host shell exported `DOCKER_DEFAULT_PLATFORM=linux/amd64`. Under Rosetta/QEMU `amd64` emulation on Apple Silicon, `kindest/node:v1.37.0` (Debian 13 trixie, `systemd 257`) failed every systemd unit (`containerd.service`, `systemd-journald.service`) with `status=255/EXCEPTION`. Explicitly overriding `DOCKER_DEFAULT_PLATFORM=linux/arm64` produced a healthy native `aarch64` node.
- **Control-plane deploy**:

```bash
DOCKER_DEFAULT_PLATFORM=linux/arm64 ATE_INSTALL_KIND=true /tmp/ate-setup deploy ate-system \
  --context kind-substrate \
  --sandbox-classes=gvisor \
  --credential-provider='{"name":"k8s.io"}' \
  --ingress-allowed-spiffe-ids=spiffe://cluster.local/ns/ate-system/sa/atenet-client \
  --image-repo ghcr.io/agent-substrate/substrate \
  --image-tag v1.0.1 \
  --e2e-tuning \
  --rollout-timeout=3m0s
```

(`--e2e-tuning` sets `atelet` `--snapshot-upload-delay=2s` [default `5m`] and `--snapshot-detach-delay=30s` [default `30m`] so background S3 upload and node-local detachment are observable within a spike run.)

---

## 3. Packaging & Running OpenClaw on Agent Substrate

OpenClaw (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`, `USER node`, `ENTRYPOINT ["tini", "-s", "--"]`) runs unmodified (no custom wrapper image required) using:

1. [`hack/spikes/substrate/workerpool.yaml`](../../../hack/spikes/substrate/workerpool.yaml): `WorkerPool` `openclaw-pool` (`replicas: 2`, `sandboxClasses: [{ name: gvisor }]`, `template.resources.limits: { cpu: "2", memory: 3Gi }` -> `3008Mi` reported capacity per worker).
2. [`hack/spikes/substrate/actor-template.yaml`](../../../hack/spikes/substrate/actor-template.yaml): `ActorTemplate` `openclaw` in atespace `kubeclaw-spike`:
   - `args: ["node", "openclaw.mjs", "gateway", "--allow-unconfigured", "--bind", "lan", "--port", "18789"]`
   - `wakeupProbe: { httpGet: { path: "/healthz", port: 18789 }, timeoutSeconds: 60 }`
   - `volumes: [{ name: state, durableDir: {} }]` mounted at `/home/node/.openclaw`
   - `securityContext: { capabilities: { drop: ["ALL"] } }`
   - `resources.limits: { cpuMillicores: 2000, memoryBytes: 2147483648 }` (`2Gi`)
   - `snapshotConfig.preferredFidelity: SNAPSHOT_FIDELITY_MEMORY`

---

## 4. Lifecycle Proofs & Measured Latency

All measurements below were observed on `kind-substrate` (Apple Silicon `linux/arm64`, gVisor `release-20261102.0`, `systrap` platform):

| Lifecycle Operation | Observed Result | Measured Latency / Size |
|---|---|---|
| **WorkerPool rollout** (`replicas: 2`) | Both pods `READY` (`WORKER_STATE_ACTIVE`, `0/3008Mi`) | `17s` (first deploy); `atelet` fetched `gvisor` `20261102.0` (`v7`) + `20261026.0` (`v6`) in ~`1.0s` each |
| **Golden snapshot build** (`create actor-template`) | Golden actor booted OpenClaw under `runsc`, passed `/healthz`, checkpointed, tagged (`839a759c...`), and deleted | `~15s` (once worker capacity >= `2Gi`); golden snapshot size in `rustfs`: **`45M`** |
| **Actor creation** (`create actor openclaw-1`) | Created `ACTOR_STATE_SUSPENDED` at generation 1 pointing at golden tag | `< 1s` |
| **Activation from golden tag** (`resume actor`) | `ACTOR_STATE_RUNNING` on `openclaw-pool-79cbc49d69-mccdb` (`10.244.0.26`) | **`0.68s`** CLI (`openclaw-1`); **`0.24s`** CLI (`openclaw-spike` warm cache) |
| **HTTP reachability** (`kubectl ate proxy actor ... 18789:18789`) | `GET /healthz` -> `200 OK` (`{"ok":true,"status":"live"}`, `server: envoy`, `x-envoy-upstream-service-time: 3`); `GET /` -> `200` (`10316` bytes) | `3ms` upstream Envoy latency |
| **WebSocket reachability** ([`ws-probe.mjs`](../../../hack/spikes/substrate/ws-probe.mjs)) | `EVENT connect.challenge` -> `CONNECT_OK protocol=4` (`server.version: 2026.6.10`) -> `HEALTH_OK ok=true` (`durationMs: 25`) | Connected through `atenet-router` Envoy tunnel |
| **Idle behavior** | Stays `ACTOR_STATE_RUNNING` indefinitely; Agent Substrate has **no** built-in idle auto-suspension timer (external caller must invoke `SuspendActor`) | Observed unchanged until `suspend actor` |
| **Suspension & checkpoint** (`suspend actor`) | `ACTOR_STATE_SUSPENDED`; `locality: substrate-control-plane`; `ate.actor.checkpoint.duration.worker_checkpoint: 222.6ms` (`total: 227.1ms`, second run `158.3ms`) | **`0.50s–0.60s`** CLI; async S3 upload at +2s took **`316.2ms`**; actor snapshot size in `rustfs`: **`42M`** |
| **Node-local resume** (`locality` present) | `Atelet/Restore`: `total=111.5ms` (`worker_restore=107.7ms`, `manifest_fetch=0.065ms`, `download=0`) | **`0.16s–0.25s`** CLI |
| **Detached S3 on-demand wakeup** (>30s detach, `locality` cleared) | `openclaw-1` resumed onto **other** worker pod `openclaw-pool-79cbc49d69-p4fl4` (`10.244.0.25`) on `kubectl ate proxy actor` without `resume actor`; `Atelet/Restore`: `total=683.5ms` (`download=451.9ms`, `worker_restore=215.3ms`) | **`3.073s`** end-to-end client time to first `HTTP 200 /healthz`; Node.js event loop resumed with continuous `intervalMs: 95850` |
| **Revert (`revert actor`)** | Transitioned `ACTOR_STATE_RUNNING` -> `ACTOR_STATE_SUSPENDED` at durable snapshot; subsequent `resume actor` succeeded | `< 1s` |
| **Deletion (`delete actor`)** | Terminated workload, released worker capacity (`0/1000` actors, `0/2000` mCPU, `0/3008Mi` RAM) | `< 1s` |

Reproducible end-to-end verification script run: `KUBECTL_ATE=/tmp/kubectl-ate KUBE_CONTEXT=kind-substrate ./hack/spikes/substrate/spike.sh` exited `0` (with `shellcheck -x` passing).

---

## 5. Failure Cases & Reproducible Blockers Observed

1. **Worker memory overhead mismatch (`AssignWorker` failure)**:
   - Setting `WorkerPool` `limits.memory: 2Gi` caused `ateworker-gvisor` to reserve `64 MiB` for itself and advertise `1984 MiB` (`2080374784` bytes). An `ActorTemplate` requesting `2Gi` (`2147483648` bytes) looped with:
     `while resuming golden actor: workflow failed at step AssignWorker: no worker has room for the actor`
   - Raising `WorkerPool` `limits.memory: 3Gi` (`3008 MiB` capacity) resolved placement immediately.
2. **OpenClaw Control UI WebSocket protocol & device identity**:
   - OpenClaw `2026.6.10` rejected WS `minProtocol: 3` with `PROTOCOL_MISMATCH` (`expectedProtocol: 4`).
   - Using `client.id: "openclaw-control-ui"` without device keypair or `dangerouslyDisableDeviceAuth` failed with `CONTROL_UI_DEVICE_IDENTITY_REQUIRED`.
   - Using `client.id: "gateway-client"`, `mode: "backend"`, `protocol: 4` with `OPENCLAW_GATEWAY_TOKEN` succeeded for `connect` + `health`, while privileged RPCs (`sessions.patch`, `sessions.list`) returned `missing scope: operator.admin` / `operator.read` without a paired Ed25519 device identity.
3. **Admission / precondition rejections verified**:
   - Unpinned image (`ghcr.io/openclaw/openclaw:2026.6.10` without `@sha256:...`): `InvalidArgument: must be pinned by digest (changing the image invalidates snapshots)`
   - Missing atespace on `create actor`: `FailedPrecondition: actor template not found`
   - Deleting non-empty atespace: `FailedPrecondition: Atespace kubeclaw-spike is not empty`
4. **No `kubectl ate exec` / `cp`**: `kubectl-ate` exposes `logs`, `proxy`, `suspend`, `resume`, `revert`, `create/get/delete`, `top`, `admin` — no interactive `exec` into actors.

---

## 6. Internal Substrate Objects Inventory (Never Public KubeClaw API)

| Layer | Resource / Component | Namespace / Store | Purpose |
|---|---|---|---|
| **K8s CRD** | `WorkerPool` (`ate.dev/v1`) | `kubeclaw-spike` | Reconciled by `ate-controller` into warm `Deployment` (`openclaw-pool`), `ServiceAccount/ateworker`, and `NetworkPolicy/substrate-openclaw-pool` (ingress from `atenet-router` only). |
| **K8s CRD** | `SandboxConfig` (`ate.dev/v1`) | Cluster-scoped (`gvisor-default`) | Pinned `gvisor.tar.zstd` URLs + SHA-256 digests (`v6`/`v7`); synced to workers by `atelet`. |
| **K8s CRD** | `CSIDriverConfig` (`ate.dev/v1`) | Cluster-scoped | Optional external CSI volume driver configs (unused in `durableDir` spike). |
| **K8s Core** | **No `RuntimeClass`** | — | Substrate executes `runsc` directly inside `ateworker-gvisor` pods (`runAsUser: 0`, `SeccompProfile: Unconfined`, `AppArmorProfile: Unconfined`, 9 Linux caps: `NET_ADMIN`, `SYS_ADMIN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`, `FOWNER`, `CHOWN`, `NET_RAW`, `SETFCAP`). |
| **K8s Core** | `ClusterTrustBundle` (5 bundles) | Cluster-scoped | Issued by `podcertificate-controller` (`podidentity`, `servicedns`, `postgres`, `egress-mitm`) + apiserver serving bundle. |
| **Substrate DB** | `Atespace`, `ActorTemplate`, `Actor`, `Worker`, `ActorAssignment`, `Tag`, `EgressPolicy` | PostgreSQL (`ate-system/postgres-0`, `1Gi` PVC) | High-frequency actor/worker state managed via `ate-api-server` gRPC (not Kubernetes etcd). |
| **Snapshot Store** | `rustfs` (`1Gi` PVC, bucket `ate-snapshots`) | `ate-system/rustfs` | S3-compatible store for golden tags (`tags/<uuid>`) and actor checkpoints (`actors/<uid>/snapshots/<uuid>`). |
| **Control & Data Plane** | `ate-api-server`, `ate-controller`, `ate-idp-server`, `atelet` (DaemonSet), `atenet-router`, `atenet-egress`, `k8s-credential-provider`, `podcertificate-controller` | `ate-system`, `podcertificate-controller-system`, `otel-system` | Full control plane, gRPC auth/JWT IDP, node sandbox/snapshot manager, Envoy ingress/egress PEPs, and OTel/Jaeger/Prometheus stack. |

---

## 7. Lifecycle Mapping Risks for KubeClaw

1. **OpenClaw Singleton WS Daemon vs. Suspend/Resume**:
   - OpenClaw holds active inbound WebSocket sessions (Control UI / CLI) and outbound persistent messaging provider sockets (WhatsApp Baileys, Telegram, Slack, Discord).
   - Calling `SuspendActor` freezes the Node.js process (`runsc checkpoint`) and tears down the sandbox network stack, immediately severing all TCP/WebSocket connections (`atunnel` / `atenet-router`). On resume, clients must reconnect, and upstream messaging providers will remain offline while suspended — an idle OpenClaw instance serving always-on chat channels **cannot** simply be suspended unless a gateway/webhook wake-up bridge or `minReady: 1` policy keeps it active or wakes it on inbound webhook events.
2. **No Automatic Idle Suspension in Substrate**:
   - Agent Substrate does not auto-suspend idle actors. KubeClaw's controller/router integration must implement idle detection (or explicit policy via `scale.minReady`) if idle suspension is desired, and must account for active WS/heartbeat loops inside OpenClaw.
3. **Secrets in Memory Snapshots (`OPENCLAW_GATEWAY_TOKEN` / Env Vars)**:
   - Under `SNAPSHOT_FIDELITY_MEMORY`, every container `env` variable and in-memory secret is serialized into the `42M`–`45M` gVisor checkpoint in `rustfs` (even though `atelet` logs print `[REDACTED]`). Any durable provider API keys (`ANTHROPIC_API_KEY`, `GH_TOKEN`) MUST be mediated by `atenet-egress` (`k8s-credential-provider`) or an external Model Gateway rather than placed in `ActorTemplate.containers[].env` (per `OVERVIEW.md` Invariant #5).
4. **Snapshot Portability vs. `ActorTemplate` Immutability & Workspace Durability**:
   - `ActorTemplate` is immutable, images must be pinned by `@sha256:`, and memory checkpoints are bound to the exact `gvisor` `sandbox_bundle_hash` + architecture (`arm64` `sha256:4c1a0006...`). Upgrading OpenClaw or `gvisor-default` invalidates `SNAPSHOT_FIDELITY_MEMORY` restores across versions; durable user workspace/state must be separated from ephemeral memory checkpoints (investigated in `W0-P07`).
5. **Kubernetes Version & Node Privilege Coupling**:
   - Requires `PodCertificateRequest` + `ClusterTrustBundle` (`v1.35+` or feature-gated `v1.36`/`v1.37`) and privileged `atelet` + `ateworker-gvisor` (`runAsUser: 0`, `Unconfined` seccomp/AppArmor, `NET_ADMIN`/`SYS_ADMIN`). Managed Kubernetes preflight checks must verify both `ClusterTrustBundle`/`PodCertificateRequest` availability and node `atelet` compatibility before claiming Agent Substrate support.
6. **Memory Sizing Headroom**:
   - `WorkerPool` pods reserve `64 MiB` overhead; KubeClaw's compiler must pad `WorkerPool` memory limits above the OpenClaw actor's `resources.limits.memoryBytes` so `AssignWorker` never stalls.

---

## 8. Verification Outputs

- `kubectl --context kind-substrate get pods -A`: all 12 `ate-system` pods, `podcertificate-controller`, `otel-system` (3 pods), `kube-system` (7 pods), `local-path-provisioner`, and `kubeclaw-spike/openclaw-pool` (2/2) `Running` (plus `rustfs-bucket-init` `Completed`).
- `kubectl --context kind-substrate get runtimeclass`: `No resources found` (expected: Agent Substrate manages `runsc` via `SandboxConfig`, not K8s `RuntimeClass`).
- `go test ./...`: `ok github.com/iMerica/kubeclaw/cmd/kubeclaw` (other packages `[no test files]`).
