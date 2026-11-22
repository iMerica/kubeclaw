# W0-P06: kagent 1.0+ BYO and A2A Fit Spike — Evidence Report

- **Phase**: `W0-P06`
- **Date**: `2026-11-21`
- **Baseline commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Tested upstream release**: `kagent` **`v1.0.1`** (published `2026-11-12T01:05:00Z`, commit `558e3d761d8ed2b0d23bfef1867a9d1915210121`)
  - Helm `kagent` chart: `oci://ghcr.io/kagent-dev/kagent/helm/kagent:1.0.1` (`sha256:1c491dde742b91acd8056786177279d3ba8d61fc2c314f6dce66d00ea4bfe9c1`)
  - Helm `kagent-crds` chart: `oci://ghcr.io/kagent-dev/kagent/helm/kagent-crds:1.0.1` (`sha256:6fda1c3d10ebc67b7e38dc8361700aebbe5ee73fcc205c5fd2cc2de9e1b85eeb`)
- **Recommendation**: **`REJECT`** (do not adopt `kagent` in KubeClaw's core production stack; KubeClaw's own controller should target Agent Substrate directly).

---

## 1. Executive Summary

We inspected `kagent` `v1.0.1` source, deployed its `v1alpha3` CRDs into an isolated `kind` cluster (`w0-p06-kagent`), verified live CRD admission rules, and implemented an isolated Go BYO A2A adapter in [`hack/spikes/kagent/`](../../hack/spikes/kagent/README.md) that bridges `kagent`'s `lf.a2a.v1.A2AService` gRPC + `/readyz` contract to OpenClaw Gateway's WebSocket v3 protocol (`connect.challenge` -> `connect` -> `chat.send` -> `chat` stream / `chat.abort`).

**Findings:**
1. **A2A gRPC boundary works mechanically, but requires a permanent protocol-translation sidecar/shim**: OpenClaw Gateway (`ghcr.io/openclaw/openclaw:2026.6.10`) speaks WebSocket JSON frames on port `18789` and HTTP `/healthz`, whereas `kagent` `v1.0.1` BYO hardcodes `lf.a2a.v1.A2AService` over gRPC (`h2c`) on `http://127.0.0.1:80` and `GET /readyz` on `:8081`.
2. **kagent 1.0+ duplicates KubeClaw's control plane while adding heavy mandatory dependencies**: `kagent` `v1.0.1` requires PostgreSQL (`kagent-postgres-owner` + `kagent-postgres-readwrite` secrets and schema migrations), its own `kagent-controller` + `kagent-ui` + `kagent-tools` (which ships a `ClusterRole` `kagent-tools-cluster-admin-role`), and still delegates all sandboxing, snapshots, egress, and actor lifecycle to **Agent Substrate** (`ate.dev/v1`).
3. **BYO agents lose kagent's declarative features**: On a `byo` `Harness`, structured output is rejected, `spec.kagent.memory` and `spec.kagent.compaction` are unavailable, and `AgentTemplate` fields (`modelConfig`, `systemMessage`, `tools`, `skills`) are ignored unless the BYO binary implements `kagent.runtime.v1.BootstrapService` and re-parses `/config/config.json`.
4. **Branding vs. architectural value**: Adopting `kagent` adds CNCF/kagent branding at the cost of an extra control plane, mandatory PostgreSQL, `TaskStore` coupling, and a lossy WS-to-A2A-gRPC adapter that strips OpenClaw's native Canvas (`/ __openclaw__/canvas/`), A2UI, and persistent messaging provider sessions. KubeClaw already owns its stable `OpenClaw` CRD and can compile directly to Agent Substrate (`W0-P04`).

---

## 2. kagent 1.0+ Architecture & BYO Contract (Observed in `v1.0.1`)

### 2.1 CRDs Installed (`kagent-crds:1.0.1`)

Verified live in `kind-w0-p06-kagent` (`kagent-spike` namespace):

```text
$ helm upgrade --install kagent-crds oci://ghcr.io/kagent-dev/kagent/helm/kagent-crds --version 1.0.1 --namespace kagent-spike --create-namespace --kube-context kind-w0-p06-kagent --wait
$ kubectl --context kind-w0-p06-kagent get crd | grep -E 'kagent|agent' || true
agents.api.kagent.dev                 2026-11-21T19:15:58Z
agenttemplates.api.kagent.dev         2026-11-21T19:15:58Z
egresspolicies.api.kagent.dev         2026-11-21T19:15:58Z
harnesses.api.kagent.dev              2026-11-21T19:15:58Z
modelconfigs.api.kagent.dev           2026-11-21T19:15:58Z
modelproviderconfigs.api.kagent.dev   2026-11-21T19:15:58Z
remotemcpservers.api.kagent.dev       2026-11-21T19:15:58Z
sandboxtemplates.api.kagent.dev       2026-11-21T19:15:58Z
```

### 2.2 `Harness` / `AgentTemplate` / `Agent` BYO Contract

From `/tmp/kagent-v1.0.1/helm/kagent-crds/templates/api.kagent.dev_harnesses.yaml`, `go/core/internal/translator/byo/compiler.go`, and `go/core/internal/substrate/actor_template.go`:

1. **Admission rules on `Harness` (`api.kagent.dev/v1alpha3`)**:
   - `spec.byo: {}` is mutually exclusive with `kagent`, `codex`, `claude`.
   - `spec.workload.image` is **required** and must match `^[^[:space:]@]+@sha256:[a-f0-9]{64}$`.
   - `spec.workload.command` is **required** (1–32 entries).
   - `spec.substrate.workerPoolRef.name` and `spec.substrate.snapshotPolicy.location` are **required**.
   - Verified live against `kind-w0-p06-kagent` API server:
     - Valid BYO manifests (`hack/spikes/kagent/manifests/kagent-byo-openclaw.yaml`) created `Harness`, `AgentTemplate`, and `Agent`.
     - Invalid BYO manifest (tag-only image + omitted `workload.command`) was rejected with:
       - `spec.workload.image: Invalid value: "ghcr.io/openclaw/openclaw:2026.6.10": spec.workload.image in body should match '^[^[:space:]@]+@sha256:[a-f0-9]{64}$'`
       - `spec: Invalid value: BYO harnesses must specify workload.command`
2. **Runtime contract inside Agent Substrate Actor**:
   - **A2A gRPC endpoint**: `byo/compiler.go#L95` hardcodes `SupportedInterfaces: [{URL: "http://127.0.0.1:80", ProtocolBinding: GRPC}]`. JSON-RPC-only agents are never reached. (Note: standard non-root Kubernetes pods without `CAP_NET_BIND_SERVICE` cannot bind `:80` directly.)
   - **Readiness probe**: `substrate/actor_template.go#L118-L121` hardcodes `WakeupProbe: HttpGet{Path: "/readyz", Port: 8081}, TimeoutSeconds: 30`.
   - **Bootstrap & `TaskStore` coupling**: `kagent` injects `KAGENT_BOOTSTRAP_JSON` (`kagent.runtime.v1.BootstrapService/GetBootstrapConfig`). Crucially, `a2agateway/interactions.go#L103-L112` calls `GetSendResult` against kagent's PostgreSQL `TaskStore` after quiescent `Task` responses — meaning opaque BYO agents that return `Task` objects without either integrating `kagent/go/adk/pkg/app` (`TaskStoreService` gRPC callbacks) or returning stateless `Message` objects hit gateway persistence mismatches.
   - **Non-configurable substrate policy**: `actor_template.go#L131` hardcodes `SnapshotConfig.PreferredFidelity = SNAPSHOT_FIDELITY_VOLUMES` and mounts `/data` (`DurableDir`), `/run/kagent/egress/trust-bundle.pem`, and `/run/kagent/identity/name`.

---

## 3. Executable Proof: OpenClaw-to-kagent BYO A2A Adapter

Implemented in [`hack/spikes/kagent/`](../../hack/spikes/kagent/) as an isolated Go module (`github.com/a2aproject/a2a-go/v2 v2.7.0`, `github.com/coder/websocket v1.8.14`, `google.golang.org/grpc v1.79.3`):

- [`adapter.go`](../../hack/spikes/kagent/adapter.go) & [`main.go`](../../hack/spikes/kagent/main.go):
  - Serves `lf.a2a.v1.A2AService` over gRPC (`h2c`) + `/.well-known/agent-card.json` (advertising `GRPC` transport).
  - Serves `GET /readyz` on `:8081`, failing closed (`503`) unless OpenClaw Gateway `/healthz` returns `200`.
  - Translates A2A `SendMessage`, `SendStreamingMessage`, and `CancelTask` into OpenClaw Gateway WebSocket v3 frames (`connect.challenge` -> `connect` -> `chat.send` -> `event: "chat"` `delta`/`final`/`aborted`/`error` -> `chat.abort`).
- [`adapter_test.go`](../../hack/spikes/kagent/adapter_test.go) (`go test -v -race ./...`):

```text
=== RUN   TestReadinessFailClosedAndReady
--- PASS: TestReadinessFailClosedAndReady (0.00s)
=== RUN   TestA2AGRPCSendMessageCrossesBoundary
--- PASS: TestA2AGRPCSendMessageCrossesBoundary (0.01s)
=== RUN   TestA2AGRPCStreamingCrossesBoundary
--- PASS: TestA2AGRPCStreamingCrossesBoundary (0.01s)
=== RUN   TestA2AGRPCCancelTaskTriggersChatAbort
--- PASS: TestA2AGRPCCancelTaskTriggersChatAbort (0.01s)
=== RUN   TestAgentCardAdvertisesGRPC
--- PASS: TestAgentCardAdvertisesGRPC (0.00s)
PASS
ok  	github.com/iMerica/kubeclaw/hack/spikes/kagent	1.270s
```

This proves a real `a2aclient` over gRPC (`a2agrpc.WithGRPCTransport`, identical to kagent's `RuntimeDialer`) crosses the A2A boundary into OpenClaw Gateway's WebSocket v3 protocol and back, including streaming deltas and cancellation.

*(Environment note: after `kagent-crds:1.0.1` installation and live `Harness`/`AgentTemplate`/`Agent` admission tests succeeded on `kind-w0-p06-kagent`, the host Docker Desktop daemon's `/var/lib/desktop-containerd/daemon/io.containerd.metadata.v1.bolt/meta.db` became `read-only file system`, preventing image loading for the live in-cluster `openclaw-byo-spike` pod probe and preventing `kind delete cluster --name w0-p06-kagent` cleanup.)*

---

## 4. Architectural Value vs. Branding Value

### 4.1 What kagent 1.0+ provides vs. what KubeClaw + Agent Substrate already have

| Capability | Provided by `kagent` 1.0+ | Already provided by KubeClaw + Agent Substrate | Net value of `kagent` |
|---|---|---|---|
| Sandboxed gVisor/microVM execution & suspend/resume | Delegates to Agent Substrate (`ActorTemplate`, `WorkerPool`) | Direct `OpenClaw` controller -> Agent Substrate (`W0-P04`) | **Zero** (pure pass-through) |
| Default-deny egress & credential mediation | Compiles `EgressPolicy` to Agent Substrate egress | Direct `NetworkPolicyBackend` / Substrate egress (`W0-P10`) | **Zero** (adds a second policy CRD) |
| Agent CRD & user contract | `Harness` + `AgentTemplate` + `Agent` (`v1alpha3`) | Stable `kubeclaw.ai/v1alpha1` `OpenClaw` CRD (`OVERVIEW.md`) | **Negative** (duplicates & leaks `WorkerPool`/`Harness` concepts) |
| A2A multi-agent gateway & UI | `kagent-controller` A2A HTTP/gRPC gateway + `kagent-ui` | OpenClaw already has its own Gateway WS, Control UI, Canvas, and messaging channels | **Branding / optional external A2A only** |

### 4.2 Adapter Maintenance Cost & Feature Loss for BYO OpenClaw

1. **Control-plane bloat**: `helm template kagent ... --version 1.0.1` renders `kagent-controller`, `kagent-ui`, `kagent-tools` (with `ClusterRole/kagent-tools-cluster-admin-role`), and requires an external **PostgreSQL** database + schema migrations. Maintaining this for a single-maintainer platform violates `OVERVIEW.md` ("Low maintenance for a solo maintainer" and "Maximize CNCF logo count" non-goal).
2. **Protocol impedance mismatch**: Translating OpenClaw's stateful WebSocket v3 protocol (long-lived `connect` sessions, `chat.send`, Canvas `/__openclaw__/canvas/`, A2UI, and outbound WhatsApp/Slack/Telegram/Discord provider connections) into stateless/turn-based A2A gRPC (`SendMessage` on port `80`) requires maintaining a permanent Go/Node bridge binary inside every OpenClaw image, handling `TaskStore` DB synchronization, and still loses OpenClaw's native Canvas and messaging-channel semantics.
3. **BYO feature loss**:
   - `OutputSchema` is rejected on `byo` (`translator/compiler.go#L332-L334`).
   - `spec.kagent.memory` and `spec.kagent.compaction` are unavailable on `byo`.
   - `AgentTemplate` `modelConfig`, `systemMessage`, `tools` (`RemoteMCPServer`), and `skills` are bypassed unless OpenClaw is modified to consume `kagent.runtime.v1.BootstrapService` (`/config/config.json`), which conflicts with OpenClaw's own `openclaw.json` configuration model.
4. **Upgrade & API churn**: `kagent` 1.0.0 broke all 0.x installations (no automated upgrade path; CRD group moved to `v1alpha3`), and `BYOHarness` is explicitly documented in the CRD schema as `"kagent's private A2A contract"`.

---

## 5. Recommendation: `REJECT`

- **Decision**: **`REJECT`** `kagent` from KubeClaw's production architecture.
- **Rationale**: KubeClaw's `OpenClaw` controller should target **Agent Substrate** (`ate.dev/v1` / `ateapi/v1`) directly (as validated in `W0-P04`) without interposing `kagent` `v1alpha3` CRDs, PostgreSQL, or a lossy OpenClaw-to-A2A-gRPC BYO adapter.
- **Exit / revisit option**: If KubeClaw later wants external A2A interoperability (Wave 9+), expose an optional, standalone A2A adapter endpoint in front of OpenClaw Gateway without adopting `kagent`'s controller, CRDs, or PostgreSQL dependency.
