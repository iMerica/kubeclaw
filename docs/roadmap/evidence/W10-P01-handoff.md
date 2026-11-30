# W10-P01 Handoff: Implemented Branch, ADRs, and Ownership Boundaries

Date: 2026-11-29
Phase: `W10-P01`
Branch: `platform-runtime-overhaul` (HEAD `54b1c7c`, code baseline `3f74bac`)
Status: `complete`

## 1. Current-State Repository Inventory

### 1.1 CRDs and Public APIs

| GVK / API | Location | Scope | Authoritative vs Generated | Owner |
|---|---|---|---|---|
| `kubeclaw.ai/v1alpha1`, `kind: OpenClaw` | `api/v1alpha1/*_types.go` | Namespaced (`shortName: oc`) | Authoritative Go types; `config/crd/bases/kubeclaw.ai_openclaws.yaml` generated via `api/v1alpha1/cmd/crdgen`; `zz_generated.deepcopy.go` generated | KubeClaw (`api/v1alpha1`) |
| `internal/intent.OpenClawIntent` | `internal/intent/types.go`, `normalize.go` | Internal IR | Derived / normalized from `v1alpha1.OpenClaw` | KubeClaw (`internal/intent`) |
| `internal/configfile` (`openclaw.yaml`) | `internal/configfile/configfile.go` | Local CLI file | Authoritative user config file serialized as `kubeclaw.ai/v1alpha1` `OpenClaw` | KubeClaw (`internal/configfile`) |
| Upstream `ate.dev/v1` (`WorkerPool`, `SandboxConfig`, `CSIDriverConfig`) | `deploy/dependencies/substrate/**`, `internal/backend/kubernetes/substrate/**` | Cluster / Namespaced | Upstream Agent Substrate `v1.0.1` CRDs; KubeClaw renders/applies | Agent Substrate (upstream) / KubeClaw adapter |
| Upstream `substrate.ateapi.v1` (`Control` gRPC) | `internal/backend/kubernetes/internal/ateapiv1/**` | Internal gRPC | Generated/vendored client for `Atespace`, `ActorTemplate`, `Actor`, `Worker`, `Tag`, `EgressPolicy` | Agent Substrate (upstream) / KubeClaw adapter |

### 1.2 Controllers and Reconcilers

| Controller / Process | Entrypoint & Package | Resources Read | Resources Written | Finalizers | Owner |
|---|---|---|---|---|---|
| `kubeclaw-controller` | `cmd/controller/main.go`, `internal/controller/{controller,reconciler,dynamic_store}.go` | `kubeclaw.ai/v1alpha1` `OpenClaw` (get/list/watch) | `openclaws` (finalizers), `openclaws/status` (ObservedGeneration, Target, Phase, Conditions, Endpoint, DurabilityTier, Diagnostics), core `Events` (create/patch) | `kubeclaw.ai/finalizer` (`FinalizerName`) | KubeClaw (`internal/controller`) |
| `ate-controller` (upstream) | `deploy/dependencies/substrate/ate-controller.yaml` | `ate.dev/v1` `WorkerPool`, `SandboxConfig` | Worker pods, ingress-only `NetworkPolicy` | Upstream managed | Agent Substrate |

**Notable implementation fact (drift from Wave 2/4):** `cmd/controller/main.go` defaults `handler` to `controller.NoopHandler{}` when `opts.Handler == nil`, and `config/rbac/role.yaml` grants permissions only for `kubeclaw.ai/openclaws` (+ `/status`, `/finalizers`) and core `events`. Live production reconciliation is composed in `internal/backend/kubernetes/production/stack.go` (invoked by `kubeclaw deploy` and e2e tests) rather than wired into `cmd/controller/main.go` yet.

### 1.3 Backend Interfaces and Adapters

All backends implement `internal/backend.Backend` (`internal/backend/interfaces.go`) composing six sub-interfaces: `RuntimeBackend`, `NetworkPolicyBackend`, `CredentialBackend`, `ModelGatewayBackend`, `StorageBackend`, `TelemetryBackend`.

- **Local Docker Sandbox backend (`internal/backend/docker/**`)**:
  - `local/stack.go`: Composes local stack.
  - `runtime/`: `sbx v0.54.0` microVM lifecycle, preflight, runner.
  - `network/`: `sbx` per-sandbox policy compilation, parser, DNS rebinding check (ADR-015).
  - `credential/`: `sbx secret set-custom` mediated header injection + secret resolver.
  - `storage/`: Explicit `<STATE_DIR>:/home/node/.openclaw` + workspace `virtiofs` mount, atomic writes, pathguard.
  - `openclaw/`: OpenClaw `2026.6.10` launcher, `sbx` kit, gateway env, health probe.
  - `tools/`: Dedicated browser `sbx` sandbox + CDP broker with capability URL auth (ADR-015).
- **Production Kubernetes backend (`internal/backend/kubernetes/**`)**:
  - `production/{stack,live,access}.go`: Composes production stack.
  - `bootstrap/`: Cluster preflight (`PodCertificateRequest`, `ClusterTrustBundle`, `gvisor`, `proxy_arp`, CNI probe), `ate-setup` planner, `V4_ONLY` DNS family.
  - `substrate/`: Agent Substrate `v1.0.1` `RuntimeBackend` (`ateapi/v1` `ActorTemplate`, `Actor`, `WorkerPool`, suspend/resume).
  - `network/`: `ateapi/v1` `EgressPolicy` compiler + defense-in-depth CNI `NetworkPolicy` (`WorkerPool`, `atenet-egress`).
  - `credential/`: `k8s-credential-provider` (`k8s.io`) `ate-secret://` bindings + default-deny namespace policy.
  - `model/`: Agentgateway `v1.7.0` (`apiKey.mode: strict`, CEL header extraction, DB-free localRateLimit, `deploy/model-gateway/**`).
  - `storage/`: 4-tier persistence (`durableDir` / `ExternalVolumes` `CSIDriverConfig`), S3 HTTPS object store, `ATESPRSE+zstd` snapshot scanner.
  - `browser/`: Standalone gVisor pod + CDP broker (ADR-016.2; accepted in `49832eb`, excluded from W4-P10 smoke gate per ADR-019).
  - `telemetry/`: OpenTelemetry OTLP exporter + `deploy/otel/**`.

### 1.4 Policy, Compiler, Status, Ownership, and Lifecycle

- `internal/policy/**`: Authoritative policy normalization, validation, capability negotiation (`capability/`), egress matching (`match/`), schema (`schema/`), model governance (`model/`), credential authorization (`credential/`), and audit hooks (`audit.go`) — consolidated per ADR-021.
- `internal/compiler/`: Intent compiler (`compiler.go`, `plan.go`) delegating to `internal/policy`.
- `internal/audit/`: Structured audit event model and redaction.
- `internal/status/`: Deterministic `Ready`, `PolicyEnforced`, `CredentialsReady`, `CapabilitySupported` conditions and `Phase` computation.
- `internal/ownership/`: Generated resource ownership metadata and cleanup.
- `internal/openclaw/`: `openclaw.json` renderer and JSON schema validator (`openclaw-2026.6.10.schema.json`).
- `internal/install/{preflight,dependencies,secrets}/`: Preflight checker, pinned dependency installer (`deploy/dependencies/compatibility-manifest.yaml`), secure secret bootstrap.
- `internal/upgrade/`, `internal/uninstall/`: Upgrade orchestrator and retention-aware uninstaller.
- `internal/promotion/`: Local-to-production dry-run and semantic diff.

### 1.5 CLI Surface (`cmd/kubeclaw/`)

Registered commands in `cmd/kubeclaw/main.go`:
- **Core**: `dev`, `deploy`
- **Policy**: `policy`, `allow`, `deny`, `model`, `credential`
- **Ops**: `status`, `doctor`, `logs`, `connect`, `version`
- **Unregistered files present**: `cmd/kubeclaw/destroy.go`, `cmd/kubeclaw/upgrade.go` (present in `cmd/kubeclaw/`, not registered on `rootCmd` in `main.go`).

### 1.6 Accepted ADRs (`docs/roadmap/DECISIONS.md`)

All 21 ADRs (`ADR-001` through `ADR-021`) are `accepted`:
- `ADR-001..004`: Stable `kubeclaw.ai/v1alpha1` intent API, local Docker Sandbox, production Agent Substrate + gVisor, portable policy parity.
- `ADR-005..006`: `sbx v0.54.0` local rules; Agent Substrate `v1.0.1` + direct `runsc` `20261102.0` production rules.
- `ADR-007`: `kagent v1.0.1` **REJECTED**.
- `ADR-008..010`: Two-layer egress (`atunnel`/`atenet-egress` + CNI `NetworkPolicy`), mediated header credentials (`k8s-credential-provider`), Agentgateway `v1.7.0` default model gateway (LiteLLM/Bifrost rejected).
- `ADR-011..014`: 4-tier persistence, separate brokered browser sandbox, portable policy intersection + fail-closed `ErrCapability`, legacy Helm components deleted/optional.
- `ADR-015..021`: Local browser capability URL + second `sbx` sandbox + DNS rebinding posture (`ADR-015`); production `expose: env` error, standalone gVisor browser, config delivery deferral (`ADR-016`, `ADR-017`); local MVP (`ADR-018`), production browser out of W4-P10 gate (`ADR-019`), per-boot random Gateway/model tokens on K8s (`ADR-020`), Wave 5 `internal/policy/**` consolidation (`ADR-021`).

### 1.7 Observed Drift from Waves 0-9

1. `charts/kubeclaw/` (legacy Helm chart) still exists in the repository tree despite ADR-014 demolition; CLI no longer uses Helm (`internal/helm` is gone).
2. `cmd/controller/main.go` still wires `controller.NoopHandler{}` by default; production stack orchestration runs via `internal/backend/kubernetes/production/stack.go`.
3. `ADR-020` leaves production Gateway token and model-gateway token delivery deferred (per-boot random tokens); OCE fusion in Waves 11-12 must address non-spoofable identity/token delivery.
4. `W4-P05` (production browser) was accepted in commit `49832eb` after Wave 9, though `COMPATIBILITY.md` still notes it as ungated.

## 2. Verification Commands & Results

- `git status --short`: clean working tree for tracked files (untracked `openclaw.yaml`, `roadmap/`, `roadmap.zip` in repo root).
- `go test ./...` (sandboxed): all packages pass except 3 packages requiring loopback TCP bind (`internal/backend/docker/tools`, `internal/backend/kubernetes/browser`, `internal/backend/kubernetes/storage`).
- `go test ./internal/backend/docker/tools ./internal/backend/kubernetes/browser ./internal/backend/kubernetes/storage` (unsandboxed): **PASS** (100% green).
- `git diff --check`: clean.

## 3. Ownership & Contract Decisions

- No ownership or API changes made in W10-P01; baseline inventory frozen for W10-P03 and W10-P04.

## 4. Unresolved Risks

- `cmd/controller/main.go` currently uses `NoopHandler`; Wave 11 must decide whether `kubeclaw-controller` becomes the OCE-backed runtime reconciler or is superseded/delegated by OCE's ComputeDriver/SandboxDriver.
- Legacy `charts/kubeclaw/` remains in tree and may confuse contributors until Wave 14 cleanup.

## 5. Follow-up Phase IDs

- `W10-P02` (Pin OCE source, license and driver contracts)
- `W10-P03` (Build the OCE to KubeClaw capability and ownership map)
- `W10-P04` (Detect CRD, API and reconciliation collisions)
