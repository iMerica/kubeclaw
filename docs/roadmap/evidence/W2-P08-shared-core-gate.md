# W2-P08: Shared Control-Plane Integration Gate & Independent Security Review

- **Phase**: `W2-P08` (Wave 2 Critical Shared Control-Plane & Security Gate)
- **Date**: `2026-11-22`
- **Baseline repository commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7` (`v2026.6.10`)
- **Branch checkpoint (`platform-runtime-overhaul`)**: `45da008d0a9156ee2d07a50746c94654894e43eb` (+ Wave 2 `W2-P01`..`W2-P07` working-tree deliverables)
- **Governing Contracts**:
  - `docs/roadmap/OVERVIEW.md` (Security Invariants #1–#12 & Threat Model)
  - `docs/roadmap/DECISIONS.md` (`ADR-001`..`ADR-014`)
  - `docs/roadmap/evidence/W0-P12-architecture-gate.md` (`C-01`..`C-10`, `NT-01`..`NT-14`)
  - `docs/roadmap/evidence/W1-P10-abstraction-review.md` (`kubeclaw.ai/v1alpha1` Contract Freeze & Wave 2 Follow-Ups)
- **Executive Gate Verdict**: **`PASS — CLEARED FOR WAVE 3 (LOCAL DOCKER SANDBOX BACKEND) & WAVE 4 (PRODUCTION KUBERNETES BACKEND)`**
  - **Blocking findings**: **`0`**
  - **API freeze mutations (`api/v1alpha1/`, `config/crd/`, `examples/`)**: **`0`**
  - **Production code abstraction leaks**: **`0`**
  - **Race-enabled full repository test suite (`go test -race -count=1 ./...`)**: **`PASS` (19/19 tested packages green)**

---

## 1. Phase Completion Matrix (`W2-P01`..`W2-P08`)

| Phase | Title | Status | Deliverables | Key Verification Evidence |
|---|---|---|---|---|
| `W2-P01` | Controller and package scaffolding | `complete` | `cmd/controller/**`, `internal/controller/**`, `config/rbac/**`, `config/manager/**` | Backend-neutral `Reconciler` + `Controller` workqueue loop; dynamic list/watch store + in-memory fake store; least-privilege RBAC & hardened non-root read-only rootfs `Deployment`; 13/13 unit tests PASS. |
| `W2-P02` | Backend interfaces and registry | `complete` | `internal/backend/interfaces.go`, `internal/backend/capabilities.go`, `internal/backend/registry.go`, `internal/backend/backend_test.go` | Six sub-backend contracts (`Runtime`, `NetworkPolicy`, `Credentials`, `ModelGateway`, `Storage`, `Telemetry`); thread-safe `Registry`; `Capabilities` matrix with `C-03` (`SupportsMemorySnapshotWithEnv == false`) & `ZeroSecretsInSnapshots` validation; `BackendError` taxonomy wrapping `intent.ErrCapability`; 8 suites / 31 subtests PASS (`-race`). |
| `W2-P03` | Intent compiler | `complete` | `internal/compiler/plan.go`, `internal/compiler/compiler.go`, `internal/compiler/compiler_test.go` | Pure, side-effect-free compilation (`Compile`, `CompileTeardown`) into deterministic 6-stage DAG (`Storage -> NetworkPolicy -> Credentials -> ModelGateway -> Runtime -> Telemetry`) and retention-aware reverse teardown; SHA-256 operation/plan digests; 5 suites / 20 subtests PASS (`-race`). |
| `W2-P04` | Capability negotiation and fail-closed validation | `complete` | `internal/capability/negotiator.go`, `internal/capability/nt12_test.go`, `internal/model/model.go`, `internal/intent/normalize.go` | Multi-mismatch `NegotiationError` unwrapping to `backend.ErrCapabilityUnsupported` / `intent.ErrCapability`; full `NT-12` negative vector suite (24 end-to-end YAML cases + 29 per-dimension capability checks); closed `W1-P10` follow-up rejecting `unsafeAllowDirectEgress: true` under `isolation.level: strict`. |
| `W2-P05` | Generated resource ownership and cleanup | `complete` | `internal/ownership/metadata.go`, `internal/ownership/cleanup.go`, `internal/ownership/ownership_test.go` | RFC 1123-sanitized `kubeclaw.ai/*` & `app.kubernetes.io/*` ownership labels, annotations, `OwnerReference` builder, strict `IsOwnedBy` attribution, reverse-order `Cleaner.Cleanup` (defaulting to retain storage fail-safe), and deterministic `ReconcileOrphans` pruning; unit tests PASS (`-race`). |
| `W2-P06` | OpenClaw configuration renderer | `complete` | `internal/openclaw/config.go`, `internal/openclaw/config_test.go` | Deterministic `openclaw.json` renderer + `ValidateRenderedJSON` static security auditor enforcing `gateway.mode: "local"`, `gateway.bind: "lan"`, `gateway.protocol: 4`, `device-ed25519` (`requireDeviceIdentity: true`), env-var token references, and rejecting `gateway.host`, `dangerouslyDisableDeviceAuth`, wildcard origins (`*`), `--no-sandbox`, raw CDP `:9222`, and secret literals. |
| `W2-P07` | Shared backend conformance harness | `complete` | `internal/conformance/suite.go`, `internal/conformance/fake_backend.go`, `internal/conformance/conformance_test.go`, `test/conformance/conformance_test.go` | 10 reusable portable conformance categories (`RunPortableSuite`) cleanly separated from target-specific hooks (`RunTargetSuite`); thread-safe `FakeBackend` with fault injection; end-to-end local <-> production example promotion and fail-closed tests PASS (`-race`). |
| `W2-P08` | Shared control-plane integration gate | `review` | `docs/roadmap/evidence/W2-P08-shared-core-gate.md`, `docs/roadmap/wave-02/W2-P08-shared-control-plane-integration-gate.md` | Full `-race` test verification, API freeze audit, abstraction leak scan, and independent security & RBAC review completed with `0` blockers. |

---

## 2. Verification Command Outputs

### 2.1 Full Repository Race-Enabled Test Suite (`go test -race -count=1 ./...`)

```text
$ go test -race -count=1 ./...
ok  	github.com/iMerica/kubeclaw/api/v1alpha1	1.168s
?   	github.com/iMerica/kubeclaw/api/v1alpha1/cmd/crdgen	[no test files]
ok  	github.com/iMerica/kubeclaw/cmd/controller	1.443s
ok  	github.com/iMerica/kubeclaw/cmd/kubeclaw	1.498s
ok  	github.com/iMerica/kubeclaw/hack/spikes/policy-parity	1.111s
ok  	github.com/iMerica/kubeclaw/internal/backend	1.146s
ok  	github.com/iMerica/kubeclaw/internal/capability	1.186s
ok  	github.com/iMerica/kubeclaw/internal/compiler	1.154s
?   	github.com/iMerica/kubeclaw/internal/config	[no test files]
ok  	github.com/iMerica/kubeclaw/internal/configfile	1.162s
ok  	github.com/iMerica/kubeclaw/internal/conformance	1.150s
ok  	github.com/iMerica/kubeclaw/internal/controller	1.444s
ok  	github.com/iMerica/kubeclaw/internal/credentials	1.150s
?   	github.com/iMerica/kubeclaw/internal/doctor	[no test files]
?   	github.com/iMerica/kubeclaw/internal/helm	[no test files]
ok  	github.com/iMerica/kubeclaw/internal/intent	1.146s
?   	github.com/iMerica/kubeclaw/internal/kube	[no test files]
ok  	github.com/iMerica/kubeclaw/internal/model	1.146s
ok  	github.com/iMerica/kubeclaw/internal/openclaw	1.189s
ok  	github.com/iMerica/kubeclaw/internal/ownership	1.188s
ok  	github.com/iMerica/kubeclaw/internal/policy/schema	1.170s
?   	github.com/iMerica/kubeclaw/internal/skillstack	[no test files]
ok  	github.com/iMerica/kubeclaw/internal/status	1.158s
ok  	github.com/iMerica/kubeclaw/internal/storage	1.150s
ok  	github.com/iMerica/kubeclaw/internal/tools	1.150s
?   	github.com/iMerica/kubeclaw/internal/tui	[no test files]
ok  	github.com/iMerica/kubeclaw/test/conformance	1.161s
```

### 2.2 Whitespace & Conflict-Marker Check (`git diff --check`)

```text
$ git diff --check
(exit 0 — 0 bytes output)
```

---

## 3. API Freeze Compliance Audit (`W1-P10` Freeze Rules)

Per `docs/roadmap/evidence/W1-P10-abstraction-review.md` §5, `api/v1alpha1/**`, `config/crd/bases/kubeclaw.ai_openclaws.yaml`, `examples/openclaw.local.yaml`, and `examples/openclaw.production.yaml` are frozen for Waves 2–8.

```text
$ git diff HEAD -- api/v1alpha1/ config/crd/ examples/ | wc -c
       0
```

- **`api/v1alpha1/**`**: `0` lines modified.
- **`config/crd/bases/kubeclaw.ai_openclaws.yaml`**: `0` lines modified.
- **`examples/openclaw.local.yaml` & `examples/openclaw.production.yaml`**: `0` lines modified (canonical 1-line `spec.runtime.target` diff preserved).
- **W1-P10 §6 Follow-Up Resolution**: The only modified Wave 1 packages are internal normalization packages (`internal/model/model.go`, `internal/model/model_test.go`, `internal/intent/normalize.go`, `internal/intent/normalize_test.go`) to implement the explicit `W1-P10` §6 follow-up #1 (`ValidateModelWithIsolation` rejecting `spec.model.gateway.unsafeAllowDirectEgress: true` under `isolation.level: strict`) without touching `api/v1alpha1/**`.

---

## 4. Abstraction Leak Scan

### 4.1 Scan Command Across All Wave 2 Packages and Manifests

```sh
grep -rnEi '\b(Actor|ActorTemplate|WorkerPool|SandboxConfig|CSIDriverConfig|RuntimeClass|EgressPolicy|Agentgateway|AgentRouter|kagent|sbx|durableDir|gVisor|runsc|LiteLLM|Blocky|Cilium|virtiofs|ate-secret|k8s-credential-provider)\b' \
  cmd/controller/ internal/controller/ internal/backend/ internal/compiler/ internal/capability/ internal/ownership/ internal/openclaw/ internal/conformance/ test/conformance/ config/rbac/ config/manager/
```

### 4.2 Observed Output & Classification

```text
internal/capability/nt12_test.go:763:    runtimeClassName: gvisor
internal/capability/nt12_test.go:1837:		"actor",
internal/capability/nt12_test.go:1838:		"actortemplate",
internal/capability/nt12_test.go:1839:		"workerpool",
internal/capability/nt12_test.go:1840:		"sandboxconfig",
internal/capability/nt12_test.go:1841:		"csidriverconfig",
internal/capability/nt12_test.go:1842:		"runtimeclass",
internal/capability/nt12_test.go:1843:		"egresspolicy",
internal/capability/nt12_test.go:1844:		"agentgateway",
internal/capability/nt12_test.go:1845:		"agentrouter",
internal/capability/nt12_test.go:1846:		"kagent",
internal/capability/nt12_test.go:1847:		"sbx",
internal/capability/nt12_test.go:1848:		"durabledir",
internal/capability/nt12_test.go:1849:		"gvisor",
internal/capability/nt12_test.go:1850:		"runsc",
internal/capability/nt12_test.go:1851:		"litellm",
internal/capability/nt12_test.go:1852:		"blocky",
internal/capability/nt12_test.go:1853:		"cilium",
internal/capability/nt12_test.go:1856:		"virtiofs",
internal/capability/nt12_test.go:1861:		"ate-secret",
internal/capability/nt12_test.go:1862:		"k8s-credential-provider",
internal/conformance/fake_backend.go:818:		endpoint = fmt.Sprintf("http://%s-litellm.%s.svc.cluster.local:4000", ref.Name, ns)
```

| Location | Match | Classification | Verdict |
|---|---|---|---|
| `internal/capability/nt12_test.go:763` | `runtimeClassName: gvisor` | **Negative test fixture** (`"unknown YAML field rejected by strict KnownFields decoder"`) proving `configfile.LoadBytes` rejects leaked `runtimeClassName: gvisor` fields. | **PASS (Negative Security Test)** |
| `internal/capability/nt12_test.go:1837-1862` | Forbidden term list in `TestCapabilityPackageZeroBackendAbstractionLeaks` | **Negative test assertion** scanning `internal/capability/negotiator.go` against 38 forbidden backend terms. | **PASS (Negative Security Test)** |
| `internal/conformance/fake_backend.go:818` | `http://%s-litellm.%s.svc.cluster.local:4000` | **In-memory test fake dummy URL** inside `FakeBackend.ReconcileGateway` (test-only harness in `internal/conformance`; not exported in any public type, API, status schema, compiler, capability negotiator, or controller). Logged as minor non-blocking hygiene follow-up to rename to `-model-gateway` in Wave 4/5. | **PASS (Non-Blocking Test Fake String)** |
| All non-test production Wave 2 files (`cmd/controller/main.go`, `internal/controller/*.go`, `internal/backend/*.go`, `internal/compiler/*.go`, `internal/capability/negotiator.go`, `internal/ownership/*.go`, `internal/openclaw/config.go`, `config/rbac/*.yaml`, `config/manager/*.yaml`) | **0 matches** | Zero backend terms in production control-plane code or manifests. | **PASS (`0` Leaks)** |

---

## 5. Independent Security & RBAC Review

- **Reviewer**: `w2-p08` (Independent Security & Control-Plane Gate Reviewer)
- **Threat Model**: OpenClaw, its browser, tools, and generated code are treated as actively hostile (`OVERVIEW.md` Threat Model & `ORCHESTRATOR.md` Security Reviewer Checklist).

### 5.1 Binding Security Conditions Audit (`C-01`, `C-02`, `C-03`, `ADR-006`, `NT-12`)

| Security Gate / Condition | Requirement | Wave 2 Implementation & Verification Proof | Audit Verdict |
|---|---|---|---|
| **`C-01` (Host/Header/Identifier Validation & Zero Shell Interpolation)** | Reject bare `"*"`, TLD-only wildcards (`*.com`), `**.domain`, invalid RFC 7230 HTTP headers/prefixes, and malformed secret/env identifiers; invoke external tools strictly without `sh -c` or shell interpolation. | 1. Enforced at schema/normalization (`internal/policy/schema/network.go`, `internal/credentials/validate.go`) and re-verified in `internal/compiler/compiler.go:469` (`validateNetworkRule` rejects bare `"*"` and whitespace).<br>2. Tested end-to-end in `internal/capability/nt12_test.go` (`C-01 bare wildcard *`, `C-01 TLD-only wildcard *.com`, `C-01 multi-label wildcard **.domain.com`, `C-01 invalid RFC 7230 HTTP header characters`).<br>3. `grep -rnE '(exec\.Command\|sh -c\|/bin/sh\|/bin/bash)'` across all Wave 2 packages returned **0 matches** (pure Go control plane; zero shell execution). | **PASS** |
| **`C-02` (Direct Model Provider Egress Denial & `W1-P10` `strict` Isolation Follow-Up)** | Reject `spec.network.allow` covering any active `expose: gateway` provider upstream (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `*-aiplatform.googleapis.com`, custom `baseURL` host, and fallbacks) unless `unsafeAllowDirectEgress: true`; reject `unsafeAllowDirectEgress: true` under `isolation.level: strict`. | 1. `internal/model/model.go` (`ValidateModelWithIsolation`) and `internal/intent/normalize.go:45` now reject `unsafeAllowDirectEgress: true` when `isolation.level: strict` (`TestValidateModelUnsafeAllowDirectEgressEscapeHatch/rejected_under_strict_isolation`, `TestNormalizeFailClosedErrorPropagation/W1-P10_C-02_unsafeAllowDirectEgress_under_strict_isolation_rejected`).<br>2. `internal/capability/negotiator.go` enforces defense-in-depth checks in `checkIsolationCapabilities` (`isolation.strict.noUnsafeDirectModelEgress`, lines 369–379) and `checkModelGatewayCapabilities` (`modelGateway.blocksDirectProviderEgress` + `findDirectProviderEgressViolations` inspecting compiled network allow rules against active primary/fallback/custom upstreams, lines 617–644). | **PASS** |
| **`C-03` (`expose: env` Opt-In, `strict` Rejection, Snapshot Incompatibility & `CredentialsMediated=False`)** | Disable `expose: env` by default (`unsafeAllowEnv: true` required); reject under `isolation.level: strict`; forbid alongside memory/runtime snapshots (`SupportsMemorySnapshotWithEnv == false`, `IncompatibleWithMemorySnapshot` + `SupportsSnapshots` rejected fail-closed); set `CredentialsMediated=False`. | 1. `internal/backend/capabilities.go:287` (`Capabilities.Validate`) rejects any backend declaring `SupportsMemorySnapshotWithEnv: true`.<br>2. `internal/compiler/compiler.go:56,371` rejects `expose: env` without `UnsafeAllowEnv: true` and marks `PlanRequirements.IncompatibleWithMemorySnapshot = true` and `CompiledPlan.SnapshotSafe = false`.<br>3. `internal/capability/negotiator.go` rejects `SupportsMemorySnapshotWithEnv: true` (lines 286–296), `expose: env` under `strict` isolation (lines 356–366), and `IncompatibleWithMemorySnapshot` when `caps.Storage.SupportsSnapshots == true` (lines 571–582).<br>4. `internal/controller/reconciler.go:70` calls `status.EvaluateCredentialsCondition`, setting `CredentialsMediated=False` (`Reason: UnsafeEnvCredentialsActive`) and transitioning `Phase` to `Degraded` (`TestReconcile_PluggableHandlerSuccessAndDegradedEnvCredentials`). | **PASS** |
| **`ADR-006` / `W2-P06` (Hardened OpenClaw Configuration Renderer)** | Enforce WS `protocol: 4`, `gateway.mode: "local"`, `gateway.bind: "lan"`, Ed25519 device identity (`device-ed25519`, `requireDeviceIdentity: true`); omit/reject `gateway.host`, `dangerouslyDisableDeviceAuth`, wildcard `allowedOrigins: ["*"]`, `--no-sandbox`, raw CDP `:9222`, and embedded secret literals. | Enforced in `internal/openclaw/config.go` (`Render`, `RenderFromPlan`, `ValidateRenderedJSON`, `walkAndAssertNoSecretsOrForbiddenKeys`, `validateAndNormalizeOrigins`, `validateBrowserBrokerEndpoint`, `looksLikeSecret`) and verified in `internal/openclaw/config_test.go` (determinism, forbidden keys, wildcard origins, `:9222` rejection, `--no-sandbox` rejection, 12 secret pattern scanners). | **PASS** |
| **`NT-12` (Fail-Closed Capability Compiler Negative Gate)** | Automated negative tests proving bare `"*"`, `network.default: allow`, `**.domain`, TLD-only `*.com`, `deny`, HTTP `method`/`path`, IP/CIDR, `udp`, raw `tcp`, `websocket` on `https`, `query`/`body` credential injection, unallowed credential host, credential on `tls`, unknown YAML fields, invalid RFC 7230 headers, `C-02`, and `C-03` all fail closed. | Verified in `internal/capability/nt12_test.go`:<br>- `TestNT12_PositivePortableSpecsPassEndToEnd` (3 subtests including canonical local/production examples)<br>- `TestNT12_EndToEndNegativeVectors` (24 end-to-end raw-YAML negative vectors)<br>- `TestValidatePlanCapabilities_AllDimensionsFailClosed` (29 per-dimension capability mismatch subtests)<br>- `TestNegotiate_EdgeCasesAndMultiMismatchAccumulation` (4 edge/multi-mismatch subtests)<br>- `TestCapabilityPackageZeroBackendAbstractionLeaks` (38-term static scan). | **PASS** |

### 5.2 Kubernetes RBAC & Controller Manager Manifest Hardening (`NT-13` Readiness)

Audited `config/rbac/service_account.yaml`, `config/rbac/role.yaml`, `config/rbac/role_binding.yaml`, and `config/manager/manager.yaml`:

- **ServiceAccount (`config/rbac/service_account.yaml`)**:
  - `automountServiceAccountToken: false` at the `ServiceAccount` default level; explicitly opted in (`automountServiceAccountToken: true`) only on the controller `Deployment` pod spec that talks to the K8s API server.
- **ClusterRole (`config/rbac/role.yaml`)**:
  - Zero `cluster-admin` bindings.
  - Zero wildcard API groups (`"*"`), wildcard resources (`"*"`), or wildcard verbs (`"*"`).
  - Strictly scoped to `kubeclaw.ai` (`openclaws`: `get`, `list`, `watch`, `update`, `patch`; `openclaws/status`: `get`, `update`, `patch`; `openclaws/finalizers`: `update`) and core `""` (`events`: `create`, `patch`).
  - Zero access to `secrets` in the shared controller scaffold (credential resolution is delegated to `k8s-credential-provider` / backend adapters in Wave 4 per `C-05`).
- **Controller Deployment (`config/manager/manager.yaml`)**:
  - `replicas: 1` (singleton controller).
  - Pod `securityContext`: `runAsNonRoot: true`, `seccompProfile.type: RuntimeDefault`.
  - Container `securityContext`: `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `capabilities.drop: [ALL]`.
  - Liveness (`/healthz`) and readiness (`/readyz`) HTTP probes on port `8081`; metrics on `8080`.
  - CPU/memory requests (`50m`/`64Mi`) and limits (`250m`/`256Mi`) declared.
  - Image tag uses explicit version `ghcr.io/imerica/kubeclaw-controller:v0.1.0-dev` (zero `:latest` tags), annotated for immutable `@sha256:` digest pinning in Wave 7 (`C-10`).

### 5.3 Error Handling & Fail-Closed Behavior Across Wave 2 Packages

1. **`internal/controller` & `cmd/controller`**:
   - Terminal fail-closed errors (`errors.Is(err, intent.ErrCapability)` or `errors.Is(err, intent.ErrValidation)`) never invoke `Handler.Apply` when normalization fails, immediately transition status to `Phase: Failed` (`CapabilitiesSatisfied=False` or `PolicyEnforced=False`), record a `Warning` event, and return `Result{}, nil` so the workqueue does not retry-storm invalid user specs.
   - Transient backend errors preserve existing failure conditions, emit a `ReconcileError` warning event, and return `err` for rate-limited workqueue retry.
   - Deletion (`reconcileDelete`) uses best-effort `intent.Normalize(oc)` so a malformed or capability-rejected spec never deadlocks finalizer removal (`kubeclaw.ai/finalizer`).
   - HTTP health/metrics servers set `ReadHeaderTimeout: 5 * time.Second` (mitigating Slowloris attacks) and shut down gracefully on `SIGINT`/`SIGTERM`.
2. **`internal/backend`**:
   - `ErrCapabilityUnsupported` wraps `intent.ErrCapability`, bridging backend capability rejections seamlessly into controller and CLI fail-closed checks.
   - `IsFailClosed(err)` returns `true` for `ErrCapabilityUnsupported`, `intent.ErrCapability`, `ErrPolicyViolation`, and `intent.ErrValidation`, and `IsRetryable(err)` explicitly returns `false` whenever `IsFailClosed(err)` is `true`.
   - `Registry.Register` rejects nil sub-backends and duplicate target registrations with `ErrorCodeConflict`.
3. **`internal/compiler`**:
   - Pure functional compilation with deep cloning of input/output slices and maps (`TestCompile_NormalizeIntegrationAndInputImmutability` proves caller mutations cannot corrupt compiled plans).
   - Enforces `ADR-012` browser sandbox invariant (`allowNoSandbox: true` rejected with `intent.ErrValidation`).
4. **`internal/capability`**:
   - Accumulates all capability mismatches in one pass rather than hiding secondary policy errors behind the first failure.
   - Fails closed on `nil` plan, `nil` backend, backend `Capabilities(ctx)` error, target mismatch, or invalid capability matrix.
5. **`internal/ownership`**:
   - `IsOwnedBy` requires non-empty `Name`, `Namespace`, and `UID` on `OwnerRef` plus `kubeclaw.ai/managed-by: kubeclaw` and matching RFC 1123-sanitized owner labels, preventing cross-workload or unowned resource deletion.
   - `Cleaner.Cleanup` defaults empty/unknown `RetentionPolicy` to `retainStorage = true` (fail-safe against data loss) and treats `backend.ErrNotFound` as idempotent success.

---

## 6. Readiness Checklist for Waves 3 & 4 and Non-Blocking Residual Risks

### 6.1 Wave 3 (Local Docker Sandbox Backend — `W3-P01`..`W3-P09`) Readiness

- [x] `backend.Backend` and all 6 sub-backend interfaces (`Runtime`, `NetworkPolicy`, `Credentials`, `ModelGateway`, `Storage`, `Telemetry`) frozen and ready for local `sbx v0.54.0` adapter implementation.
- [x] `compiler.Compiler` produces deterministic `CompiledPlan` and `PlanRequirements` for `target: local`.
- [x] `capability.Negotiate` validates local capabilities fail-closed against `CompiledPlan`.
- [x] `openclaw.Render` generates hardened `openclaw.json` (`protocol: 4`, `device-ed25519`, brokered browser endpoint).
- [x] `conformance.RunPortableSuite` and `conformance.RunTargetSuite` ready to validate the local backend in `W3-P09`.
- **Mandatory Wave 3 Security Reminders (`C-01`, `C-08`, `C-09`)**:
  - Invoke `sbx` strictly via `exec.Command` argv slices (never `sh -c` or shell strings).
  - Append explicit `:port` to all compiled `sbx` network allow rules (`W0-P03` bare-hostname all-ports trap) and evaluate L7 MITM vs `forward-bypass` inner-`Host` behavior (`C-09`).
  - Mount `<STATE_DIR>:/home/node/.openclaw` explicitly (`ADR-005`) and keep `/workspace`, `/home/node/.openclaw`, `docker.sock`, and secrets out of the separate browser container (`C-08`, `NT-10`, `NT-11`).

### 6.2 Wave 4 (Production Kubernetes + Agent Substrate + gVisor Backend — `W4-P01`..`W4-P09`) Readiness

- [x] `controller.Reconciler` + `controller.Handler` interface ready to wire the production Kubernetes backend adapter.
- [x] `ownership.Labels`, `ownership.Annotations`, `ownership.KubernetesOwnerReference`, `ownership.Cleaner`, and `ownership.ReconcileOrphans` ready for Kubernetes/Substrate resource lifecycle management.
- [x] `capability.Negotiate` enforces `CNIEnforced == true`, `VerifiedSandboxRuntime == true`, `SupportsStrictAPIKeyAuth == true`, `BlocksDirectProviderEgress == true`, `ZeroSecretsInSnapshots == true`, and `C-02`/`C-03` invariants on `target: kubernetes`.
- [x] Note: Per `ADR-007` (`kagent` `REJECT`), `W4-P03` remains closed as N/A; `W4-P02` targets Agent Substrate (`v1.0.1`) directly.
- **Mandatory Wave 4 Security Reminders (`C-04`..`C-08`, `C-10`)**:
  - Preflight (`W4-P01`) must verify `certificates.k8s.io/v1beta1` (`PodCertificateRequest`, `ClusterTrustBundle`), gVisor `SandboxConfig`, and live CNI `NetworkPolicy` enforcement fail-closed (`NT-01`).
  - Enforce CNI egress `NetworkPolicy` on `WorkerPool` pods, `atenet-egress` (blocking RFC 1918 / link-local / CGNAT / apiserver IP except explicit DNS + Model Gateway `podSelector`), and `agentgateway`, plus `dns_lookup_family: V4_ONLY` on IPv4-only clusters (`C-06`, `NT-04`).
  - Never bake shared `OPENCLAW_GATEWAY_TOKEN` into golden `ActorTemplate` snapshots (`C-04`, `NT-09`).
  - Isolate `agentgateway` and control-plane `Secret`s in dedicated namespaces never authorized in `k8s-credential-provider-namespace-policy` (`C-05`, `NT-08`), and statically assert `apiKey.mode: strict` (`C-07`, `NT-06`).

### 6.3 Non-Blocking Residual Risks & Downstream Follow-Ups

1. **Minor test-fake URL naming (`internal/conformance/fake_backend.go:818`)**: `FakeBackend.ReconcileGateway` formats its synthetic Kubernetes test endpoint as `http://%s-litellm.%s.svc.cluster.local:4000`. Although purely internal to the test fake, rename `-litellm` to `-model-gateway` when touching `internal/conformance` in Wave 4/5 so test fixtures reflect `ADR-010` (Agentgateway).
2. **Dynamic capability population in Waves 3 & 4**: `backend.PortableBaselineCapabilities` provides the static baseline matrix for unit/conformance testing; concrete Wave 3 (`sbx`) and Wave 4 (Kubernetes/Substrate) backends must populate `VerifiedSandboxRuntime`, `CNIEnforced`, `SupportsSnapshots`, `SupportsStrictAPIKeyAuth`, and `BrowserWithoutNoSandbox` from live preflight probes rather than hardcoded booleans.
3. **Controller image digest pinning (`config/manager/manager.yaml:32`)**: Currently uses `ghcr.io/imerica/kubeclaw-controller:v0.1.0-dev`; must be pinned to an immutable `@sha256:` digest in Wave 7 (`W7-P04`, `C-10`, `NT-13`).
