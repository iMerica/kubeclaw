# W10-P03 Handoff: OCE-to-KubeClaw Capability and Ownership Map

Date: 2026-11-29
Phase: `W10-P03`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Authoritative Ownership Matrix

Every cross-cutting responsibility has exactly **one** authoritative owner. Shared responsibilities define an explicit protocol and fail-closed failure model.

| # | Responsibility | Classification | Authoritative Owner | Explicit Protocol & Failure Model (if Shared) |
|---|---|---|---|---|
| 1 | **Identity** (`Identity`, `ServicePrincipal`, `Group`) | OCE-owned | OCE (`IAMDriver`) | OCE issues/verifies principals; KubeClaw consumes immutable `{installationId, namespaceId, agentId, revisionId}` via non-spoofable trust path (SPIFFE / signed token). |
| 2 | **Namespace** (`Namespace` lifecycle) | OCE-owned | OCE (`namespace-lifecycle.ts`) | OCE calls `ComputeDriver.ensureNamespace` / `deleteNamespace`; KubeClaw provisions isolated K8s namespace + CNI `NetworkPolicy` or local state dir. Failure blocks namespace readiness. |
| 3 | **Agent** (`Agent`, `AgentDraft`) | OCE-owned | OCE (`packages/occ`) | Single source of truth for agent metadata, ownership, and desired configuration. |
| 4 | **Revision** (`AgentRevision`, immutability, rollback) | OCE-owned | OCE (`deployment-revision.ts`) | OCE freezes `AgentRevision` after `ComputeDriver.admitRevision` and `snapshotRuntimeInputs`. Rollback creates/activates a target revision. |
| 5 | **Authorization** (RBAC, roles, bindings) | OCE-owned | OCE (`IAMDriver.authorize`) | KubeClaw never reimplements enterprise RBAC; fails closed if OCE authorization denies or is unreachable. |
| 6 | **Audit** | Shared by protocol | OCE (control plane) + KubeClaw (runtime) | OCE `packages/audit` records IAM/namespace/agent/revision mutations. KubeClaw `internal/audit` + OTLP records runtime egress/credential/model denials tagged with `{installationId, namespaceId, agentId, revisionId}`. Failure model: runtime denials always fail closed and emit locally even if control-plane sink is unreachable. |
| 7 | **Desired State** | OCE-owned (control) / KubeClaw-owned (runtime policy) | OCE (`AgentRevision`) + KubeClaw (`internal/policy`) | OCE owns agent/revision/secret-ref desired state; KubeClaw owns backend-neutral runtime policy (`network`, `isolation`, `persistence`, `tools`, `scale`, `model` governance) validated at `ComputeDriver.admitRevision`. No second controller reconciles the same desired state. |
| 8 | **Observed State** | Shared by protocol | KubeClaw (producer) -> OCE (canonical surface) | KubeClaw backends observe sandbox, egress, credential, and storage readiness and report bounded `ComputePreparationFailureEvidence` / `SandboxHarnessObservation` / conditions to OCE. Failure model: unobservable runtime reports `Degraded`/`NotReady`, never optimistic `Ready`. |
| 9 | **Scheduling** | Delegated to runtime backend | Agent Substrate `v1.0.1` (prod) / `sbx v0.54.0` (local) | KubeClaw translates OCE revision + `scale` intent to Substrate `WorkerPool`/`Actor` or local `sbx` microVM. |
| 10 | **Activation & Lifecycle** | Shared by protocol | OCE (trigger) -> KubeClaw (executor) | OCE invokes `ComputeDriver.prepareRevision` / `retireRevision` and `ComputeLifecycleHooks`. KubeClaw executes Substrate `Actor` start/suspend/resume/delete or `sbx` start/stop/rm. Failure model: failed preparation returns `ComputePreparationFailureEvidence` and retires partial resources. |
| 11 | **Deletion & Retention** | OCE-owned (trigger) / KubeClaw-owned (storage retention) | OCE + KubeClaw (`internal/uninstall`) | OCE triggers `retireRevision` / `deleteNamespace`; KubeClaw enforces `StorageBackend.DeleteStorage` retention policy (never silently wipes retained Tier 1/2 data). |
| 12 | **Credentials & Secrets** | Shared by protocol | OCE (`SecretDriver`) + KubeClaw (`CredentialBackend`) | OCE owns secret storage, namespace scoping, and `SecretBindings` authorization. KubeClaw owns runtime mediation (`k8s-credential-provider` `ate-secret://` in prod; `sbx secret set-custom` in local) and enforces ADR-009/ADR-016 (no raw `expose: env` in prod; zero secrets in snapshots). Failure model: missing/unauthorized secret fails closed (`403` / `ErrCapability`). |
| 13 | **Egress & Network Policy** | KubeClaw-owned | KubeClaw (`internal/policy`, `NetworkPolicyBackend`) | KubeClaw compiles default-deny `ateapi/v1` `EgressPolicy` + CNI `NetworkPolicy` (prod) and `sbx` per-sandbox policy (local). Any OCE `SandboxPolicySnapshot` / `SandboxNetworkGrant` inputs are validated through KubeClaw's fail-closed portable intersection (`ErrCapability` on unsupported rules). |
| 14 | **Model Governance** | KubeClaw-owned | KubeClaw (`ModelGatewayBackend` / Agentgateway `v1.7.0`) | Consumes OCE `ModelProvider` / `resolveModelProvider`; enforces `apiKey.mode: strict`, model allowlists, RPM/TPM limits, and direct-provider egress block. |
| 15 | **Persistence** (4-tier model) | KubeClaw-owned | KubeClaw (`StorageBackend`, ADR-011) | Maps OCE `HarnessRetainedDirectory` (`workspace`, `node-state`, `sessions`) to KubeClaw Tier 1/2 durable storage; Tier 3 ephemeral; Tier 4 snapshots. |
| 16 | **Snapshots** | Delegated to runtime backend | Agent Substrate `v1.0.1` | Governed by KubeClaw ADR-011/ADR-016 zero-secret and canonical volume-name invariants. |
| 17 | **Telemetry** | Shared by protocol | KubeClaw (runtime OTLP) + OCE (control plane) | Both emit OTLP (`4317`/`4318`) with `gen_ai.*` conventions and shared OCE resource attributes (`oce.namespace_id`, `oce.agent_id`, `oce.revision_id`). |
| 18 | **Upgrades** | Shared by protocol | OCE (control plane) + KubeClaw (`internal/upgrade`) | OCE owns control-plane schema/migrations; KubeClaw owns pinned dependency upgrades (`COMPATIBILITY.md`, Substrate, gVisor, Agentgateway, `sbx`) and version-skew validation. |

## 2. Duplicate / Obsolete Functionality Identified for Deletion or Demotion (Wave 14)

1. **`charts/kubeclaw/`** (legacy Helm chart): **Delete** — already superseded by Waves 1-9 (ADR-014) and incompatible with OCE fusion.
2. **Standalone `kubeclaw-controller` (`cmd/controller/main.go`, `internal/controller/`) as an independent lifecycle reconciler**: **Demote / Retire** once OCE `ComputeDriver` drives revision reconciliation directly (see W10-P04 collision analysis).
3. **`ADR-020` per-boot random Gateway/model tokens on Kubernetes**: **Replace** in Wave 11-12 with OCE-managed runtime credential delivery (`ComputeRevisionContext.gatewayStartupCredentials` / `harnessAuth`) over a non-spoofable trust path.
4. **Unregistered legacy CLI files (`cmd/kubeclaw/destroy.go`, `cmd/kubeclaw/upgrade.go`)**: **Audit and align** with OCE revision/namespace lifecycle in Wave 13-14.

## 3. Verification Commands & Results

- `git diff --check`: clean.

## 4. Follow-up Phase IDs

- `W10-P04` (Detect CRD, API and reconciliation collisions)
- `W10-P05` (Define the universal OCE product contract)
- `W10-P06` (OCE fusion architecture gate)
