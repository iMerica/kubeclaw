# W10-P04 Handoff: CRD, API, and Reconciliation Collision Analysis

Date: 2026-11-29
Phase: `W10-P04`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Local GVKs, CLI Objects, and IR Types Enumerated

1. **K8s CRD**: `kubeclaw.ai/v1alpha1`, `kind: OpenClaw` (`api/v1alpha1/*_types.go`, `config/crd/bases/kubeclaw.ai_openclaws.yaml`)
2. **CLI Config**: `openclaw.yaml` (`internal/configfile/configfile.go`) — YAML serialization of `kubeclaw.ai/v1alpha1` `OpenClaw`
3. **Normalized IR**: `internal/intent.OpenClawIntent` (`internal/intent/types.go`), `internal/policy` normalized policy types
4. **Controller**: `cmd/controller/main.go` + `internal/controller.Reconciler` (`kubeclaw.ai/finalizer`, `OpenClawStatus`)
5. **Backend Contract**: `internal/backend.Backend` (`WorkloadRef{Namespace, Name, Generation, Target}`)

## 2. Collision Matrix & Dispositions

| # | Local Surface | OCE Surface (`139c81c2b30a`) | Collision Description | Disposition | ADR Required? |
|---|---|---|---|---|---|
| C1 | `kubeclaw.ai/v1alpha1` `OpenClaw` CRD (as K8s lifecycle object) | OCE `Namespace`, `Agent`, `AgentRevision` | Dual desired-state ownership for agent identity, namespace, and revision lifecycle. | **Retain as KubeClaw runtime-policy & CLI intent schema; retire as standalone K8s lifecycle CRD.** OCE owns Agent/Namespace/Revision desired state; `OpenClaw` supplies runtime policy intent (`network`, `isolation`, `persistence`, `tools`, `scale`, `model`) admitted into OCE revisions. | **Yes** (`ADR-022` in W10-P06) |
| C2 | `cmd/controller` / `internal/controller.Reconciler` | OCE `agent-provisioning-worker.ts` + `ComputeDriver` | Two controllers reconciling the same workload lifecycle (`prepareRevision`/`retireRevision` vs K8s `Reconcile` + `kubeclaw.ai/finalizer`). | **Deprecate & Remove (Wave 14)** as a standalone K8s reconciliation loop. OCE's worker is the sole lifecycle driver; KubeClaw executes via OCE `ComputeDriver`/`SandboxDriver` bridge. | **Yes** (`ADR-022`) |
| C3 | `internal/intent.OpenClawIntent` & `backend.WorkloadRef` | OCE `{installationId, namespaceId, agentId, revisionId}` | `WorkloadRef` lacks immutable OCE identity & revision coordinates. | **Retain as KubeClaw runtime intent IR**, extended in Wave 11 with mandatory OCE identity fields (`InstallationID`, `NamespaceID`, `AgentID`, `RevisionID`). | No (internal IR) |
| C4 | `spec.credentials` (`expose: mediated \| gateway \| env`) | OCE `SecretDriver` + `SecretBindings` (`delivery: env`, blocks `OPENAI_*`/`ANTHROPIC_*`) | OCE `SecretBindings` models `env` delivery (forbidden in KubeClaw prod per ADR-016.1), while KubeClaw mediates headers/gateway. | **Translate**: OCE `SecretDriver` owns secret storage & namespace auth; KubeClaw `CredentialBackend` mediates `mediated`/`gateway` at runtime and fails closed (`ErrCapability`) on `env` delivery in prod. | **Yes** (`ADR-022`) |
| C5 | `spec.network` (`NetworkSpec`, ADR-013 portable intersection) | OCE `SandboxPolicySnapshot` / `SandboxNetworkGrant` (`binary`, `host`, `ports[from..to]`) | OCE grants include per-binary path and port ranges unsupported by Agent Substrate `atenet-egress`. | **Retain KubeClaw `internal/policy` as authoritative egress compiler**; validate OCE `SandboxNetworkGrant` inputs fail-closed (`ErrCapability` on unsupported binary/range rules). | No (enforces ADR-013) |
| C6 | `spec.persistence` (ADR-011 4-tier) | OCE `HarnessRetainedDirectory` (`workspace`, `generated-images`, `sessions`, `node-state`) | Different vocabulary for durable directories. | **Translate**: map `workspace` -> Tier 1, `node-state`/`sessions`/`generated-images` -> Tier 2 (`/home/node/.openclaw`), preserving ADR-011 invariants. | No |
| C7 | `v1alpha1.OpenClawStatus` / `internal/status` | OCE `AgentRevision` status + `ComputePreparationFailureEvidence` + `SandboxHarnessObservation` | Two status surfaces would diverge. | **Translate into OCE native state**: `internal/status` computes deterministic conditions and maps failures into OCE's closed `ComputePreparationFailureEvidence` schema. | No |

## 3. Migration & Compatibility Expectations

- No dual-reconciliation shims will be built.
- Existing `openclaw.yaml` files remain valid KubeClaw CLI inputs: `kubeclaw dev` and `kubeclaw deploy` translate them into OCE `Namespace` + `Agent` + `AgentRevision` + KubeClaw runtime policy (Wave 11/13/14).
- Existing cluster `OpenClaw` CRs (if any) will have a one-way migration path into OCE ownership in `W14-P02`, after which the standalone `kubeclaw-controller` loop is removed.

## 4. Verification Commands & Results

- `git diff --check`: clean.

## 5. Follow-up Phase IDs

- `W10-P05` (Define the universal OCE product contract)
- `W10-P06` (OCE fusion architecture gate — must accept `ADR-022` before Wave 11 implementation)
- `W14-P01`, `W14-P02` (Removal of standalone controller loop & migration)
