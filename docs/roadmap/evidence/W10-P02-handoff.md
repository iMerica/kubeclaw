# W10-P02 Handoff: Pin OCE Source, License, and Driver Contracts

Date: 2026-11-29
Phase: `W10-P02`
Status: `complete`

## 1. Immutable OCE Source & License Pin

- **Repository**: `https://github.com/openclaw/openclaw-enterprise`
- **Pinned Commit**: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
- **Commit Date**: `2026-11-29 12:49:24 -0800`
- **Commit Subject**: `docs(upgrade): check saved chat providers after Doctor (#7621)`
- **License**: **MIT License** (`LICENSE`, `Copyright (c) 2026 OpenAI`)
- **Primary Implementation Stack**: TypeScript monorepo (`packages/contracts`, `packages/occ`, `packages/iam`, `packages/audit`, `packages/utils`) with auxiliary Go module (`go.mod`, `cmd/`, `internal/`).

## 2. Core OCE Control-Plane Semantics

Verified from `packages/occ/src/` and `packages/contracts/src/`:

1. **Installation-Level Driver Selection (`packages/occ/src/installed-driver.ts`)**:
   - `InstalledDriver` is the single process-local owner for each capability; agents do **not** select their own driver stack.
   - `DriverRegistrationRef` freezes `{ id, implementation, configurationId }` (SHA-256 of canonical configuration + capability IDs).
2. **Capabilities Registry (`packages/occ/src/driver-contract.ts`)**:
   - `compute`, `sandbox`, `iam`, `secret`, `credential_proxy`, `credential_proxy_delivery`, `credential_gateway`, `credential_refresh`, `token_service`, `service_account`, `configuration`, `plugin`, `channel`, `repo`.
3. **Immutable Revisions (`packages/occ/src/deployment-revision.ts`)**:
   - `prepareComputeRevision(compute, revisionDraft)` calls `compute.admitRevision` and `compute.snapshotRuntimeInputs` and freezes the `AgentRevision` via `freezeAgentRevision`.
   - `executionAdmissionFor(egressPlan)` computes `ExecutionAdmission` (`mode: "unprotected" | "protected"`, versions `2..9`).
4. **IAM & Authorization (`packages/contracts/src/drivers/iam/index.ts`)**:
   - `IAMDriver` owns `lookupIdentity`, `authorize`, optional `coversIdentityAccess`, namespace roles/access-bindings/service-principals CRUD, `createOwnerBinding`, and `applyConfiguredPolicy`.
5. **Namespace & Agent Lifecycle (`packages/occ/src/namespace-lifecycle.ts`, `agent-provisioning.ts`, `agent-termination.ts`)**:
   - OCE owns `Namespace`, `Agent`, `AgentDraft`, `AgentRevision`, deployment admission, and termination workflows.

## 3. Exact Driver Contracts (Source-Verified)

### 3.1 `ComputeDriver` (`packages/contracts/src/drivers/compute/index.ts`)
- **Required methods** (verified in `driverHasCapabilityContract`):
  - `ensureNamespace`, `deleteNamespace`, `prepareRevision`, `retireRevision`
- **Key optional methods & hooks**:
  - `admitRevision?(revision)`, `snapshotRuntimeInputs?(revision)`, `requiresStoppedPredecessors?(revision)`
  - `validateConfiguration?`, `validateGatewaySettings?`, `validateHarnessAuth?`, `resolveModelProvider?`, `resolveHarnessConfiguration?`
  - `describeAgentRuntime?`, `diagnoseAgentDeployment?`, `getRuntimeImages?`, `getAgentRuntimeCredentialStatus?`, `provisionAgentRuntimeCredentials?`
  - `ComputeLifecycleHooks`: `beforeWorkloadStart?(revision, launch, signal)`, `beforeWorkloadStop?(revision, signal)`
  - `ComputeRevisionContext`: carries `harnessAuth`, `secretEnvironment`, `credentialSources`, `networkProxyCredential`, `repositoryCredentials`, `configureCredentialDeployment`, `recordEgressInstallation`.
  - `ComputePreparationFailureEvidence` (`packages/contracts/src/compute-preparation.ts`): closed schema for bounded failure diagnostics.

### 3.2 `SandboxDriver` (`packages/contracts/src/drivers/sandbox/index.ts`)
- **Required members** (verified in `driverHasCapabilityContract`):
  - `capability: "sandbox"`
  - `supportsHarnessExecutionMode.openclaw` (frozen map over `HARNESS_EXECUTION_MODES`)
  - `facets: readonly SandboxFacet[]`
  - `cleanup(context)`
- **Key optional methods**:
  - `ensureNamespace?`, `configureAgent?`, `validateWorkspaceSetup?`
  - `provisionHarness?(context) -> SandboxResourceRef`
  - Staged lifecycle: `provisionStagedHarness?`, `prepareStagedHarness?`, `activateStagedHarness?`, `enrollHarness?`
  - Transport & status: `harnessEndpoint?`, `harnessStatus?`, `withdrawHarnessExposure?`, `harnessResource?`, `workspaceNodePeerLabels?`, `harnessPeerLabels?`, `readSandboxLogs?`, `observeHarness?`
  - Network policy: `admitRepositoryNetworkPolicy?`, `observeNetworkPolicy?`, `applyNetworkPolicy?` (`SandboxPolicySnapshot` / `SandboxNetworkGrant` in `packages/contracts/src/sandbox-policy.ts`).

### 3.3 `SecretDriver` & `SecretBindings` (`packages/contracts/src/drivers/secret/index.ts`, `secret-bindings.ts`)
- `SecretDriver`: required `create`, `update`, `delete`, `resolve`; optional `compareAndSwap`, `readCredentialInput`, `withValue`, `privateSecrets` (`PrivateSecretStore`).
- `normalizeSecretBindings`: closed grammar binding `secret` or `credential_source` to env destinations; explicitly blocks reserved prefixes (`OPENCLAW_*`, `OPENAI_*`, `ANTHROPIC_*`, `OCE_MODEL_API_KEY`, `KUBERNETES_*`, `HTTP_PROXY`, etc.).

### 3.4 `credential_proxy` (`packages/contracts/src/drivers/credential-proxy/index.ts`)
- Required: `sourceControl` (`assertAvailable`, `providers[]` with `normalizeConfig`, `normalizeGrant`, `routes`, `classify`, `inject`, `protectResponse`), `configureRevision`, `wiringStatus`, `verifyInstallation`, `removeRevision`.
- Note: `InstalledDriver` references `LegacyEgressProxyDriver`; `policyReduction` has v1/v2 evolution.

## 4. Stability Classification at `139c81c2b30a`

| Contract | Classification | Rationale |
|---|---|---|
| `ComputeDriver` core (`ensureNamespace`, `deleteNamespace`, `prepareRevision`, `retireRevision`) | **Stable** | Required by `driverHasCapabilityContract`; core OCC worker loop. |
| `IAMDriver`, `SecretDriver`, `InstalledDriver` | **Stable** | Core enterprise control-plane foundation. |
| `SandboxDriver` (`cleanup`, `facets`, `provisionHarness`, `harnessEndpoint`) | **Stable (core) / Experimental (staged)** | `provisionStagedHarness`/`prepareStagedHarness`/`activateStagedHarness` and `enrollHarness` are newer staged-release hooks. |
| `credential_proxy` (`policyReduction` v1/v2, `ExecutionAdmission` v2..9) | **Experimental / Evolving** | Rapidly evolving protected repository git and egress proxy admission versions. |
| `InstalledDriver` `#repositoryOnly`, `#retiredStaticProviderRefs` | **Internal** | Marked `@internal` in source; do not depend on directly. |

## 5. Verification Commands & Results

- `git clone --depth 1 https://github.com/openclaw/openclaw-enterprise.git /tmp/openclaw-enterprise` -> commit `139c81c2b30a4f5aa157afec986947cc7e58ec85`, MIT License verified.
- `git diff --check`: clean.

## 6. Follow-up Phase IDs

- `W10-P03` (Build the OCE to KubeClaw capability and ownership map)
- `W10-P04` (Detect CRD, API and reconciliation collisions)
- `W10-P06` (OCE fusion architecture gate)
