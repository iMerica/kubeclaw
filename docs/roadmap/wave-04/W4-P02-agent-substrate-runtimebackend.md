---
id: "W4-P02"
wave: 4
title: "Agent Substrate RuntimeBackend"
status: "complete"
priority: "critical"
dependencies:
  - "W4-P01"
  - "W2-P02"
agent:
  tier: "reasoning"
  role: "substrate-backend-agent"
parallel_group: "prod-runtime"
ownership:
  read:
    - "internal/backend/kubernetes/substrate/**"
  write:
    - "internal/backend/kubernetes/substrate/**"
acceptance:
  - "Runtime conformance tests pass."
  - "No Agent Substrate type appears in public API package."
verification:
  - "go test ./internal/backend/kubernetes/substrate/..."
deliverables:
  - "internal/backend/kubernetes/substrate/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P02 Agent Substrate RuntimeBackend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Agent Substrate RuntimeBackend.

## Tasks

1. Implement runtime lifecycle from KubeClaw intent to Agent Substrate resources.
2. Hide Actor/ActorTemplate/WorkerPool topology.
3. Map status back to KubeClaw conditions.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Runtime conformance tests pass.
- [x] No Agent Substrate type appears in public API package.

## Verification

```bash
go test ./internal/backend/kubernetes/substrate/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/substrate/constants.go`
  - `internal/backend/kubernetes/substrate/types.go`
  - `internal/backend/kubernetes/substrate/client.go`
  - `internal/backend/kubernetes/substrate/compiler.go`
  - `internal/backend/kubernetes/substrate/backend.go`
  - `internal/backend/kubernetes/substrate/substrate_test.go`
  - `docs/roadmap/wave-04/W4-P02-agent-substrate-runtimebackend.md`
- **Exact upstream versions/commits/digests used**:
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), APIs `ate.dev/v1` (`WorkerPool`, `SandboxConfig`) + `ateapi/v1` (`Atespace`, `ActorTemplate`, `Actor`, `SuspendActor`, `ResumeActor`, `UpdateActor`, `DeleteActor`), directly without `kagent` (`ADR-007`)
  - OpenClaw: `2026.6.10` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`, WS `protocol: 4`, `device-ed25519`)
  - `ateworker-gvisor`: `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a`
  - gVisor: `release-20261102.0` (`systrap`, `SandboxConfig` `gvisor-default`, `SandboxClass: gvisor`)
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/kubernetes/substrate/...`: **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate 1.444s` — covers `NT-01` fail-closed preflight & dynamic `Capabilities(ctx)`, `C-06` `+256 MiB` WorkerPool memory padding + non-root `1000:1000` Actor spec + per-tenant WorkerPool isolation with deterministic SHA-256 truncation/sanitization collision guards + `FakeSubstrateClient` `64 MiB` `AssignWorker` trap, `C-04`/`NT-09` zero `OPENCLAW_GATEWAY_TOKEN`/device keys in golden `ActorTemplate` env + strict SPIFFE mTLS validation & revocation propagation across immutable template revisions + hardened `openclaw.json`, `C-03` `expose: env` & `IncompatibleWithMemorySnapshot` memory/empty-fidelity/golden snapshot rejection + fidelity enum validation, `C-10` digest pinning, `ADR-006`/`ADR-011` synchronous `Suspend`/`Resume` and `SuspendActor --mode=sync -> UpdateActor -> ResumeActor` immutable-volume upgrade flow, post-restart `Delete` discovery via `ListActorTemplates` + idempotency, backend-neutral status mapping & `api/v1alpha1` zero-leak scan, and `conformance.RunPortableSuite` compatibility)
  - `go vet ./internal/backend/kubernetes/substrate/...`: **PASS** (exit `0`)
  - `git diff --check`: **PASS** (exit `0`)
- **Decisions made**:
  - Modeled Agent Substrate `v1.0.1` (`ate.dev/v1` + `ateapi/v1`) behind a pluggable `SubstrateClient` interface (`EnsureAtespace`/`DeleteAtespace`, `EnsureWorkerPool`/`DeleteWorkerPool`, `EnsureActorTemplate`/`ListActorTemplates`/`DeleteActorTemplate`, `GetActor`/`EnsureActor`/`UpdateActor`/`SuspendActor`/`ResumeActor`/`DeleteActor`) with an in-memory `FakeSubstrateClient` enforcing real Substrate invariants (`@sha256:` image pinning, immutable `ActorTemplate` conflict detection, `64 MiB` `AssignWorker` memory overhead, suspended-only `UpdateActor` with immutable logical volume names/paths/kinds and SPIFFE allowlist propagation, and non-empty `Atespace` deletion protection).
  - Delegated `Preflight(ctx)` directly to W4-P01 `bootstrap.PreflightChecker` and dynamically derived `Capabilities(ctx)` (`VerifiedSandboxRuntime`, `CNIEnforced`, `DefaultDeny`, `SupportsSnapshots`, `DurabilityTier`, `SupportsIdleSuspend`) from live preflight checks without hardcoding security booleans.
  - Enforced `+256 MiB` (`268435456` bytes) minimum WorkerPool memory headroom above Actor `resources.limits.memoryBytes`, per-tenant WorkerPool namespace isolation (`kubeclaw-workers-<tenant>` with deterministic 10-hex SHA-256 suffixing on truncation/sanitization and collision-free `Atespace` hashing), hardened non-root `1000:1000` / `allowPrivilegeEscalation: false` / `readOnlyRootFilesystem: true` / `capabilities.drop: [ALL]` Actor container specs, and `SandboxClass: gvisor` fail-closed (`C-06`).
  - Kept golden `ActorTemplate` env/args/labels/annotations strictly free of `OPENCLAW_GATEWAY_TOKEN`, device keys, and secret literals (`C-04` / `NT-09`), attaching unique per-actor gateway auth IDs + strict `atenet-router` SPIFFE mTLS validation (rejecting `.`/`..` segments and invalid trust-domain labels), hashing all immutable template inputs into revision names, propagating `IngressAllowedSPIFFEIDs` through `UpdateActor`, and rendering hardened `openclaw.json` via `internal/openclaw.Render`.
  - Rejected `expose: env` and `IncompatibleWithMemorySnapshot` credentials fail-closed unless `PreferredFidelity == SNAPSHOT_FIDELITY_NONE && !GoldenSnapshot` (disallowing empty/unspecified fidelity and validating `SnapshotFidelity` enum values, `C-03`), surfacing `CredentialsMediated=False` (`UnsafeEnvCredentialsActive`) when active.
  - Mapped `scale.minReady` and `scale.idleSuspend` cleanly (`ADR-006`), executing `DURABILITY_MODE_SYNCHRONOUS` on `Suspend` and upgrades (`SuspendActor --mode=sync -> UpdateActor -> ResumeActor`) while preserving immutable canonical volume names (`workspace`, `openclaw-state`) (`ADR-011`), cleaning up all discovered template revisions on post-restart `Delete` without swallowing `DeleteAtespace` conflicts, and returning backend-neutral `RuntimeStatus` / `metav1.Condition` honoring configured `GatewayPort`.
- **Unresolved risks**:
  - Concrete gRPC/Kubernetes transport implementation of `SubstrateClient` against a live `kind-substrate` or GKE Dataplane V2 cluster (`ate-api-server` `substrate.ateapi.v1.Control` + `ate.dev/v1` `WorkerPool` dynamic client) and live `ATESPRSE+zstd` S3 snapshot decompression (`NT-09`) remain to be wired and executed in `W4-P04` / `W4-P10`.
  - Per-actor runtime secret delivery mechanism (`TokenDeliveryModePerActorRuntime`) relies on `W4-P07` credential backend / runtime injection wiring on live clusters.
- **Follow-up phase IDs**:
  - `W4-P04`, `W4-P05`, `W4-P06`, `W4-P07`, `W4-P10`
