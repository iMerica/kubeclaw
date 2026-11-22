---
id: "W2-P03"
wave: 2
title: "Intent compiler"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P02"
agent:
  tier: "reasoning"
  role: "compiler-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/compiler/**"
  write:
    - "internal/compiler/**"
acceptance:
  - "Same input produces stable desired operations."
  - "No cluster or Docker calls occur during pure compilation."
verification:
  - "go test ./internal/compiler/..."
deliverables:
  - "internal/compiler/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P03 Intent compiler

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Intent compiler.

## Tasks

1. Compile normalized OpenClaw intent into backend-neutral desired operations.
2. Keep side effects in backend implementations.
3. Make compilation deterministic and unit-testable.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Same input produces stable desired operations.
- [x] No cluster or Docker calls occur during pure compilation.

## Verification

```bash
go test ./internal/compiler/...
```

## Handoff

### Changed files
- `internal/compiler/plan.go` — Defined backend-neutral compiler IR (`OperationKind`, `PlanMode`, `Operation`, `OperationSpec` with typed `StorageOperationSpec`, `NetworkPolicyOperationSpec`, `CredentialsOperationSpec`, `ModelGatewayOperationSpec`, `RuntimeOperationSpec`, `TelemetryOperationSpec`, `DeleteOperationSpec`), `PlanRequirements` (capability summary for `W2-P04` negotiation), and `CompiledPlan` (`Mode`, `Ref`, `Target`, `IsolationLevel`, `Operations`, `TeardownOrder`, `Requirements`, `SnapshotSafe`, `Digest`, plus `OperationByID`/`OperationByKind`).
- `internal/compiler/compiler.go` — Implemented pure `Compiler` (`NewCompiler`, `WithTelemetry`, `Compile`, `CompileTeardown`) with fail-closed validation (`intent.ErrValidation`, `C-01` bare wildcard rejection, `ADR-012` browser sandbox enforcement), deterministic cloning/sorting/deduplication, canonical ordering (`Storage -> NetworkPolicy -> Credentials -> ModelGateway -> Runtime -> Telemetry` and exact reverse teardown order respecting `Persistence.Retention`), per-operation SHA-256 `Hash`, and canonical-JSON SHA-256 `CompiledPlan.Digest`.
- `internal/compiler/compiler_test.go` — Added unit tests covering repeated compilation & permuted-slice determinism, fallback priority preservation, canonical apply/teardown dependency DAG & `Persistence.Retention` handling, `PlanRequirements` extraction (portable rules, extensions, `expose: env` / `SnapshotSafe=false`, model gateway/fallbacks/limits, persistence/tools/telemetry), fail-closed validation rejections, and `intent.Normalize` integration + input immutability.
- `docs/roadmap/wave-02/W2-P03-intent-compiler.md` — Set `status: "complete"`, checked acceptance items, and recorded handoff.

### Exact upstream versions/commits used
- Repository `HEAD` (`platform-runtime-overhaul`): `45da008d0a9156ee2d07a50746c94654894e43eb` (roadmap baseline `3a6e417106b83ae4861f093bfdab6f9acd1203b7`; `W2-P02` complete).
- Go toolchain: `go 1.26.1` (`go.mod` unchanged).

### Commands run and results
- `go test -v -race -count=1 ./internal/compiler/...` — **PASS** (5 top-level test suites / 20 subtests, race detector clean).
- `go test -count=1 ./...` — **PASS** (all repository packages green).
- Backend-term leak scan (`grep -rnEi` on `internal/compiler/`) — **PASS** (zero backend-specific symbols/terms; only substring match was `ateNet` inside `validateNetworkRule`).
- `git diff --check` — verified clean below.

### Decisions made
- **Pure compilation boundary**: Kept `internal/compiler` completely side-effect-free (no `ExecutePlan` side-effecting runner in `compiler.go`); backend invocation remains in backend implementations and controller/ownership orchestration (`W2-P05`).
- **Compiler validates structural/security invariants while preserving `PlanRequirements` for `W2-P04`**: `Compiler` fails closed (`intent.ErrValidation`) on nil/missing required fields, `network.default != "deny"`, bare `"*"` (`C-01`), `expose: env` without `UnsafeAllowEnv: true`, and `allowNoSandbox: true` (`ADR-012`), while allowing valid `Network.Extensions` and `expose: env` with explicit opt-in to flow into `PlanRequirements` and `SnapshotSafe` so `W2-P04` capability negotiation can issue targeted capability errors (`intent.ErrCapability`) per backend.
- **Preserved fallback priority order**: Sorted and deduplicated unordered sets (`Allow`, `Deny`, `HTTPConstraints`, `CIDRs`, `Credentials`, `Hosts`, `AllowedModels`, `GatewayCredentials`, `Protocols`, `Tiers`, `BlockedURLSchemes`, `BlockedCIDRs`, `PlanRequirements` slices), while preserving `Model.Fallbacks` slice order because fallback sequence encodes priority.
- **Retention-aware teardown**: `CompileTeardown` and `CompiledPlan.TeardownOrder` omit `OperationDeleteStorage` when `Persistence.Enabled && Persistence.Retention == intent.RetentionRetain`, and emit it last (`Order: 6`) otherwise.

### Unresolved risks
- `W2-P04` capability negotiation (`internal/capability`) must consume `CompiledPlan.Requirements` (including `UsesMultiLabelWildcard`, `UsesExplicitDeny`, `UsesHTTPConstraints`, `UsesCIDRs`, `UsesWebSocketOnHTTP`, `IncompatibleWithMemorySnapshot`, and `AllowsDirectModelEgress`) and enforce `C-02`/`C-03` against `backend.Capabilities` before apply.

### Follow-up phase IDs
- `W2-P04` (Capability negotiation and fail-closed validation consuming `CompiledPlan` & `PlanRequirements`)
- `W2-P06` / `W2-P07` (CLI / shared conformance harness)
- `W3-*`, `W4-*` (Local and production backend implementations)
