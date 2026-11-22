---
id: "W2-P02"
wave: 2
title: "Backend interfaces and registry"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P01"
  - "W1-P02"
agent:
  tier: "reasoning"
  role: "backend-architecture-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/backend/**"
  write:
    - "internal/backend/interfaces.go"
    - "internal/backend/registry.go"
    - "internal/backend/capabilities.go"
acceptance:
  - "Docker and production backends can implement the interfaces without public API changes."
  - "Capability model supports fail-closed validation."
verification:
  - "go test ./internal/backend/..."
deliverables:
  - "internal/backend/interfaces.go"
  - "internal/backend/registry.go"
  - "internal/backend/capabilities.go"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P02 Backend interfaces and registry

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Backend interfaces and registry.

## Tasks

1. Define Runtime, NetworkPolicy, Credential, ModelGateway, Storage and Telemetry backend contracts.
2. Define lifecycle and error taxonomy.
3. Avoid interfaces that mirror one upstream API.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Docker and production backends can implement the interfaces without public API changes.
- [x] Capability model supports fail-closed validation.

## Verification

```bash
go test ./internal/backend/...
```

## Handoff

### Changed files
- `internal/backend/interfaces.go` — Defined the six backend-neutral contracts (`RuntimeBackend`, `NetworkPolicyBackend`, `CredentialBackend`, `ModelGatewayBackend`, `StorageBackend`, `TelemetryBackend`), composite `Backend`/`Provider` bundle, backend-neutral lifecycle/status types (`WorkloadRef`, `WorkloadState`, `ApplyOptions`, `DeleteOptions`, `PreflightCheck`, `PreflightResult`, `RuntimeStatus`, `PolicyStatus`, `CredentialStatus`, `GatewayStatus`, `StorageStatus`, `TelemetryConfig`, `TelemetryStatus`), and structured error taxonomy (`BackendError`, `ErrorCode`, `ErrNotFound`, `ErrBackendUnavailable`, `ErrCapabilityUnsupported` wrapping `intent.ErrCapability`, `ErrPolicyViolation`, `ErrConflict`, `ErrTransient`, `IsFailClosed`, `IsRetryable`).
- `internal/backend/capabilities.go` — Defined structured fail-closed `Capabilities` matrix (`Isolation`, `Network`, `Credentials`, `ModelGateway`, `Storage`, `Tools`, `Scale`, `Telemetry`), `PortableBaselineCapabilities`, `Clone`, lookup helpers (`SupportsProtocol`, `SupportsExposeMode`, `SupportsInjectionLocation`, `SupportsCredentialProvider`, `SupportsIsolationLevel`, `SupportsModelProvider`, `SupportsRetention`), and `Validate()` enforcing `C-03` (`SupportsMemorySnapshotWithEnv == false`), snapshot zero-secret invariant, and structural integrity.
- `internal/backend/registry.go` — Implemented thread-safe `Registry` (`NewRegistry`, `Register`, `MustRegister`, `Get`, `Has`, `Targets`, `List`) rejecting nil registries/backends, invalid targets, empty names, missing sub-backends, and duplicate target registrations, with deterministic sorted listing.
- `internal/backend/backend_test.go` — Added unit tests covering compile-time interface satisfaction, registry lifecycle/validation/concurrency (`-race`), capability helpers/cloning/validation rejections (`C-03`), error taxonomy wrapping (`errors.Is`/`errors.As`, `intent.ErrCapability` compatibility), lifecycle helpers, and end-to-end mock contract execution.
- `docs/roadmap/wave-02/W2-P02-backend-interfaces-and-registry.md` — Set status to `review`, checked acceptance items, and recorded handoff.

### Exact upstream versions/commits used
- Repository `HEAD` (`platform-runtime-overhaul`): `45da008d0a9156ee2d07a50746c94654894e43eb` (roadmap baseline `3a6e417106b83ae4861f093bfdab6f9acd1203b7`; Wave 1 contract frozen per `W1-P10`; `W2-P01` complete).
- Go toolchain: `go 1.26.1` (`go.mod` unchanged).

### Commands run and results
- `go test -v -race -count=1 ./internal/backend/...` — **PASS** (8 test suites / 31 subtests, race detector clean).
- `go test -count=1 ./...` — **PASS** (all repository packages green).
- Upstream abstraction-leak scan (`grep -rnEi` across `internal/backend/`) — **PASS** (`ZERO_LEAKS`).
- `git diff --check` — **PASS** (exit 0).

### Decisions made
- **`ErrCapabilityUnsupported` wraps `intent.ErrCapability`**: Defined via `fmt.Errorf("backend capability unsupported: %w", intent.ErrCapability)` so `BackendError` with `ErrorCodeCapabilityUnsupported` satisfies both `errors.Is(err, backend.ErrCapabilityUnsupported)` and `errors.Is(err, intent.ErrCapability)` — aligning directly with `internal/controller/reconciler.go` fail-closed handling.
- **Complete sub-backend enforcement in `Registry.Register`**: All six sub-backends (`Runtime`, `NetworkPolicy`, `Credentials`, `ModelGateway`, `Storage`, `Telemetry`) must be non-nil on registration so callers (`compiler`, `capability`, `conformance`, `controller`) never encounter nil-dereference traps; backends without optional telemetry support provide an explicit stub returning `ErrCapabilityUnsupported` or a clean disabled status.
- **Truthful degraded reporting vs hard invariant rejection in `Capabilities.Validate()`**: `Validate()` rejects structural contradictions and non-negotiable security invariants (`SupportsMemorySnapshotWithEnv: true` per `C-03`, `SupportsSnapshots && !ZeroSecretsInSnapshots`), while permitting truthful degraded capability reports (such as `DefaultDeny: false` or `VerifiedSandboxRuntime: false`) so `W2-P04` capability negotiation can reject workloads fail-closed with actionable remediation.
- **`TelemetryConfig` passed explicitly to `TelemetryBackend.ConfigureTelemetry`**: Because `intent.OpenClawIntent` does not yet carry OTLP endpoint settings, `TelemetryConfig` provides a clean backend-neutral OTLP contract ready for `W4-P09` without mutating frozen `api/v1alpha1` or `internal/intent` types.

### Unresolved risks
- Concrete local (`W3-*`) and production (`W4-*`) adapters will exercise `Suspend`/`Resume` and `ApplyOptions.PropagationTimeout` against real runtime behavior (including `10s` policy convergence latency noted in `ADR-013`). Any needed contract additions must preserve backend neutrality.

### Follow-up phase IDs
- `W2-P03` (Intent compiler consuming `internal/backend` contracts)
- `W2-P04` (Capability negotiation and fail-closed validation consuming `Capabilities`)
- `W2-P07` (Shared backend conformance harness testing `Backend` implementations)
- `W3-*` (Local Docker Sandbox backend adapter)
- `W4-*` (Production Kubernetes backend adapter)
