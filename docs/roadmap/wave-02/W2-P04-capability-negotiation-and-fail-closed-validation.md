---
id: "W2-P04"
wave: 2
title: "Capability negotiation and fail-closed validation"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P02"
  - "W2-P03"
agent:
  tier: "reasoning"
  role: "capability-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/capability/**"
    - "internal/compiler/**"
  write:
    - "internal/capability/**"
acceptance:
  - "No unsupported policy is silently approximated."
  - "Errors identify requested versus available capability."
verification:
  - "go test ./internal/capability/..."
deliverables:
  - "internal/capability/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P04 Capability negotiation and fail-closed validation

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Capability negotiation and fail-closed validation.

## Tasks

1. Query backend capabilities before apply.
2. Reject unsupported portable policy, isolation or credential modes.
3. Produce user-facing remediation messages.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] No unsupported policy is silently approximated.
- [x] Errors identify requested versus available capability.

## Verification

```bash
go test ./internal/capability/...
```

## Handoff

### Changed files
- `internal/capability/negotiator.go` — Implemented fail-closed capability negotiation (`Negotiator`, `NewNegotiator`, `Negotiate`, `ValidatePlanCapabilities`, `Mismatch`, `NegotiationError`) validating backend capabilities (`caps.Validate()`), target alignment, and every plan capability dimension (Isolation, Network, Credentials, ModelGateway, Storage, Tools, Scale, Telemetry) with structured requested vs available reporting, actionable remediation, and `Unwrap()` returning `backend.ErrCapabilityUnsupported` (wrapping `intent.ErrCapability`).
- `internal/capability/nt12_test.go` — Implemented the mandatory **NT-12** fail-closed capability compiler negative test suite (`W0-P12` §5.4) end-to-end from raw YAML (`configfile.LoadBytes`) through `intent.Normalize` -> `compiler.Compile` -> `capability.Negotiate`, positive portable baseline tests against `examples/openclaw.local.yaml` and `examples/openclaw.production.yaml`, per-dimension `ValidatePlanCapabilities` unit tests, multi-mismatch accumulation tests, and zero backend-term leak checks.
- `internal/model/model.go` & `internal/model/model_test.go` — Implemented `W1-P10` §6 follow-up #1 (`C-02`): added `ValidateModelWithIsolation` (while preserving backward-compatible `ValidateModel`) rejecting `spec.model.gateway.unsafeAllowDirectEgress: true` when `isolation.level: strict`, with unit tests.
- `internal/intent/normalize.go` & `internal/intent/normalize_test.go` — Wired `intent.Normalize` to call `model.ValidateModelWithIsolation` with the resolved workload isolation level, plus unit test verifying fail-closed rejection of `unsafeAllowDirectEgress: true` under `strict` isolation.
- `docs/roadmap/wave-02/W2-P04-capability-negotiation-and-fail-closed-validation.md` — Set `status: "complete"`, checked acceptance checklist items, and recorded handoff.

### Exact upstream versions/commits used
- Repository `HEAD` (`platform-runtime-overhaul`): `45da008d0a9156ee2d07a50746c94654894e43eb` (roadmap baseline `3a6e417106b83ae4861f093bfdab6f9acd1203b7`; Wave 1 frozen per `W1-P10`; `W2-P02` and `W2-P03` complete).
- Go toolchain: `go 1.26.1` (`go.mod` unchanged).

### Commands run and results
- `go test -v -race -count=1 ./internal/capability/... ./internal/intent/... ./internal/model/...` — **PASS** (all NT-12 negative vectors, positive portability specs, per-dimension capability checks, and `strict` isolation checks green with race detector enabled).
- `go test -count=1 ./...` — **PASS** (100% of repository packages green).
- `git diff --check` — **PASS** (exit 0, zero whitespace issues).

### Decisions made
- **Multi-mismatch fail-closed `NegotiationError` unwrapping to `backend.ErrCapabilityUnsupported`**: `NegotiationError` accumulates every unsupported capability or policy violation across all dimensions in a single pass and returns `backend.ErrCapabilityUnsupported` from `Unwrap()`, ensuring both `errors.Is(err, backend.ErrCapabilityUnsupported)` and `errors.Is(err, intent.ErrCapability)` return `true` while `errors.As(err, &negErr)` exposes structured `[]Mismatch` items (`Component`, `Field`, `Capability`, `Requested`, `Available`, `Remediation`, `Code`).
- **Defense-in-depth enforcement of `C-02`, `C-03`, `ADR-008`, `ADR-010`, and `ADR-012`**:
  - `W1-P10` / `C-02`: Rejected `spec.model.gateway.unsafeAllowDirectEgress: true` under `isolation.level: strict` in both `internal/model.ValidateModelWithIsolation` (via `internal/intent.Normalize`) and `internal/capability.ValidatePlanCapabilities` (without mutating frozen `api/v1alpha1/**`).
  - `C-02`: Enforced `BlocksDirectProviderEgress` when `RequiresModelGateway && !AllowsDirectModelEgress`, plus defense-in-depth inspection of compiled `NetworkPolicy.Allow` rules against active model provider upstreams.
  - `C-03`: Rejected `IncompatibleWithMemorySnapshot` / `HasUnsafeEnvCredentials` whenever `caps.Storage.SupportsSnapshots` is true, and rejected `expose: env` under `isolation.level: strict`.
  - `ADR-008` / `C-06`: Enforced `caps.Network.CNIEnforced == true` on `kubernetes` target and `caps.Network.DefaultDeny == true` on all targets.
  - `ADR-010` / `C-07`: Enforced `caps.ModelGateway.SupportsStrictAPIKeyAuth == true` whenever `RequiresModelGateway` is true.
  - `ADR-012` / `C-08`: Enforced `SupportsBrowser`, `BrowserSeparateSandbox`, and `BrowserWithoutNoSandbox` whenever `RequiresBrowser` is true.
- **Zero backend terminology in `internal/capability`**: All capability identifiers and remediation strings use strictly backend-neutral KubeClaw terminology, verified by `TestCapabilityPackageZeroBackendAbstractionLeaks`.

### Unresolved risks
- Concrete local (`W3-*`) and Kubernetes (`W4-*`) backend adapters must populate `Capabilities` from live preflight probes (`VerifiedSandboxRuntime`, `CNIEnforced`, `SupportsSnapshots`, `SupportsStrictAPIKeyAuth`, `BrowserWithoutNoSandbox`) rather than static constants so runtime drift is caught fail-closed by `capability.Negotiate`.

### Follow-up phase IDs
- `W2-P07` (Shared backend conformance harness exercising `capability.Negotiate`)
- `W2-P08` (Shared control-plane integration gate)
- `W3-*` (Local Docker Sandbox backend capability reporting and policy compiler)
- `W4-*` (Production Kubernetes backend capability preflight and policy compiler)
- `W5-P06` (Cross-backend policy parity & negative security gate `NT-01`..`NT-14`)
