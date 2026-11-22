---
id: "W2-P07"
wave: 2
title: "Shared backend conformance harness"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P02"
  - "W2-P04"
agent:
  tier: "economical"
  role: "test-harness-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/conformance/**"
    - "test/conformance/**"
  write:
    - "internal/conformance/**"
    - "test/conformance/**"
acceptance:
  - "A fake backend passes the harness."
  - "Required portable semantics are encoded once."
verification:
  - "go test ./internal/conformance/..."
  - "go test ./test/conformance/..."
deliverables:
  - "internal/conformance/**"
  - "test/conformance/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P07 Shared backend conformance harness

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Shared backend conformance harness.

## Tasks

1. Define lifecycle, policy, credential, storage and status conformance cases every backend must implement.
2. Separate portable requirements from target-specific tests.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] A fake backend passes the harness.
- [x] Required portable semantics are encoded once.

## Verification

```bash
go test ./internal/conformance/...
```
```bash
go test ./test/conformance/...
```

## Handoff

- **Changed files**:
  - `internal/conformance/suite.go` — shared backend conformance suite (`SuiteConfig`, `NamedCase`, `PortableCases`, `RunPortableSuite`, `RunTargetSuite`, `CanonicalPortableOpenClaw`, `CanonicalPortableIntent`) encoding required portable semantics once across preflight/capabilities, lifecycle (ensure/status/idempotent re-ensure/suspend/resume/delete/idempotent re-delete), default-deny network policy, credential validation and mediation, model gateway governance, durable storage tiers and retention policies, telemetry, fail-closed capability negotiation, reverse-order ownership cleanup, and status condition rollup.
  - `internal/conformance/fake_backend.go` — thread-safe in-memory `FakeBackend` implementing `backend.Backend` and all 6 sub-backends (`Runtime`, `NetworkPolicy`, `Credentials`, `ModelGateway`, `Storage`, `Telemetry`) with configurable capabilities, secret store seeding, call history recording, and `FakeFaults` fault injection hooks.
  - `internal/conformance/conformance_test.go` — unit tests running `RunPortableSuite` against `FakeBackend` for both `local` and `kubernetes` targets, verifying `RunPortableSuite`/`RunTargetSuite` separation, concurrent access under `-race`, and fail-closed fault injection.
  - `test/conformance/conformance_test.go` — external black-box conformance tests running the shared portable suite and target-specific hooks for both `local` and `kubernetes`, plus end-to-end execution of `examples/openclaw.local.yaml` and `examples/openclaw.production.yaml` through `configfile` -> `intent.Normalize` -> `compiler.Compile` -> `capability.Negotiate` -> `FakeBackend` -> `ownership.Cleaner`.
  - `docs/roadmap/wave-02/W2-P07-shared-backend-conformance-harness.md` — updated phase status to `review` and recorded handoff details.
- **Exact upstream versions/commits used**:
  - Existing repository dependencies (`k8s.io/apimachinery v0.35.3`, `gopkg.in/yaml.v3 v3.0.1`); no `go.mod` changes.
- **Commands run and results**:
  - `go test -race -count=1 ./internal/conformance/...` — PASS
  - `go test -race -count=1 ./test/conformance/...` — PASS
  - `go test -count=1 ./...` — PASS
- **Decisions made**:
  - Encoded all 10 portable conformance categories once in `internal/conformance/suite.go` (`RunPortableSuite`) with zero target-specific branching on core semantics; target-specific hooks (`SuiteConfig.TargetSpecific`) are strictly enforced to carry `Portable: false` and execute only in `RunTargetSuite`.
  - Designed `FakeBackend` with functional options (`WithFakeCapabilities`, `WithIdleSuspendSupport`, `WithDurabilityTier`, `WithFaults`), call history inspection, and optional secret store seeding so Wave 2–5 reconciliation and CLI tests can exercise both positive and fail-closed negative paths without real Docker or Kubernetes dependencies.
- **Unresolved risks**:
  - None for the in-memory harness; Wave 3 and Wave 4 backends will plug their concrete implementations into `conformance.RunPortableSuite` and `conformance.RunTargetSuite`.
- **Follow-up phase IDs**:
  - `W2-P08`, `W3-P09`, `W4-P09`, `W5-P02`
