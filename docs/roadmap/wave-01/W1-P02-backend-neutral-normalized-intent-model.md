---
id: "W1-P02"
wave: 1
title: "Backend-neutral normalized intent model"
status: "complete"
priority: "critical"
dependencies:
  - "W1-P01"
agent:
  tier: "reasoning"
  role: "domain-model-agent"
parallel_group: "api-foundation"
ownership:
  read:
    - "internal/intent/**"
  write:
    - "internal/intent/**"
acceptance:
  - "Backend packages consume intent types rather than CRD structs directly."
  - "Intent model contains no Docker or Substrate objects."
verification:
  - "go test ./internal/intent/..."
deliverables:
  - "internal/intent/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P02 Backend-neutral normalized intent model

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Backend-neutral normalized intent model.

## Tasks

1. Define internal normalized intent types separate from Kubernetes API structs.
2. Normalize defaults before backend compilation.
3. Preserve explicit versus defaulted values where policy decisions need that distinction.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Backend packages consume intent types rather than CRD structs directly.
- [x] Intent model contains no Docker or Substrate objects.

## Verification

```bash
go test ./internal/intent/...
```

## Handoff

Before requesting review, append:

- changed files
- exact upstream versions/commits used
- commands run and results
- decisions made
- unresolved risks
- follow-up phase IDs

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.

### Handoff Record (2026-11-22)

- **Changed files**:
  - `internal/intent/errors.go`: Typed `ErrCapability` / `ErrValidation` sentinels and `CapabilityError` / `ValidationError` wrappers using Go multi-unwrap (`Unwrap() []error`) to preserve `errors.Is` and `errors.As` across wrapped `v1alpha1`, `policy/schema`, `credentials`, and `model` errors.
  - `internal/intent/types.go`: Backend-neutral normalized intent types (`OpenClawIntent`, `RuntimeIntent`, `IsolationIntent`, `ScaleIntent`, `NetworkIntent`, `CredentialIntent`, `ModelIntent`, `PersistenceIntent`, `ToolsIntent`, `ExplicitFields`, `FieldOrigin`) with zero Kubernetes/CRD imports and zero backend runtime objects.
  - `internal/intent/normalize.go`: `Normalize(oc *v1alpha1.OpenClaw) (*OpenClawIntent, error)` integrating `v1alpha1.ValidateRuntimeSpec`, `policyschema.ValidateAndNormalize`, `credentials.ValidateCredentials`, `model.ValidateModel`, `storage.NormalizePersistence`, and `tools.NormalizeTools`, applying defaults, deep-copying all slices/pointers/maps, and recording `ExplicitFields` / per-rule & per-credential explicitness flags.
  - `internal/intent/normalize_test.go`: Unit tests covering minimal spec defaulting vs explicit flags, full `local` and `kubernetes` specs, fail-closed propagation of C-01 / C-02 / C-03 and `ErrCapability`, CRD mutation decoupling/immutability, and static checks for zero backend or CRD leaks.
  - `docs/roadmap/wave-01/W1-P02-backend-neutral-normalized-intent-model.md`: Checked acceptance boxes, appended handoff, set `status: review`.
- **Exact upstream versions/commits used**:
  - Repo HEAD `93f4fc198c9100e82e26489d4aac651831e68470` (with parallel Wave 1 `W1-P01`, `W1-P03..W1-P07` implementations in working tree); Go `1.26.1`. No new module dependencies added.
- **Commands run and results**:
  - `go test -v -count=1 ./internal/intent/... && go vet ./internal/intent/...` — PASS (`ok github.com/iMerica/kubeclaw/internal/intent 0.194s`).
- **Decisions made**:
  - Kept `internal/intent/types.go` and `internal/intent/errors.go` physically decoupled from `api/v1alpha1` and `k8s.io/*` (`PersistenceIntent` exposes `Size` and `SizeBytes int64` instead of `resource.Quantity`; `OpenClawIntent` copies `Name`, `Namespace`, `Generation` as plain fields).
  - Mapped `v1alpha1.CapabilityErrorInvalidScale` to `ErrValidation` (preserving `*v1alpha1.CapabilityError` via `errors.As`) while mapping unsupported target, unsupported isolation, incompatible `idleSuspend+minReady`, `network.extensions` on `kubernetes`, and non-header/uncovered credential mediation to `ErrCapability`.
  - Resolved empty `spec.runtime.target` -> `local` and empty `spec.isolation.level` -> `sandboxed` before invoking `policyschema.ValidateAndNormalize` and `credentials.ValidateCredentials` so downstream validators observe the defaulted target/isolation consistently.
- **Unresolved risks**:
  - None within `internal/intent`; Wave 2 (`W2-P02`, `W2-P03`, `W2-P04`) will wire backend interfaces and compiler against `internal/intent.OpenClawIntent`.
- **Follow-up phase IDs**:
  - `W1-P10`, `W2-P02`, `W2-P03`, `W2-P04`
