---
id: "W2-P05"
wave: 2
title: "Generated resource ownership and cleanup"
status: "complete"
priority: "high"
dependencies:
  - "W2-P01"
  - "W2-P02"
agent:
  tier: "economical"
  role: "controller-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/controller/**"
    - "internal/ownership/**"
  write:
    - "internal/ownership/**"
acceptance:
  - "Generated resources are attributable to one OpenClaw resource."
  - "Deletion behavior is tested."
verification:
  - "go test ./internal/ownership/..."
  - "go test ./internal/controller/..."
deliverables:
  - "internal/ownership/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P05 Generated resource ownership and cleanup

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Generated resource ownership and cleanup.

## Tasks

1. Define labels, annotations, owner references and garbage-collection behavior.
2. Prevent orphaned backend resources on delete/reconcile failure.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Generated resources are attributable to one OpenClaw resource.
- [x] Deletion behavior is tested.

## Verification

```bash
go test ./internal/ownership/...
```
```bash
go test ./internal/controller/...
```

## Handoff

- **changed files**:
  - `internal/ownership/metadata.go`
  - `internal/ownership/cleanup.go`
  - `internal/ownership/ownership_test.go`
  - `docs/roadmap/wave-02/W2-P05-generated-resource-ownership-and-cleanup.md`
- **exact upstream versions/commits used**:
  - Repo HEAD at implementation: `45da008d0a9156ee2d07a50746c94654894e43eb` (branch `platform-runtime-overhaul`)
- **commands run and results**:
  - `go test -race -count=1 ./internal/ownership/...` -> `ok github.com/iMerica/kubeclaw/internal/ownership 1.165s`
  - `go test -count=1 ./internal/controller/...` -> `ok github.com/iMerica/kubeclaw/internal/controller 0.329s`
- **decisions made**:
  - Normalized label values to lowercase RFC 1123 (max 63 chars, `[a-z0-9-]`, trimmed hyphens) in `Labels`, and compared against sanitized values in `IsOwnedBy` while requiring `LabelManagedBy == "kubeclaw"` and non-empty `OwnerName`, `OwnerNamespace`, `OwnerUID`, and `Component`.
  - Defaulted empty `RetentionPolicy` to retain storage (`retainStorage := policy.RetainStorage || retention != intent.RetentionDelete`) to fail safe against accidental data loss.
  - Implemented `ReconcileOrphans` with sorted orphan IDs and idempotent `backend.ErrNotFound` handling, continuing across all orphans and aggregating errors via `errors.Join`.
- **unresolved risks**:
  - Reconciler/backend wiring to `internal/ownership` is deferred to the integration phases.
- **follow-up phase IDs**:
  - Downstream backend/controller integration phases in Wave 3+.

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.
