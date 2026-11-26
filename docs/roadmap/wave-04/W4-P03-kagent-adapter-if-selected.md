---
id: "W4-P03"
wave: 4
title: "kagent adapter if selected"
status: "complete"
priority: "high"
dependencies:
  - "W4-P02"
  - "W0-P12"
agent:
  tier: "economical"
  role: "kagent-adapter-agent"
parallel_group: "prod-runtime"
ownership:
  read:
    - "internal/backend/kubernetes/kagent/**"
    - "internal/a2a/**"
  write:
    - "internal/backend/kubernetes/kagent/**"
    - "internal/a2a/**"
acceptance:
  - "Selected ADR outcome is implemented exactly."
  - "No kagent dependency exists if rejected."
verification:
  - "go test ./internal/backend/kubernetes/kagent/... ./internal/a2a/..."
deliverables:
  - "internal/backend/kubernetes/kagent/**"
  - "internal/a2a/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P03 kagent adapter if selected

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

kagent adapter if selected.

## Tasks

1. If ADR selects kagent, implement the minimum BYO/A2A adapter and harness generation.
2. If ADR rejects kagent, create a rejection marker/report and do not add dependency.
3. Keep A2A translation internal.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Selected ADR outcome is implemented exactly (ADR-007: `kagent` **REJECTED**; phase closed as N/A / skipped).
- [x] No kagent dependency exists if rejected (verified: zero `kagent` imports/packages in `go.mod`, `internal/backend/kubernetes/kagent/`, or `internal/a2a/`).

## Verification

```bash
go test ./internal/backend/kubernetes/kagent/... ./internal/a2a/...
```

## Handoff

- **Disposition**: Closed / N/A (`skipped`) per `ADR-007` (`docs/roadmap/DECISIONS.md`) and `W0-P12` (`docs/roadmap/evidence/W0-P12-architecture-gate.md`).
- **Decision**: `kagent v1.0.1` was **REJECTED** in Wave 0 (`W0-P06` / `ADR-007`). The KubeClaw controller compiles `kubeclaw.ai/v1alpha1` directly to Agent Substrate (`ate.dev/v1` + `ateapi/v1`) in `W4-P02` without `kagent` CRDs, controller, PostgreSQL, or A2A shim.
- **Changed files**: `docs/roadmap/wave-04/W4-P03-kagent-adapter-if-selected.md` only. No `internal/backend/kubernetes/kagent/**` or `internal/a2a/**` packages or `kagent` dependencies added.
- **Follow-up phase IDs**: `W4-P02`, `W4-P10`.
