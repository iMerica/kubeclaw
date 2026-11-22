---
id: "W4-P03"
wave: 4
title: "kagent adapter if selected"
status: "pending"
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

- [ ] Selected ADR outcome is implemented exactly.
- [ ] No kagent dependency exists if rejected.

## Verification

```bash
go test ./internal/backend/kubernetes/kagent/... ./internal/a2a/...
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
