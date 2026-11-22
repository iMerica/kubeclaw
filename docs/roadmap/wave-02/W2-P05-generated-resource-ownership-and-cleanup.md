---
id: "W2-P05"
wave: 2
title: "Generated resource ownership and cleanup"
status: "pending"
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

- [ ] Generated resources are attributable to one OpenClaw resource.
- [ ] Deletion behavior is tested.

## Verification

```bash
go test ./internal/ownership/...
```
```bash
go test ./internal/controller/...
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
