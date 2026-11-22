---
id: "W2-P01"
wave: 2
title: "Controller and package scaffolding"
status: "pending"
priority: "critical"
dependencies:
  - "W1-P10"
agent:
  tier: "economical"
  role: "controller-scaffold-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "cmd/controller/**"
    - "internal/controller/**"
    - "config/rbac/**"
    - "config/manager/**"
  write:
    - "cmd/controller/**"
    - "internal/controller/**"
    - "config/rbac/**"
    - "config/manager/**"
acceptance:
  - "Controller starts and watches OpenClaw resources."
  - "No backend-specific resource is hard-coded in reconciliation core."
verification:
  - "go test ./internal/controller/..."
  - "go test ./cmd/controller/..."
deliverables:
  - "cmd/controller/**"
  - "internal/controller/**"
  - "config/rbac/**"
  - "config/manager/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P01 Controller and package scaffolding

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Controller and package scaffolding.

## Tasks

1. Create controller process scaffolding and reconciliation skeleton.
2. Keep backend implementations out of controller package.
3. Generate least-privilege RBAC from actual needs.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Controller starts and watches OpenClaw resources.
- [ ] No backend-specific resource is hard-coded in reconciliation core.

## Verification

```bash
go test ./internal/controller/...
```
```bash
go test ./cmd/controller/...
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
