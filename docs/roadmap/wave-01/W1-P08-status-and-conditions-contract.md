---
id: "W1-P08"
wave: 1
title: "Status and conditions contract"
status: "pending"
priority: "high"
dependencies:
  - "W1-P01"
  - "W1-P02"
agent:
  tier: "economical"
  role: "status-schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/status/**"
  write:
    - "api/v1alpha1/status_types.go"
    - "internal/status/**"
acceptance:
  - "Conditions are deterministic and actionable."
  - "Backend object names are not required in normal status."
verification:
  - "go test ./internal/status/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/status_types.go"
  - "internal/status/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P08 Status and conditions contract

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Status and conditions contract.

## Tasks

1. Define Ready, PolicyEnforced, IsolationEnforced, StorageReady and backend capability conditions.
2. Define concise user-facing status plus advanced infrastructure details.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Conditions are deterministic and actionable.
- [ ] Backend object names are not required in normal status.

## Verification

```bash
go test ./internal/status/...
```
```bash
make generate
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
