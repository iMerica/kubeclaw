---
id: "W2-P08"
wave: 2
title: "Shared control-plane integration gate"
status: "pending"
priority: "critical"
dependencies:
  - "W2-P01"
  - "W2-P02"
  - "W2-P03"
  - "W2-P04"
  - "W2-P05"
  - "W2-P06"
  - "W2-P07"
agent:
  tier: "reasoning"
  role: "integration-agent"
parallel_group: "shared-gate"
ownership:
  read:
    - "internal/**"
    - "cmd/controller/**"
    - "test/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W2-P08-shared-core-gate.md"
acceptance:
  - "Shared core passes tests."
  - "No backend dependency leaks into public contract."
  - "Security review finds no blocker."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W2-P08-shared-core-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P08 Shared control-plane integration gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Shared control-plane integration gate.

## Tasks

1. Run unit and integration tests for shared core.
2. Review API freeze compliance.
3. Review RBAC and error handling before backend merges.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Shared core passes tests.
- [ ] No backend dependency leaks into public contract.
- [ ] Security review finds no blocker.

## Verification

```bash
go test ./...
```
```bash
git diff --check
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
