---
id: "W7-P06"
wave: 7
title: "Upgrade and rollback orchestration"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P03"
  - "W7-P05"
agent:
  tier: "reasoning"
  role: "upgrade-agent"
parallel_group: "lifecycle"
ownership:
  read:
    - "internal/upgrade/**"
    - "cmd/kubeclaw/upgrade.go"
  write:
    - "internal/upgrade/**"
    - "cmd/kubeclaw/upgrade.go"
acceptance:
  - "Upgrade path is tested from previous release fixture."
  - "Failed upgrade does not silently corrupt state."
verification:
  - "go test ./internal/upgrade/..."
deliverables:
  - "internal/upgrade/**"
  - "cmd/kubeclaw/upgrade.go"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P06 Upgrade and rollback orchestration

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Upgrade and rollback orchestration.

## Tasks

1. Define dependency upgrade ordering and compatibility checks.
2. Protect persistent state.
3. Support rollback to previous compatible release where feasible.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Upgrade path is tested from previous release fixture.
- [ ] Failed upgrade does not silently corrupt state.

## Verification

```bash
go test ./internal/upgrade/...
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
