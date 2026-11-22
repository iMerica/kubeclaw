---
id: "W4-P04"
wave: 4
title: "Production storage and snapshot integration"
status: "pending"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P07"
agent:
  tier: "reasoning"
  role: "storage-integration-agent"
parallel_group: "prod-state"
ownership:
  read:
    - "internal/backend/kubernetes/storage/**"
  write:
    - "internal/backend/kubernetes/storage/**"
acceptance:
  - "Storage conformance tests pass."
  - "Restore behavior matches documented guarantees."
verification:
  - "go test ./internal/backend/kubernetes/storage/..."
deliverables:
  - "internal/backend/kubernetes/storage/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P04 Production storage and snapshot integration

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production storage and snapshot integration.

## Tasks

1. Implement authoritative durable state separately from runtime activation snapshots.
2. Test restore after actor/worker/node loss.
3. Ensure secrets are not accidentally persisted in snapshots.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Storage conformance tests pass.
- [ ] Restore behavior matches documented guarantees.

## Verification

```bash
go test ./internal/backend/kubernetes/storage/...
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
