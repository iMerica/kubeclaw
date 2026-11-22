---
id: "W4-P02"
wave: 4
title: "Agent Substrate RuntimeBackend"
status: "pending"
priority: "critical"
dependencies:
  - "W4-P01"
  - "W2-P02"
agent:
  tier: "reasoning"
  role: "substrate-backend-agent"
parallel_group: "prod-runtime"
ownership:
  read:
    - "internal/backend/kubernetes/substrate/**"
  write:
    - "internal/backend/kubernetes/substrate/**"
acceptance:
  - "Runtime conformance tests pass."
  - "No Agent Substrate type appears in public API package."
verification:
  - "go test ./internal/backend/kubernetes/substrate/..."
deliverables:
  - "internal/backend/kubernetes/substrate/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P02 Agent Substrate RuntimeBackend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Agent Substrate RuntimeBackend.

## Tasks

1. Implement runtime lifecycle from KubeClaw intent to Agent Substrate resources.
2. Hide Actor/ActorTemplate/WorkerPool topology.
3. Map status back to KubeClaw conditions.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Runtime conformance tests pass.
- [ ] No Agent Substrate type appears in public API package.

## Verification

```bash
go test ./internal/backend/kubernetes/substrate/...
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
