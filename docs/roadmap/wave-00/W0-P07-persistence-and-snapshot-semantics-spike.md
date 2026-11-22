---
id: "W0-P07"
wave: 0
title: "Persistence and snapshot semantics spike"
status: "blocked"
priority: "critical"
dependencies:
  - "W0-P02"
  - "W0-P04"
agent:
  tier: "reasoning"
  role: "state-architecture-agent"
parallel_group: "state-spikes"
ownership:
  read:
    - "hack/spikes/persistence/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/persistence/**"
    - "docs/roadmap/evidence/W0-P07-persistence.md"
acceptance:
  - "Authoritative persistence model is written."
  - "Snapshots are not the sole durable source of user state."
  - "Secret leakage into snapshots is tested."
verification:
  - "go test ./..."
deliverables:
  - "hack/spikes/persistence/**"
  - "docs/roadmap/evidence/W0-P07-persistence.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P07 Persistence and snapshot semantics spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Persistence and snapshot semantics spike.

## Tasks

1. Separate durable user/workspace state from runtime snapshots.
2. Test Docker Sandbox persistence semantics.
3. Test Agent Substrate snapshot behavior with OpenClaw state.
4. Test failure and restore after process/node interruption.
5. Define what may be cached in snapshots and what must live in durable storage.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Authoritative persistence model is written.
- [ ] Snapshots are not the sole durable source of user state.
- [ ] Secret leakage into snapshots is tested.

## Verification

```bash
go test ./...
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
