---
id: "W3-P01"
wave: 3
title: "Docker Sandbox RuntimeBackend"
status: "pending"
priority: "critical"
dependencies:
  - "W2-P08"
agent:
  tier: "economical"
  role: "docker-backend-agent"
parallel_group: "local-runtime"
ownership:
  read:
    - "internal/backend/docker/runtime/**"
  write:
    - "internal/backend/docker/runtime/**"
acceptance:
  - "RuntimeBackend conformance lifecycle tests pass."
  - "Delete semantics are explicit."
verification:
  - "go test ./internal/backend/docker/runtime/..."
deliverables:
  - "internal/backend/docker/runtime/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P01 Docker Sandbox RuntimeBackend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker Sandbox RuntimeBackend.

## Tasks

1. Implement create/start/stop/status/delete lifecycle through supported Docker Sandbox interfaces.
2. Map KubeClaw local target to a sandbox without leaking sbx concepts upstream.
3. Handle missing Docker login/runtime cleanly.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] RuntimeBackend conformance lifecycle tests pass.
- [ ] Delete semantics are explicit.

## Verification

```bash
go test ./internal/backend/docker/runtime/...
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
