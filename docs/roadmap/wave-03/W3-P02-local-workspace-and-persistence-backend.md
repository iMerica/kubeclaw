---
id: "W3-P02"
wave: 3
title: "Local workspace and persistence backend"
status: "pending"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W0-P07"
agent:
  tier: "economical"
  role: "docker-storage-agent"
parallel_group: "local-runtime"
ownership:
  read:
    - "internal/backend/docker/storage/**"
  write:
    - "internal/backend/docker/storage/**"
acceptance:
  - "Storage conformance tests pass."
  - "Host workspace scope is minimal and explicit."
verification:
  - "go test ./internal/backend/docker/storage/..."
deliverables:
  - "internal/backend/docker/storage/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P02 Local workspace and persistence backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local workspace and persistence backend.

## Tasks

1. Map workspace and durable state intent to supported Docker Sandbox persistence behavior.
2. Protect host paths from accidental over-mounting.
3. Document deletion semantics.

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
- [ ] Host workspace scope is minimal and explicit.

## Verification

```bash
go test ./internal/backend/docker/storage/...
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
