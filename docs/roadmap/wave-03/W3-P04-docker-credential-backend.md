---
id: "W3-P04"
wave: 3
title: "Docker credential backend"
status: "pending"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W1-P05"
agent:
  tier: "economical"
  role: "docker-credential-agent"
parallel_group: "local-policy"
ownership:
  read:
    - "internal/backend/docker/credential/**"
  write:
    - "internal/backend/docker/credential/**"
acceptance:
  - "Credential conformance tests pass."
  - "Secret scanning of generated sandbox artifacts finds no durable key."
verification:
  - "go test ./internal/backend/docker/credential/..."
deliverables:
  - "internal/backend/docker/credential/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P04 Docker credential backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker credential backend.

## Tasks

1. Map mediated credentials to Docker host-side credential proxy where supported.
2. Ensure real secret values are not written into sandbox config or logs.
3. Implement explicit fallback behavior only if approved.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Credential conformance tests pass.
- [ ] Secret scanning of generated sandbox artifacts finds no durable key.

## Verification

```bash
go test ./internal/backend/docker/credential/...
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
