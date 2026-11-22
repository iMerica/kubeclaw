---
id: "W7-P03"
wave: 7
title: "Pinned dependency installer"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P02"
  - "W0-P12"
agent:
  tier: "economical"
  role: "dependency-installer-agent"
parallel_group: "installer"
ownership:
  read:
    - "internal/install/dependencies/**"
    - "deploy/dependencies/**"
    - "docs/roadmap/COMPATIBILITY.md"
  write:
    - "internal/install/dependencies/**"
    - "deploy/dependencies/**"
acceptance:
  - "Repeated install converges safely."
  - "No runtime `latest` resolution exists."
verification:
  - "go test ./internal/install/dependencies/..."
deliverables:
  - "internal/install/dependencies/**"
  - "deploy/dependencies/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P03 Pinned dependency installer

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Pinned dependency installer.

## Tasks

1. Install exact approved component versions from compatibility manifest.
2. Make operations idempotent.
3. Record ownership of installed dependencies.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Repeated install converges safely.
- [ ] No runtime `latest` resolution exists.

## Verification

```bash
go test ./internal/install/dependencies/...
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
