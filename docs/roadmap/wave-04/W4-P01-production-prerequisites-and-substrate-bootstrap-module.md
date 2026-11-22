---
id: "W4-P01"
wave: 4
title: "Production prerequisites and substrate bootstrap module"
status: "pending"
priority: "critical"
dependencies:
  - "W2-P08"
  - "W0-P12"
agent:
  tier: "economical"
  role: "k8s-platform-agent"
parallel_group: "prod-bootstrap"
ownership:
  read:
    - "internal/backend/kubernetes/bootstrap/**"
    - "deploy/dependencies/**"
  write:
    - "internal/backend/kubernetes/bootstrap/**"
    - "deploy/dependencies/**"
acceptance:
  - "Bootstrap is deterministic and version-pinned."
  - "Missing security prerequisite fails closed."
verification:
  - "go test ./internal/backend/kubernetes/bootstrap/..."
deliverables:
  - "internal/backend/kubernetes/bootstrap/**"
  - "deploy/dependencies/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P01 Production prerequisites and substrate bootstrap module

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production prerequisites and substrate bootstrap module.

## Tasks

1. Encode exact approved dependency versions from COMPATIBILITY.md.
2. Detect/install Agent Substrate and required cluster prerequisites.
3. Do not silently install privileged components without preflight/consent.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Bootstrap is deterministic and version-pinned.
- [ ] Missing security prerequisite fails closed.

## Verification

```bash
go test ./internal/backend/kubernetes/bootstrap/...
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
