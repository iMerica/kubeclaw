---
id: "W4-P05"
wave: 4
title: "Production browser backend"
status: "pending"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P08"
agent:
  tier: "reasoning"
  role: "browser-runtime-agent"
parallel_group: "prod-tools"
ownership:
  read:
    - "internal/backend/kubernetes/browser/**"
  write:
    - "internal/backend/kubernetes/browser/**"
acceptance:
  - "Browser workflow passes under selected sandbox."
  - "No production `--no-sandbox` dependency is accepted without explicit security ADR."
verification:
  - "go test ./internal/backend/kubernetes/browser/..."
deliverables:
  - "internal/backend/kubernetes/browser/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P05 Production browser backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production browser backend.

## Tasks

1. Implement approved browser isolation design.
2. Apply gVisor or equivalent isolation where required.
3. Restrict CDP/IPC/network exposure to the minimum.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Browser workflow passes under selected sandbox.
- [ ] No production `--no-sandbox` dependency is accepted without explicit security ADR.

## Verification

```bash
go test ./internal/backend/kubernetes/browser/...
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
