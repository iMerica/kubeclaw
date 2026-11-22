---
id: "W4-P08"
wave: 4
title: "Production model gateway backend"
status: "pending"
priority: "high"
dependencies:
  - "W0-P09"
  - "W1-P06"
agent:
  tier: "economical"
  role: "model-gateway-agent"
parallel_group: "prod-gateway"
ownership:
  read:
    - "internal/backend/kubernetes/model/**"
    - "deploy/model-gateway/**"
  write:
    - "internal/backend/kubernetes/model/**"
    - "deploy/model-gateway/**"
acceptance:
  - "Model conformance tests pass."
  - "Direct model endpoint bypass is blocked when governance is enabled."
verification:
  - "go test ./internal/backend/kubernetes/model/..."
deliverables:
  - "internal/backend/kubernetes/model/**"
  - "deploy/model-gateway/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P08 Production model gateway backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production model gateway backend.

## Tasks

1. Implement selected model gateway behind ModelGatewayBackend.
2. Route approved model traffic through gateway.
3. Expose model policy/status without gateway-specific public fields.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Model conformance tests pass.
- [ ] Direct model endpoint bypass is blocked when governance is enabled.

## Verification

```bash
go test ./internal/backend/kubernetes/model/...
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
