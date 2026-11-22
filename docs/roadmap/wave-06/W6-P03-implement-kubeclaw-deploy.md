---
id: "W6-P03"
wave: 6
title: "Implement kubeclaw deploy"
status: "pending"
priority: "critical"
dependencies:
  - "W6-P01"
  - "W4-P10"
agent:
  tier: "economical"
  role: "cli-agent"
parallel_group: "ux-prod"
ownership:
  read:
    - "cmd/kubeclaw/deploy.go"
    - "internal/cli/deploy/**"
  write:
    - "cmd/kubeclaw/deploy.go"
    - "internal/cli/deploy/**"
acceptance:
  - "Production deploy uses same config model as dev."
  - "Unsupported capability blocks before mutation where possible."
verification:
  - "go test ./internal/cli/deploy/..."
deliverables:
  - "cmd/kubeclaw/deploy.go"
  - "internal/cli/deploy/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P03 Implement kubeclaw deploy

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Implement kubeclaw deploy.

## Tasks

1. Validate cluster capabilities, submit/reconcile production intent and wait for readiness.
2. Do not generate user-managed Agent Substrate manifests.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Production deploy uses same config model as dev.
- [ ] Unsupported capability blocks before mutation where possible.

## Verification

```bash
go test ./internal/cli/deploy/...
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
