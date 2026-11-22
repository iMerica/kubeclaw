---
id: "W6-P06"
wave: 6
title: "Local-to-production dry-run and diff"
status: "pending"
priority: "critical"
dependencies:
  - "W6-P02"
  - "W6-P03"
agent:
  tier: "reasoning"
  role: "promotion-agent"
parallel_group: "ux-promotion"
ownership:
  read:
    - "internal/promotion/**"
    - "cmd/kubeclaw/deploy.go"
  write:
    - "internal/promotion/**"
acceptance:
  - "Dry-run identifies semantic differences before deployment."
  - "No backend-specific config translation is required from user."
verification:
  - "go test ./internal/promotion/..."
deliverables:
  - "internal/promotion/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P06 Local-to-production dry-run and diff

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local-to-production dry-run and diff.

## Tasks

1. Implement deploy dry-run comparing requested intent and backend capabilities.
2. Show environment mappings such as local volume to production storage without requiring config rewrite.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Dry-run identifies semantic differences before deployment.
- [ ] No backend-specific config translation is required from user.

## Verification

```bash
go test ./internal/promotion/...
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
