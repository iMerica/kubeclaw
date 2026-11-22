---
id: "W2-P04"
wave: 2
title: "Capability negotiation and fail-closed validation"
status: "pending"
priority: "critical"
dependencies:
  - "W2-P02"
  - "W2-P03"
agent:
  tier: "reasoning"
  role: "capability-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/capability/**"
    - "internal/compiler/**"
  write:
    - "internal/capability/**"
acceptance:
  - "No unsupported policy is silently approximated."
  - "Errors identify requested versus available capability."
verification:
  - "go test ./internal/capability/..."
deliverables:
  - "internal/capability/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P04 Capability negotiation and fail-closed validation

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Capability negotiation and fail-closed validation.

## Tasks

1. Query backend capabilities before apply.
2. Reject unsupported portable policy, isolation or credential modes.
3. Produce user-facing remediation messages.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] No unsupported policy is silently approximated.
- [ ] Errors identify requested versus available capability.

## Verification

```bash
go test ./internal/capability/...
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
