---
id: "W5-P03"
wave: 5
title: "Model governance policy"
status: "pending"
priority: "high"
dependencies:
  - "W5-P01"
  - "W4-P08"
agent:
  tier: "economical"
  role: "model-policy-agent"
parallel_group: "policy-core"
ownership:
  read:
    - "internal/policy/model/**"
  write:
    - "internal/policy/model/**"
acceptance:
  - "Model policy tests pass."
  - "Bypass test exists."
verification:
  - "go test ./internal/policy/model/..."
deliverables:
  - "internal/policy/model/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P03 Model governance policy

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Model governance policy.

## Tasks

1. Implement allowed providers/models and gateway-required semantics.
2. Detect and block direct provider path when required.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Model policy tests pass.
- [ ] Bypass test exists.

## Verification

```bash
go test ./internal/policy/model/...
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
