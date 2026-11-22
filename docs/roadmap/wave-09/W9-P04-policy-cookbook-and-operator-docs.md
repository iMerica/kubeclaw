---
id: "W9-P04"
wave: 9
title: "Policy cookbook and operator docs"
status: "pending"
priority: "high"
dependencies:
  - "W5-P07"
  - "W6-P08"
agent:
  tier: "economical"
  role: "technical-writer-agent"
parallel_group: "docs-public"
ownership:
  read:
    - "docs/policy/**"
    - "docs/operators/**"
  write:
    - "docs/policy/README.md"
    - "docs/operators/**"
acceptance:
  - "Examples use only stable KubeClaw concepts."
  - "Advanced backend docs are clearly separated."
verification:
  - "git diff --check"
deliverables:
  - "docs/policy/README.md"
  - "docs/operators/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P04 Policy cookbook and operator docs

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Policy cookbook and operator docs.

## Tasks

1. Document common allow/deny, model governance, credential and troubleshooting workflows.
2. Show the same config in local and production.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Examples use only stable KubeClaw concepts.
- [ ] Advanced backend docs are clearly separated.

## Verification

```bash
git diff --check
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
