---
id: "W2-P03"
wave: 2
title: "Intent compiler"
status: "pending"
priority: "critical"
dependencies:
  - "W2-P02"
agent:
  tier: "reasoning"
  role: "compiler-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/compiler/**"
  write:
    - "internal/compiler/**"
acceptance:
  - "Same input produces stable desired operations."
  - "No cluster or Docker calls occur during pure compilation."
verification:
  - "go test ./internal/compiler/..."
deliverables:
  - "internal/compiler/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P03 Intent compiler

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Intent compiler.

## Tasks

1. Compile normalized OpenClaw intent into backend-neutral desired operations.
2. Keep side effects in backend implementations.
3. Make compilation deterministic and unit-testable.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Same input produces stable desired operations.
- [ ] No cluster or Docker calls occur during pure compilation.

## Verification

```bash
go test ./internal/compiler/...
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
