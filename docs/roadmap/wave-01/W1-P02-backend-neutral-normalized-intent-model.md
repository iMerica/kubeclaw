---
id: "W1-P02"
wave: 1
title: "Backend-neutral normalized intent model"
status: "pending"
priority: "critical"
dependencies:
  - "W1-P01"
agent:
  tier: "reasoning"
  role: "domain-model-agent"
parallel_group: "api-foundation"
ownership:
  read:
    - "internal/intent/**"
  write:
    - "internal/intent/**"
acceptance:
  - "Backend packages consume intent types rather than CRD structs directly."
  - "Intent model contains no Docker or Substrate objects."
verification:
  - "go test ./internal/intent/..."
deliverables:
  - "internal/intent/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P02 Backend-neutral normalized intent model

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Backend-neutral normalized intent model.

## Tasks

1. Define internal normalized intent types separate from Kubernetes API structs.
2. Normalize defaults before backend compilation.
3. Preserve explicit versus defaulted values where policy decisions need that distinction.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Backend packages consume intent types rather than CRD structs directly.
- [ ] Intent model contains no Docker or Substrate objects.

## Verification

```bash
go test ./internal/intent/...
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
