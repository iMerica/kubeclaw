---
id: "W1-P03"
wave: 1
title: "Runtime target and isolation schema"
status: "pending"
priority: "high"
dependencies:
  - "W1-P01"
agent:
  tier: "economical"
  role: "schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "config/crd/**"
  write:
    - "api/v1alpha1/runtime_types.go"
    - "config/crd/**"
acceptance:
  - "No `runtimeClassName`, Actor or Docker-specific field is public."
  - "Local and production examples validate."
verification:
  - "go test ./api/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/runtime_types.go"
  - "config/crd/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P03 Runtime target and isolation schema

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Runtime target and isolation schema.

## Tasks

1. Define `runtime.target` semantics for local and kubernetes.
2. Define backend-neutral isolation levels.
3. Specify capability errors for unsupported target/isolation combinations.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] No `runtimeClassName`, Actor or Docker-specific field is public.
- [ ] Local and production examples validate.

## Verification

```bash
go test ./api/...
```
```bash
make generate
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
