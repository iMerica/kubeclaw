---
id: "W1-P04"
wave: 1
title: "Portable network policy schema"
status: "pending"
priority: "critical"
dependencies:
  - "W1-P01"
  - "W0-P11"
agent:
  tier: "reasoning"
  role: "policy-schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/policy/schema/**"
    - "config/crd/**"
  write:
    - "api/v1alpha1/network_types.go"
    - "internal/policy/schema/**"
    - "config/crd/**"
acceptance:
  - "Portable schema maps to both backend prototypes."
  - "Unsupported semantics are rejected, not ignored."
verification:
  - "go test ./internal/policy/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/network_types.go"
  - "internal/policy/schema/**"
  - "config/crd/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P04 Portable network policy schema

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Portable network policy schema.

## Tasks

1. Define default deny, host patterns, ports, protocols and optional HTTP constraints.
2. Model only semantics proven portable by Wave 0 in the default contract.
3. Define explicit advanced/backend-specific extension mechanism separately.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Portable schema maps to both backend prototypes.
- [ ] Unsupported semantics are rejected, not ignored.

## Verification

```bash
go test ./internal/policy/...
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
