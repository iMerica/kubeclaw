---
id: "W1-P05"
wave: 1
title: "Credential intent schema"
status: "pending"
priority: "critical"
dependencies:
  - "W1-P01"
  - "W0-P03"
  - "W0-P10"
agent:
  tier: "reasoning"
  role: "credential-schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/credentials/**"
    - "config/crd/**"
  write:
    - "api/v1alpha1/credential_types.go"
    - "internal/credentials/**"
    - "config/crd/**"
acceptance:
  - "Schema never requires literal secret values."
  - "Mediated credential path is first-class."
  - "Unsafe fallback is explicit and opt-in if retained."
verification:
  - "go test ./internal/credentials/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/credential_types.go"
  - "internal/credentials/**"
  - "config/crd/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P05 Credential intent schema

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Credential intent schema.

## Tasks

1. Define credential sources and exposure modes.
2. Prefer mediated/gateway modes over environment injection.
3. Represent references, not secret values, in durable KubeClaw resources.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Schema never requires literal secret values.
- [ ] Mediated credential path is first-class.
- [ ] Unsafe fallback is explicit and opt-in if retained.

## Verification

```bash
go test ./internal/credentials/...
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
