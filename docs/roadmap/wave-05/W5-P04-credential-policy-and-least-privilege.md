---
id: "W5-P04"
wave: 5
title: "Credential policy and least privilege"
status: "pending"
priority: "critical"
dependencies:
  - "W5-P01"
  - "W3-P04"
  - "W4-P07"
agent:
  tier: "reasoning"
  role: "credential-policy-agent"
parallel_group: "policy-core"
ownership:
  read:
    - "internal/policy/credential/**"
  write:
    - "internal/policy/credential/**"
acceptance:
  - "Credential authorization is default deny."
  - "Cross-destination credential misuse is tested."
verification:
  - "go test ./internal/policy/credential/..."
deliverables:
  - "internal/policy/credential/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P04 Credential policy and least privilege

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Credential policy and least privilege.

## Tasks

1. Define which credential may be used for which destination/provider.
2. Ensure mediation scope is no broader than egress scope.
3. Reject references that cannot be enforced safely.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Credential authorization is default deny.
- [ ] Cross-destination credential misuse is tested.

## Verification

```bash
go test ./internal/policy/credential/...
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
