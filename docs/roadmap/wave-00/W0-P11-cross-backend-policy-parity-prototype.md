---
id: "W0-P11"
wave: 0
title: "Cross-backend policy parity prototype"
status: "pending"
priority: "critical"
dependencies:
  - "W0-P03"
  - "W0-P10"
agent:
  tier: "reasoning"
  role: "policy-architecture-agent"
parallel_group: "policy-parity"
ownership:
  read:
    - "hack/spikes/policy-parity/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/policy-parity/**"
    - "docs/roadmap/evidence/W0-P11-policy-parity.md"
acceptance:
  - "One policy produces equivalent intended outcomes in both backends."
  - "Any semantic mismatch is documented."
  - "Portable API recommendations are concrete."
verification:
  - "go test ./..."
deliverables:
  - "hack/spikes/policy-parity/**"
  - "docs/roadmap/evidence/W0-P11-policy-parity.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P11 Cross-backend policy parity prototype

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Cross-backend policy parity prototype.

## Tasks

1. Define a minimal backend-neutral policy document.
2. Compile it manually or with spike code into Docker and production rules.
3. Run the same allow/deny cases against both.
4. Identify the portable semantic intersection and backend-only capabilities.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] One policy produces equivalent intended outcomes in both backends.
- [ ] Any semantic mismatch is documented.
- [ ] Portable API recommendations are concrete.

## Verification

```bash
go test ./...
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
