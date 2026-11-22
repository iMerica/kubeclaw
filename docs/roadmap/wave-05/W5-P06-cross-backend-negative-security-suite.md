---
id: "W5-P06"
wave: 5
title: "Cross-backend negative security suite"
status: "pending"
priority: "critical"
dependencies:
  - "W5-P02"
  - "W5-P03"
  - "W5-P04"
  - "W5-P05"
agent:
  tier: "reasoning"
  role: "security-test-agent"
parallel_group: "policy-security"
ownership:
  read:
    - "test/security/**"
  write:
    - "test/security/**"
acceptance:
  - "Every required security invariant has a negative test."
  - "Failures are reproducible and fail closed."
verification:
  - "go test ./test/security/..."
deliverables:
  - "test/security/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P06 Cross-backend negative security suite

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Cross-backend negative security suite.

## Tasks

1. Run the same forbidden-host, raw-IP, DNS, model bypass and credential misuse cases against local and production backends.
2. Add browser-originated egress tests where feasible.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Every required security invariant has a negative test.
- [ ] Failures are reproducible and fail closed.

## Verification

```bash
go test ./test/security/...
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
