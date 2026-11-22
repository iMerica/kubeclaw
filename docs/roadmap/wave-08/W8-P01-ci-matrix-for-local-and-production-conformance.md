---
id: "W8-P01"
wave: 8
title: "CI matrix for local and production conformance"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P08"
agent:
  tier: "economical"
  role: "ci-agent"
parallel_group: "test-infra"
ownership:
  read:
    - ".github/workflows/**"
    - "test/**"
  write:
    - ".github/workflows/ci.yaml"
    - ".github/workflows/ci-go.yaml"
    - "test/**"
acceptance:
  - "Required PR gates are deterministic."
  - "Expensive tests are scheduled but visible."
verification:
  - "git diff --check"
deliverables:
  - ".github/workflows/ci.yaml"
  - ".github/workflows/ci-go.yaml"
  - "test/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P01 CI matrix for local and production conformance

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

CI matrix for local and production conformance.

## Tasks

1. Run shared conformance on local backend where CI supports it.
2. Run kind/controller tests on every PR.
3. Run scheduled/reference-cluster production E2E separately if cost or privileges require it.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Required PR gates are deterministic.
- [ ] Expensive tests are scheduled but visible.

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
