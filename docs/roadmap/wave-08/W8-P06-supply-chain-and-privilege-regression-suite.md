---
id: "W8-P06"
wave: 8
title: "Supply-chain and privilege regression suite"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P05"
  - "W8-P01"
agent:
  tier: "economical"
  role: "security-ci-agent"
parallel_group: "security-regression"
ownership:
  read:
    - "test/security/supplychain/**"
    - "test/security/rbac/**"
    - ".github/workflows/**"
  write:
    - "test/security/supplychain/**"
    - "test/security/rbac/**"
acceptance:
  - "No required image uses mutable tag without digest."
  - "RBAC regression tests pass."
verification:
  - "go test ./test/security/..."
deliverables:
  - "test/security/supplychain/**"
  - "test/security/rbac/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P06 Supply-chain and privilege regression suite

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Supply-chain and privilege regression suite.

## Tasks

1. Verify artifact signatures/checksums.
2. Scan images/manifests.
3. Test least-privilege RBAC assumptions.
4. Detect unpinned images/dependencies.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] No required image uses mutable tag without digest.
- [ ] RBAC regression tests pass.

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
