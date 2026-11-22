---
id: "W7-P08"
wave: 7
title: "Fresh-cluster curl-to-bash acceptance gate"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P02"
  - "W7-P03"
  - "W7-P04"
  - "W7-P05"
  - "W7-P06"
  - "W7-P07"
agent:
  tier: "reasoning"
  role: "acceptance-agent"
parallel_group: "installer-gate"
ownership:
  read:
    - "test/e2e/install/**"
    - "docs/roadmap/evidence/**"
  write:
    - "test/e2e/install/**"
    - "docs/roadmap/evidence/W7-P08-install-gate.md"
acceptance:
  - "Public installer reaches working OpenClaw."
  - "Security prerequisites fail closed."
  - "Upgrade and uninstall tests pass."
verification:
  - "go test ./test/e2e/install/..."
deliverables:
  - "test/e2e/install/**"
  - "docs/roadmap/evidence/W7-P08-install-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P08 Fresh-cluster curl-to-bash acceptance gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Fresh-cluster curl-to-bash acceptance gate.

## Tasks

1. Start from supported fresh cluster.
2. Run public curl-to-bash bootstrap.
3. Install production stack, deploy OpenClaw and run smoke/security checks.
4. Test upgrade and uninstall.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Public installer reaches working OpenClaw.
- [ ] Security prerequisites fail closed.
- [ ] Upgrade and uninstall tests pass.

## Verification

```bash
go test ./test/e2e/install/...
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
