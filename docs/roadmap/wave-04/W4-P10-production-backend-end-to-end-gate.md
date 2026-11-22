---
id: "W4-P10"
wave: 4
title: "Production backend end-to-end gate"
status: "pending"
priority: "critical"
dependencies:
  - "W4-P03"
  - "W4-P04"
  - "W4-P05"
  - "W4-P06"
  - "W4-P07"
  - "W4-P08"
  - "W4-P09"
agent:
  tier: "reasoning"
  role: "integration-agent"
parallel_group: "prod-gate"
ownership:
  read:
    - "test/e2e/production/**"
    - "docs/roadmap/evidence/**"
  write:
    - "test/e2e/production/**"
    - "docs/roadmap/evidence/W4-P10-production-e2e.md"
acceptance:
  - "Production E2E suite passes."
  - "Required security invariants are proven."
  - "COMPATIBILITY.md is updated."
verification:
  - "go test ./test/e2e/production/..."
deliverables:
  - "test/e2e/production/**"
  - "docs/roadmap/evidence/W4-P10-production-e2e.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P10 Production backend end-to-end gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production backend end-to-end gate.

## Tasks

1. Deploy to the supported reference cluster.
2. Exercise OpenClaw lifecycle, policy, credentials, storage, browser, model gateway and failure recovery.
3. Capture exact component versions and cluster details.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Production E2E suite passes.
- [ ] Required security invariants are proven.
- [ ] COMPATIBILITY.md is updated.

## Verification

```bash
go test ./test/e2e/production/...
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
