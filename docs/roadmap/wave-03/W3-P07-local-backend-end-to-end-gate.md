---
id: "W3-P07"
wave: 3
title: "Local backend end-to-end gate"
status: "pending"
priority: "critical"
dependencies:
  - "W3-P02"
  - "W3-P03"
  - "W3-P04"
  - "W3-P05"
  - "W3-P06"
agent:
  tier: "reasoning"
  role: "integration-agent"
parallel_group: "local-gate"
ownership:
  read:
    - "test/e2e/local/**"
    - "docs/roadmap/evidence/**"
  write:
    - "test/e2e/local/**"
    - "docs/roadmap/evidence/W3-P07-local-e2e.md"
acceptance:
  - "Local E2E suite passes."
  - "Default deny is proven."
  - "Credential mediation is proven."
  - "Known Docker policy limitations are surfaced in capability output."
verification:
  - "go test ./test/e2e/local/..."
deliverables:
  - "test/e2e/local/**"
  - "docs/roadmap/evidence/W3-P07-local-e2e.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P07 Local backend end-to-end gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local backend end-to-end gate.

## Tasks

1. Run fresh local setup through OpenClaw workload.
2. Exercise policy allow/deny, mediated credential, restart, persistence and delete.
3. Run negative direct-IP and forbidden-host tests.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Local E2E suite passes.
- [ ] Default deny is proven.
- [ ] Credential mediation is proven.
- [ ] Known Docker policy limitations are surfaced in capability output.

## Verification

```bash
go test ./test/e2e/local/...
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
