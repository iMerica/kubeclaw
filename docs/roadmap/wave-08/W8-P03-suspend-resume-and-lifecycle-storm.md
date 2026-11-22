---
id: "W8-P03"
wave: 8
title: "Suspend/resume and lifecycle storm"
status: "pending"
priority: "high"
dependencies:
  - "W8-P01"
agent:
  tier: "economical"
  role: "stress-test-agent"
parallel_group: "scale"
ownership:
  read:
    - "test/stress/**"
  write:
    - "test/stress/suspend_resume/**"
acceptance:
  - "No state bleed between sessions."
  - "No unbounded resource leak under test duration."
verification:
  - "go test ./test/stress/..."
deliverables:
  - "test/stress/suspend_resume/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P03 Suspend/resume and lifecycle storm

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Suspend/resume and lifecycle storm.

## Tasks

1. Rapidly create, idle, resume and delete sessions.
2. Check state correctness and resource cleanup.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] No state bleed between sessions.
- [ ] No unbounded resource leak under test duration.

## Verification

```bash
go test ./test/stress/...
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
