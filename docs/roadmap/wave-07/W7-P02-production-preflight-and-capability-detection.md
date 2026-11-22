---
id: "W7-P02"
wave: 7
title: "Production preflight and capability detection"
status: "pending"
priority: "critical"
dependencies:
  - "W7-P01"
  - "W4-P10"
agent:
  tier: "reasoning"
  role: "preflight-agent"
parallel_group: "installer"
ownership:
  read:
    - "internal/install/preflight/**"
  write:
    - "internal/install/preflight/**"
acceptance:
  - "Missing required isolation/policy produces hard failure."
  - "Preflight is read-only."
verification:
  - "go test ./internal/install/preflight/..."
deliverables:
  - "internal/install/preflight/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W7-P02 Production preflight and capability detection

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production preflight and capability detection.

## Tasks

1. Detect cluster version, architecture, CNI, gVisor/runtime support, storage, Gateway/API requirements and privileged install needs.
2. Classify remediable versus blocking failures.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Missing required isolation/policy produces hard failure.
- [ ] Preflight is read-only.

## Verification

```bash
go test ./internal/install/preflight/...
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
