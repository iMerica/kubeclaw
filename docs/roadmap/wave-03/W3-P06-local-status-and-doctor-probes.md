---
id: "W3-P06"
wave: 3
title: "Local status and doctor probes"
status: "pending"
priority: "high"
dependencies:
  - "W3-P05"
  - "W1-P08"
agent:
  tier: "economical"
  role: "diagnostics-agent"
parallel_group: "local-integration"
ownership:
  read:
    - "internal/doctor/docker/**"
    - "internal/status/**"
  write:
    - "internal/doctor/docker/**"
acceptance:
  - "Normal diagnosis uses KubeClaw terminology."
  - "Advanced mode can expose underlying sandbox identifiers."
verification:
  - "go test ./internal/doctor/docker/..."
deliverables:
  - "internal/doctor/docker/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P06 Local status and doctor probes

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local status and doctor probes.

## Tasks

1. Add local runtime, policy, credential and OpenClaw health checks.
2. Report Docker-specific details only in advanced diagnostics.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Normal diagnosis uses KubeClaw terminology.
- [ ] Advanced mode can expose underlying sandbox identifiers.

## Verification

```bash
go test ./internal/doctor/docker/...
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
