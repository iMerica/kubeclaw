---
id: "W3-P05"
wave: 3
title: "Local OpenClaw launcher and tools"
status: "pending"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W3-P02"
  - "W3-P03"
  - "W3-P04"
  - "W2-P06"
agent:
  tier: "economical"
  role: "local-openclaw-agent"
parallel_group: "local-integration"
ownership:
  read:
    - "internal/backend/docker/openclaw/**"
    - "internal/backend/docker/tools/**"
  write:
    - "internal/backend/docker/openclaw/**"
    - "internal/backend/docker/tools/**"
acceptance:
  - "Representative OpenClaw workflow succeeds."
  - "Tool enablement matches intent."
  - "No public config needs Docker-specific fields."
verification:
  - "go test ./internal/backend/docker/..."
deliverables:
  - "internal/backend/docker/openclaw/**"
  - "internal/backend/docker/tools/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P05 Local OpenClaw launcher and tools

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local OpenClaw launcher and tools.

## Tasks

1. Launch OpenClaw with rendered config.
2. Wire shell, git and browser according to approved isolation design.
3. Return structured health/status.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Representative OpenClaw workflow succeeds.
- [ ] Tool enablement matches intent.
- [ ] No public config needs Docker-specific fields.

## Verification

```bash
go test ./internal/backend/docker/...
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
