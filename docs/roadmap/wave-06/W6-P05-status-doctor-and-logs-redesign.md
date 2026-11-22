---
id: "W6-P05"
wave: 6
title: "Status, doctor and logs redesign"
status: "pending"
priority: "high"
dependencies:
  - "W6-P01"
  - "W3-P06"
  - "W4-P10"
agent:
  tier: "economical"
  role: "diagnostics-agent"
parallel_group: "ux-diagnostics"
ownership:
  read:
    - "cmd/kubeclaw/status.go"
    - "cmd/kubeclaw/doctor.go"
    - "cmd/kubeclaw/logs.go"
    - "internal/doctor/**"
    - "internal/status/**"
  write:
    - "cmd/kubeclaw/status.go"
    - "cmd/kubeclaw/doctor.go"
    - "cmd/kubeclaw/logs.go"
    - "internal/doctor/**"
acceptance:
  - "Default output contains no required Actor/Worker/RuntimeClass knowledge."
  - "Advanced flag exposes implementation IDs when needed."
verification:
  - "go test ./internal/doctor/... ./cmd/kubeclaw/..."
deliverables:
  - "cmd/kubeclaw/status.go"
  - "cmd/kubeclaw/doctor.go"
  - "cmd/kubeclaw/logs.go"
  - "internal/doctor/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W6-P05 Status, doctor and logs redesign

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Status, doctor and logs redesign.

## Tasks

1. Report KubeClaw-level health by default.
2. Add explicit advanced infrastructure view.
3. Explain policy and capability failures without requiring upstream expertise.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Default output contains no required Actor/Worker/RuntimeClass knowledge.
- [ ] Advanced flag exposes implementation IDs when needed.

## Verification

```bash
go test ./internal/doctor/... ./cmd/kubeclaw/...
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
