---
id: "W0-P12"
wave: 0
title: "Architecture decision gate"
status: "pending"
priority: "critical"
dependencies:
  - "W0-P02"
  - "W0-P03"
  - "W0-P04"
  - "W0-P05"
  - "W0-P06"
  - "W0-P07"
  - "W0-P08"
  - "W0-P09"
  - "W0-P10"
  - "W0-P11"
agent:
  tier: "reasoning"
  role: "principal-architecture-agent"
parallel_group: "architecture-gate"
ownership:
  read:
    - "docs/roadmap/DECISIONS.md"
    - "docs/roadmap/COMPATIBILITY.md"
    - "docs/roadmap/OVERVIEW.md"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/DECISIONS.md"
    - "docs/roadmap/COMPATIBILITY.md"
    - "docs/roadmap/evidence/W0-P12-architecture-gate.md"
acceptance:
  - "Every candidate component has an explicit decision."
  - "Compatibility matrix contains exact tested versions."
  - "Fallbacks exist for rejected or risky components."
  - "Security reviewer signs off or records blocking findings."
verification:
  - "git diff --check"
  - "go test ./..."
deliverables:
  - "docs/roadmap/DECISIONS.md"
  - "docs/roadmap/COMPATIBILITY.md"
  - "docs/roadmap/evidence/W0-P12-architecture-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P12 Architecture decision gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Architecture decision gate.

## Tasks

1. Consume every Wave 0 evidence report.
2. Select runtime, orchestration, sandbox, egress, credentials, model gateway, persistence and browser architecture.
3. Record exact tested versions/commits/digests.
4. Update OVERVIEW only where evidence changes an assumption.
5. Commission an independent security review before completion.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Every candidate component has an explicit decision.
- [ ] Compatibility matrix contains exact tested versions.
- [ ] Fallbacks exist for rejected or risky components.
- [ ] Security reviewer signs off or records blocking findings.

## Verification

```bash
git diff --check
```
```bash
go test ./...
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
