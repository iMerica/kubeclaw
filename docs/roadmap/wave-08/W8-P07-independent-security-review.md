---
id: "W8-P07"
wave: 8
title: "Independent security review"
status: "complete"
priority: "critical"
dependencies:
  - "W8-P03"
  - "W8-P04"
  - "W8-P05"
  - "W8-P06"
agent:
  tier: "reasoning"
  role: "independent-security-reviewer"
parallel_group: "security-gate"
ownership:
  read:
    - "docs/security/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W8-P07-security-review.md"
acceptance:
  - "Review contains severity-ranked findings."
  - "Critical/high blockers are resolved or explicitly accepted by owner."
verification:
  - "go test ./test/security/..."
deliverables:
  - "docs/roadmap/evidence/W8-P07-security-review.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P07 Independent security review

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Independent security review.

## Tasks

1. Review threat model against implementation and negative tests.
2. Focus on egress bypass, credential theft, browser boundary, snapshot leakage, RBAC and installer trust.
3. Block release on unresolved critical findings.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Review contains severity-ranked findings.
- [x] Critical/high blockers are resolved or explicitly accepted by owner.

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

### Handoff & Orchestrator acceptance (2026-11-28)

- **Changed files**:
  - `docs/roadmap/evidence/W8-P07-security-review.md`
  - `docs/roadmap/wave-08/W8-P07-independent-security-review.md`
- **Commands run and results**:
  - `go test -race -count=1 ./test/security/...` -> PASS (`test/security` 1.496s, `test/security/rbac` 1.190s, `test/security/supplychain` 1.440s)
- **Independent review verdict**: PASS — 0 unresolved Critical/High blockers; 12 severity-ranked findings recorded across all 6 focus areas.
- **Follow-up phase IDs**: `W8-P08`.
- **Status**: `complete`.
