---
id: "W9-P08"
wave: 9
title: "Release candidate final definition-of-done gate"
status: "complete"
priority: "critical"
dependencies:
  - "W9-P05"
  - "W9-P06"
  - "W9-P07"
agent:
  tier: "reasoning"
  role: "principal-release-reviewer"
parallel_group: "release-gate"
ownership:
  read:
    - "docs/roadmap/evidence/**"
    - "README.md"
    - "VISION.md"
  write:
    - "docs/roadmap/evidence/W9-P08-final-gate.md"
acceptance:
  - "Every final DoD item has evidence."
  - "No critical known issue is hidden."
  - "Release candidate is reproducible from documented artifacts."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W9-P08-final-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W9-P08 Release candidate final definition-of-done gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Release candidate final definition-of-done gate.

## Tasks

1. Execute the final definition of done from OVERVIEW.md on clean local and production environments.
2. Verify public installer, local dev, production deploy, policy parity, upgrade and uninstall.
3. Require independent architecture and security signoff.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Every final DoD item has evidence.
- [x] No critical known issue is hidden.
- [x] Release candidate is reproducible from documented artifacts.

## Verification

```bash
go test ./...
```
```bash
git diff --check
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

### Handoff (2026-11-29)

- **Repository drift recorded:** `W9-P05` and `W9-P07` were marked `rejected` by user decision (scope creep). Local verification only per user instruction (not pushing yet).
- **Changed files:** `docs/roadmap/evidence/W9-P08-final-gate.md`, `docs/roadmap/wave-09/W9-P08-release-candidate-final-definition-of-done-gate.md`.
- **Commands run and results:**
  - `go test ./...` — PASS (exit 0, all packages pass).
  - `git diff --check` — PASS (exit 0).
- **Decisions made:**
  - Recorded every `OVERVIEW.md` Final DoD item with exact support boundaries (`proven-smoke`, `pending-infra`, `harness-only`, ADR-017/019/020) and zero hidden critical issues.
- **Unresolved risks:** Live GKE cluster validation and live session scale remain `pending-infra`; ADR-019 (`W4-P05`) and ADR-020 token delivery remain tracked in backlog.
- **Follow-up phase IDs:** None (final phase of Wave 9).

### Orchestrator acceptance (2026-11-29)

- Independent release/security review (`b96bb786`): **PASS**.
- Carry-items (already tracked): live GKE conformance & session scale (`pending-infra`), `W4-P05` production browser (ADR-019), SPIFFE token delivery (ADR-020), `SEC-08`–`SEC-11` in `docs/roadmap/evidence/W3-W4-backlog.md`.
- Status set to `complete`. Wave 9 complete.
