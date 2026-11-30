---
id: "W12-P03"
wave: 12
title: "Preserve gVisor and sandbox boundary semantics"
status: "complete"
priority: "high"
dependencies:
  - "W12-P02"
agent:
  tier: "reasoning"
  role: "sandbox-security-engineer"
parallel_group: "wave-12"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W12-P03-handoff.md"
acceptance:
  - "Production agents retain the intended gVisor boundary."
  - "Exactly one layer owns each confinement control."
  - "Security tests fail if production silently falls back to a weaker runtime."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W12-P03-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W12-P03 Preserve gVisor and sandbox boundary semantics

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Ensure OCE fusion does not weaken the proven production isolation boundary.

## Tasks

1. Verify the selected Substrate runtime still uses the intended gVisor isolation path.
2. Define which layer owns baseline filesystem, process and network confinement.
3. Do not add OpenShell merely to duplicate an already-proven boundary; use it only if it closes a concrete gap.
4. Test privilege escalation, host filesystem, device and namespace escape assumptions.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Production agents retain the intended gVisor boundary.
- [x] Exactly one layer owns each confinement control.
- [x] Security tests fail if production silently falls back to a weaker runtime.

## Verification

```bash
go test ./...
```
```bash
git diff --check
```

Add phase-specific integration or negative tests discovered during implementation. Record exact commands and results in the handoff.

## Handoff

Before requesting review, append:

- changed files
- exact OCE and upstream versions/commits used
- commands run and results
- ownership or contract decisions made
- unresolved risks
- follow-up phase IDs

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.
