---
id: "W11-P05"
wave: 11
title: "Unify status, conditions and audit surfaces"
status: "complete"
priority: "high"
dependencies:
  - "W11-P03"
  - "W11-P04"
agent:
  tier: "economical"
  role: "observability-engineer"
parallel_group: "wave-11"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W11-P05-handoff.md"
acceptance:
  - "A user can trace one deployment from KubeClaw intent through OCE revision to runtime instance."
  - "Conflicting status is detected rather than silently merged."
  - "Audit events retain tenant and actor provenance."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W11-P05-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W11-P05 Unify status, conditions and audit surfaces

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Expose one coherent KubeClaw status while preserving OCE as owner of OCE state.

## Tasks

1. Map OCE status and revision conditions into the existing KubeClaw status model.
2. Correlate OCE audit identity with KubeClaw runtime and policy events.
3. Add stable resource correlation IDs across control plane, runtime, policy and telemetry.
4. Avoid copying sensitive OCE audit payloads into untrusted runtime logs.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] A user can trace one deployment from KubeClaw intent through OCE revision to runtime instance.
- [x] Conflicting status is detected rather than silently merged.
- [x] Audit events retain tenant and actor provenance.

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
