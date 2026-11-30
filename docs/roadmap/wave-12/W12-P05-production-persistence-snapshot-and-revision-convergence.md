---
id: "W12-P05"
wave: 12
title: "Production persistence, snapshot and revision convergence"
status: "complete"
priority: "high"
dependencies:
  - "W12-P02"
  - "W11-P03"
agent:
  tier: "reasoning"
  role: "stateful-runtime-engineer"
parallel_group: "wave-12"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W12-P05-handoff.md"
acceptance:
  - "Durable state survives runtime replacement according to policy."
  - "Old snapshots cannot resurrect revoked identity or credentials."
  - "Revision rollout and rollback have deterministic state semantics."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W12-P05-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W12-P05 Production persistence, snapshot and revision convergence

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Align OCE revision lifecycle with KubeClaw durable state and activation snapshots.

## Tasks

1. Define durable workspace/application state ownership across OCE and KubeClaw.
2. Map suspend/resume snapshots to OCE revision identity without making them authoritative durable state.
3. Define behavior for revision rollout while an older runtime is suspended.
4. Test restore after node loss, revision replacement and credential rotation.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Durable state survives runtime replacement according to policy.
- [x] Old snapshots cannot resurrect revoked identity or credentials.
- [x] Revision rollout and rollback have deterministic state semantics.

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
