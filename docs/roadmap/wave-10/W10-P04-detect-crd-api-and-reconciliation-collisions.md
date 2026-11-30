---
id: "W10-P04"
wave: 10
title: "Detect CRD, API and reconciliation collisions"
status: "complete"
priority: "critical"
dependencies:
  - "W10-P01"
  - "W10-P03"
agent:
  tier: "reasoning"
  role: "api-compatibility-reviewer"
parallel_group: "wave-10"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W10-P04-handoff.md"
acceptance:
  - "Every collision has a disposition."
  - "No two controllers own the same desired-state transition."
  - "Potential public API changes require an ADR before implementation."
verification:
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W10-P04-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W10-P04 Detect CRD, API and reconciliation collisions

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Find where the implemented KubeClaw API overlaps OCE resources or lifecycle semantics.

## Tasks

1. Enumerate actual local GVKs, CLI objects and normalized IR types.
2. Compare them with OCE Agent, Namespace, revision and driver contracts.
3. For each collision choose: retain as KubeClaw runtime intent, translate into OCE native state, deprecate, or remove.
4. Document migration and backward-compatibility expectations without adding unnecessary shims.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Every collision has a disposition.
- [x] No two controllers own the same desired-state transition.
- [x] Potential public API changes require an ADR before implementation.

## Verification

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
