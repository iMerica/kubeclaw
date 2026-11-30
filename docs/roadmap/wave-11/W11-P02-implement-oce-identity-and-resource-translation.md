---
id: "W11-P02"
wave: 11
title: "Implement OCE identity and resource translation"
status: "complete"
priority: "high"
dependencies:
  - "W11-P01"
  - "W10-P04"
agent:
  tier: "reasoning"
  role: "control-plane-integration-engineer"
parallel_group: "wave-11"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W11-P02-handoff.md"
acceptance:
  - "One OCE resource graph is produced per KubeClaw deployment intent."
  - "Identity propagation is deterministic and authorization-safe."
  - "No KubeClaw controller directly mutates OCE-owned observed state."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W11-P02-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W11-P02 Implement OCE identity and resource translation

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Translate KubeClaw intent into OCE-owned identity and agent resources without duplicating authority.

## Tasks

1. Map KubeClaw user-facing intent to OCE Namespace, Agent and revision concepts selected by the architecture ADR.
2. Preserve stable KubeClaw runtime intent only where OCE has no equivalent semantics.
3. Ensure generated references are deterministic and reversible.
4. Reject spoofed or untrusted tenant identifiers supplied by runtime workloads.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] One OCE resource graph is produced per KubeClaw deployment intent.
- [x] Identity propagation is deterministic and authorization-safe.
- [x] No KubeClaw controller directly mutates OCE-owned observed state.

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
