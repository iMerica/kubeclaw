---
id: "W12-P01"
wave: 12
title: "Choose the OCE production integration seam"
status: "complete"
priority: "high"
dependencies:
  - "W11-P06"
agent:
  tier: "reasoning"
  role: "principal-runtime-architect"
parallel_group: "wave-12"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W12-P01-handoff.md"
acceptance:
  - "One production seam is selected by ADR."
  - "The seam preserves OCE lifecycle ownership and KubeClaw runtime security ownership."
  - "No unsupported driver combination is hidden behind configuration."
verification:
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W12-P01-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W12-P01 Choose the OCE production integration seam

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Select the narrowest supported OCE extension seam for Agent Substrate production execution.

## Tasks

1. Evaluate OCE ComputeDriver, SandboxDriver and supported composition rules at the pinned revision.
2. Determine whether Agent Substrate belongs behind a custom ComputeDriver, a supported compute implementation, an adapter or a minimal upstream OCE change.
3. Avoid stacking redundant sandbox/control layers just because they exist.
4. Record maintenance cost for any patch or fork.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] One production seam is selected by ADR.
- [x] The seam preserves OCE lifecycle ownership and KubeClaw runtime security ownership.
- [x] No unsupported driver combination is hidden behind configuration.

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
