---
id: "W13-P04"
wave: 13
title: "Rework kubeclaw dev around OCE"
status: "complete"
priority: "high"
dependencies:
  - "W13-P02"
  - "W13-P03"
agent:
  tier: "economical"
  role: "cli-engineer"
parallel_group: "wave-13"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W13-P04-handoff.md"
acceptance:
  - "A clean developer machine can start the supported local stack with the documented command path."
  - "Status identifies which layer failed."
  - "Users do not choose between OCE and vanilla OpenClaw."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W13-P04-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W13-P04 Rework kubeclaw dev around OCE

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Make the developer UX feel like one product rather than a nested OCE setup exercise.

## Tasks

1. Hide routine OCE bootstrap behind kubeclaw dev while preserving debuggability.
2. Expose concise status for OCE control plane, revision and Docker Sandbox runtime.
3. Keep advanced escape hatches explicit rather than leaking OCE internals by default.
4. Update doctor to diagnose OCE version, driver and local runtime issues.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] A clean developer machine can start the supported local stack with the documented command path.
- [x] Status identifies which layer failed.
- [x] Users do not choose between OCE and vanilla OpenClaw.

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
