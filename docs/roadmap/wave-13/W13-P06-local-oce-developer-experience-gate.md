---
id: "W13-P06"
wave: 13
title: "Local OCE developer experience gate"
status: "complete"
priority: "critical"
dependencies:
  - "W13-P01"
  - "W13-P04"
  - "W13-P05"
agent:
  tier: "reasoning"
  role: "principal-dx-reviewer"
parallel_group: "wave-13"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W13-P06-handoff.md"
acceptance:
  - "Local workflow is repeatable and documented."
  - "Docker Sandbox remains the local execution target."
  - "OCE does not force a second user-facing product mode."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W13-P06-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W13-P06 Local OCE developer experience gate

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Confirm local OCE integration remains useful rather than becoming operational baggage.

## Tasks

1. Test clean install, start, edit/redeploy, stop, reset and uninstall workflows.
2. Measure startup path and record bottlenecks without setting arbitrary vanity targets.
3. Verify errors name the failing layer and actionable remediation.
4. Reject additional local infrastructure with no conformance or security value.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Local workflow is repeatable and documented.
- [x] Docker Sandbox remains the local execution target.
- [x] OCE does not force a second user-facing product mode.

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
