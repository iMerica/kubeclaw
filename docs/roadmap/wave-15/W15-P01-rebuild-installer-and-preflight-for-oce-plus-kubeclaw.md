---
id: "W15-P01"
wave: 15
title: "Rebuild installer and preflight for OCE plus KubeClaw"
status: "complete"
priority: "high"
dependencies:
  - "W14-P06"
agent:
  tier: "economical"
  role: "installer-engineer"
parallel_group: "wave-15"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W15-P01-handoff.md"
acceptance:
  - "Fresh local and production installs are reproducible."
  - "Preflight catches unsupported OCE/runtime combinations."
  - "Installer does not offer a vanilla OpenClaw product branch."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W15-P01-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W15-P01 Rebuild installer and preflight for OCE plus KubeClaw

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Install the fused stack as one supported product.

## Tasks

1. Extend existing bootstrap and preflight to install/validate pinned OCE plus KubeClaw dependencies.
2. Keep local Docker Sandbox and production Agent Substrate topology explicit.
3. Verify required cluster/runtime capabilities before mutation.
4. Preserve signed artifacts, SBOM and immutable dependency pins.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Fresh local and production installs are reproducible.
- [x] Preflight catches unsupported OCE/runtime combinations.
- [x] Installer does not offer a vanilla OpenClaw product branch.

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
