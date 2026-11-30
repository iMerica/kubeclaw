---
id: "W11-P04"
wave: 11
title: "Integrate OCE credential and secret contracts"
status: "complete"
priority: "high"
dependencies:
  - "W11-P02"
  - "W10-P03"
agent:
  tier: "reasoning"
  role: "security-engineer"
parallel_group: "wave-11"
ownership:
  read:
    - "docs/roadmap/**"
    - "docs/adr/**"
    - "**/*.go"
    - "**/*.yaml"
    - "**/*.yml"
  write:
    - "docs/roadmap/evidence/W11-P04-handoff.md"
acceptance:
  - "Credential paths are documented end to end."
  - "Revocation removes access without requiring workload recreation where supported."
  - "Negative tests prove no raw secret leakage through logs, args or snapshots."
verification:
  - "go test ./..."
  - "git diff --check"
deliverables:
  - "docs/roadmap/evidence/W11-P04-handoff.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Preserve completed waves 0-9 and existing local ADRs unless an accepted migration ADR explicitly supersedes them."
notes:
  - "Treat waves 0-9 as implemented baseline. Reconcile with the actual branch before editing."
  - "OCE is the universal supported control plane. Do not add a user-facing OCE versus vanilla OpenClaw mode."
  - "Retain Docker Sandbox for local development and Agent Substrate for production unless an accepted ADR proves a replacement."
---

# W11-P04 Integrate OCE credential and secret contracts

## Required first step

Read `docs/roadmap/OCE-FUSION.md`, `docs/roadmap/OVERVIEW.md`, `docs/roadmap/AGENTS.md`, this phase and every dependency handoff.

Inspect the actual implementation and ADRs before editing. The local branch is authoritative for implementation details; this roadmap defines outcomes and ownership, not reconstructed filenames.

## Objective

Connect OCE credential intent to KubeClaw mediation without leaking durable provider secrets into agents.

## Tasks

1. Map OCE secret/credential contracts to existing KubeClaw credential backend semantics.
2. Prefer short-lived or mediated delivery and preserve least privilege.
3. Prevent credentials from entering process args, logs, snapshots or durable agent workspaces unless explicitly required.
4. Define refresh, revocation and failure semantics.

## Guardrails

- Do not reopen completed waves 0-9 unless this phase requires a targeted interface change.
- Do not recreate OCE IAM, namespaces, authorization, agent revision or enterprise admin semantics when the pinned OCE contract already owns them.
- Do not weaken KubeClaw runtime policy, credential mediation, isolation or fail-closed behavior to simplify integration.
- Do not introduce a second source of truth for desired state or lifecycle.
- Prefer supported OCE extension points, then small upstreamable patches, then a narrow maintained patch set. Forking OCE is last resort.

## Acceptance checklist

- [x] Credential paths are documented end to end.
- [x] Revocation removes access without requiring workload recreation where supported.
- [x] Negative tests prove no raw secret leakage through logs, args or snapshots.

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
