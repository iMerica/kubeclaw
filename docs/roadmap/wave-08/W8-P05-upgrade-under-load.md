---
id: "W8-P05"
wave: 8
title: "Upgrade under load"
status: "complete"
priority: "high"
dependencies:
  - "W7-P06"
  - "W8-P02"
agent:
  tier: "reasoning"
  role: "upgrade-test-agent"
parallel_group: "resilience"
ownership:
  read:
    - "test/upgrade/**"
  write:
    - "test/upgrade/load/**"
acceptance:
  - "No silent data loss."
  - "Policy does not fail open during rollout."
verification:
  - "go test ./test/upgrade/..."
deliverables:
  - "test/upgrade/load/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W8-P05 Upgrade under load

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Upgrade under load.

## Tasks

1. Upgrade KubeClaw and selected dependencies with active and suspended sessions.
2. Verify state and policy continuity.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] No silent data loss.
- [x] Policy does not fail open during rollout.

## Verification

```bash
go test ./test/upgrade/...
```

## Handoff

Before requesting review, append:

- changed files
- exact upstream versions/commits used
- commands run and results
- decisions made
- unresolved risks
- follow-up phase IDs

Set front matter `status: review`. The orchestrator, not the implementation subagent, marks the phase `complete`.

### Handoff (2026-11-28)

- **Repository drift recorded**:
  - `test/upgrade/` did not exist yet; W7-P06 upgrade orchestrator lives in `internal/upgrade` (not `internal/install/upgrade`).
- **Changed files**:
  - `test/upgrade/load/upgrade_load_test.go`
  - `docs/roadmap/wave-08/W8-P05-upgrade-under-load.md`
- **Exact upstream versions/commits used**:
  - Loads pinned `deploy/dependencies/compatibility-manifest.yaml` (OpenClaw `2026.6.10` -> `2026.6.11` test target).
- **Commands run and results**:
  - `git diff --check` -> PASS
  - `go test -race -count=1 -v ./test/upgrade/...` -> PASS (`TestUpgradeUnderLoad_StateAndPolicyContinuity`: upgraded=1, policyProbes=28, failOpen=0; `TestUpgradeUnderLoad_RollbackPreservesStateAndPolicy`: policyProbes=32, failOpen=0; 1.338s)
- **Decisions made**:
  - Wired directly to the real `internal/upgrade.Orchestrator` and `deploy/dependencies/compatibility-manifest.yaml` loader.
  - Verified both successful upgrade and mid-rollout failure rollback under concurrent policy probes and active/suspended session state.
- **Unresolved risks**:
  - Live cluster upgrade under load against a real Agent Substrate + gVisor reference cluster is tracked for `W8-P08`.
- **Follow-up phase IDs**: `W8-P06`, `W8-P08`.

### Orchestrator acceptance (2026-11-28)

- **Independent review**: PASS (0 blockers).
- **Carry-items** (logged in `docs/roadmap/evidence/W3-W4-backlog.md`): execute live cluster upgrade-under-load when reference cluster is provisioned (`W8-P08`).
- **Status**: `complete`.
