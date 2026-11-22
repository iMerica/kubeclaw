---
id: "W1-P07"
wave: 1
title: "Persistence and tools schema"
status: "complete"
priority: "high"
dependencies:
  - "W1-P01"
  - "W0-P07"
  - "W0-P08"
agent:
  tier: "economical"
  role: "schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/storage/**"
    - "internal/tools/**"
    - "config/crd/**"
  write:
    - "api/v1alpha1/storage_types.go"
    - "api/v1alpha1/tool_types.go"
    - "internal/storage/**"
    - "internal/tools/**"
acceptance:
  - "Schema reflects user outcomes, not infrastructure knobs."
  - "Persistence guarantees match Wave 0 evidence."
verification:
  - "go test ./..."
  - "make generate"
deliverables:
  - "api/v1alpha1/storage_types.go"
  - "api/v1alpha1/tool_types.go"
  - "internal/storage/**"
  - "internal/tools/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P07 Persistence and tools schema

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Persistence and tools schema.

## Tasks

1. Define durable state/workspace semantics.
2. Define browser, shell and git tool intent.
3. Avoid exposing PVC, volume, CDP or sandbox-specific details.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Schema reflects user outcomes, not infrastructure knobs.
- [x] Persistence guarantees match Wave 0 evidence.

## Verification

```bash
go test ./...
```
```bash
make generate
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

### Handoff Report (`W1-P07`)

- **Changed files**:
  - `api/v1alpha1/storage_types.go` (added `RetentionPolicy` enum `retain;delete` defaulting to `retain`, and refined `PersistenceSpec` with `Enabled *bool`, `Size string` defaulting to `"20Gi"`, and `Retention RetentionPolicy`, with zero backend terms)
  - `api/v1alpha1/tool_types.go` (refined `ToolsSpec` with `Shell *bool`, `Browser *bool`, `Git *bool` defaulting to `true`, with zero backend terms)
  - `internal/storage/persistence.go` (`NormalizePersistence`, `resource.ParseQuantity` `> 0` validation, retention validation, and `DefaultPersistenceContract()` encoding the ADR-011 4-tier persistence model and invariants)
  - `internal/storage/persistence_test.go` (unit tests for defaults, explicit values, invalid size/retention rejection, and 4-tier contract invariants)
  - `internal/tools/tools.go` (`NormalizeTools`, `DefaultBrowserIsolationPolicy()`, and `ValidateBrowserIsolationPolicy()` enforcing ADR-012 separate sandbox, zero workspace/state/credential/no-sandbox invariants)
  - `internal/tools/tools_test.go` (unit tests for defaults, disabled tools, and fail-closed browser isolation policy validation)
  - `docs/roadmap/wave-01/W1-P07-persistence-and-tools-schema.md` (checked acceptance criteria, appended handoff, set `status: review`)
- **Exact upstream versions/commits used**:
  - Base repo commit: `93f4fc1`
  - `k8s.io/apimachinery v0.35.3` (`k8s.io/apimachinery/pkg/api/resource`)
- **Commands run and results**:
  - `go test -count=1 ./internal/storage/... ./internal/tools/... ./api/v1alpha1/...`: exit `0` (all 3 packages passed)
  - `rg -in "pvc|persistentvolume|storageclass|durabledir|csidriverconfig|snapshotfidelity|virtiofs|cdp|chromium|no-sandbox|seccomp|docker|gvisor" api/v1alpha1/storage_types.go api/v1alpha1/tool_types.go`: exit `1` (`CLEAN`)
- **Decisions made**:
  - Kept `api/v1alpha1/zz_generated.deepcopy.go` and `config/crd/**` untouched per coordinator ownership split (`make generate` runs centrally after parallel slices).
  - Represented the ADR-011 4-tier persistence contract and ADR-012 browser isolation invariants as typed Go contracts/validators in `internal/storage` and `internal/tools` so downstream Wave 2–4 compilers and controllers can consume them directly without leaking backend terms into `api/v1alpha1`.
- **Unresolved risks**:
  - `make generate` must be run by the coordinator to update `config/crd/bases/kubeclaw.ai_openclaws.yaml` with `persistence.retention` and `persistence.size` default schema metadata.
- **Follow-up phase IDs**:
  - `W2-P01`, `W2-P02`, `W3-P04`, `W4-P04`
