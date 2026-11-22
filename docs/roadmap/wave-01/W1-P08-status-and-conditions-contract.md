---
id: "W1-P08"
wave: 1
title: "Status and conditions contract"
status: "complete"
priority: "high"
dependencies:
  - "W1-P01"
  - "W1-P02"
agent:
  tier: "economical"
  role: "status-schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/status/**"
  write:
    - "api/v1alpha1/status_types.go"
    - "internal/status/**"
acceptance:
  - "Conditions are deterministic and actionable."
  - "Backend object names are not required in normal status."
verification:
  - "go test ./internal/status/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/status_types.go"
  - "internal/status/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P08 Status and conditions contract

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Status and conditions contract.

## Tasks

1. Define Ready, PolicyEnforced, IsolationEnforced, StorageReady and backend capability conditions.
2. Define concise user-facing status plus advanced infrastructure details.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Conditions are deterministic and actionable.
- [x] Backend object names are not required in normal status.

## Verification

```bash
go test ./internal/status/...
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

### Handoff Notes

- **Changed files**:
  - `api/v1alpha1/status_types.go`
  - `internal/status/conditions.go`
  - `internal/status/conditions_test.go`
  - `docs/roadmap/wave-01/W1-P08-status-and-conditions-contract.md`
- **Upstream versions/commits used**:
  - Grounded on `3a6e417106b83ae4861f093bfdab6f9acd1203b7` (`k8s.io/apimachinery v0.35.3`).
- **Commands run and results**:
  - `go test -count=1 ./internal/status/... ./api/v1alpha1/...` — passed (`ok github.com/iMerica/kubeclaw/internal/status`, `ok github.com/iMerica/kubeclaw/api/v1alpha1`).
  - `make generate` was intentionally not run (coordinator runs `make generate` after).
- **Decisions made**:
  - Defined `OpenClawPhase` (`Pending`, `Provisioning`, `Ready`, `Degraded`, `Failed`, `Suspended`), `DurabilityTier` (`ExternalStorage`, `SyncCheckpoint`, `Ephemeral`), `StatusDiagnostics`, and expanded `OpenClawStatus` with `Phase`, `Target`, `DurabilityTier`, `Endpoint`, `Conditions`, and `Diagnostics` without backend-specific terms.
  - Implemented deterministic `SetCondition` (preserving `LastTransitionTime` on unchanged status and sorting by `Type`), `EvaluateCredentialsCondition` (C-03: `CredentialsMediated=False` with `UnsafeEnvCredentialsActive` when `expose: env`), `RecordCapabilityError`, `ComputeReadyCondition`, `ComputePhase`, and `Summary`.
  - `CredentialsMediated=False` with `UnsafeEnvCredentialsActive` does not block `Ready=True` when all blocking conditions are satisfied, but transitions `ComputePhase` to `Degraded`.
- **Unresolved risks**:
  - `zz_generated.deepcopy.go` and `config/crd/**` need `make generate` by coordinator to pick up `OpenClawStatus.Diagnostics` deep copy and CRD schema fields.
- **Follow-up phase IDs**:
  - Wave 2+ controller/runtime reconciliation phases consuming `internal/status`.
