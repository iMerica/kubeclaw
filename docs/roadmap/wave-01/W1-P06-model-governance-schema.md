---
id: "W1-P06"
wave: 1
title: "Model governance schema"
status: "complete"
priority: "high"
dependencies:
  - "W1-P01"
  - "W0-P09"
agent:
  tier: "economical"
  role: "schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/model/**"
    - "config/crd/**"
  write:
    - "api/v1alpha1/model_types.go"
    - "internal/model/**"
    - "config/crd/**"
acceptance:
  - "Public schema is gateway-neutral."
  - "Direct provider bypass policy is representable."
verification:
  - "go test ./internal/model/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/model_types.go"
  - "internal/model/**"
  - "config/crd/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P06 Model governance schema

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Model governance schema.

## Tasks

1. Define providers, allowed models, fallback intent, budgets/limits only where selected gateway supports them.
2. Keep gateway CRD details internal.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Public schema is gateway-neutral.
- [x] Direct provider bypass policy is representable.

## Verification

```bash
go test ./internal/model/...
```
```bash
make generate
```

## Handoff

- **Changed files**:
  - `api/v1alpha1/model_types.go`: Added `ModelProvider` enum (`anthropic`, `openai`, `gemini`, `vertex`, `custom`), `ModelSpec` (`Provider`, `Model`, `AllowedModels`, `Fallbacks`, `Limits`, `Gateway`, `BaseURL`), `ModelFallback`, `ModelLimits`, and `ModelGatewayPolicy` (`Required` defaulting to `true`, `UnsafeAllowDirectEgress`). Zero gateway-specific terms.
  - `internal/model/model.go`: Implemented `ValidateModel` and `NormalizedModel` enforcing positive RPM/TPM limits, `https://` `BaseURL` for `custom`, primary `Model` membership in non-empty `AllowedModels`, and Security Condition `C-02` direct-provider egress bypass rejection across primary and fallback providers unless `Gateway.UnsafeAllowDirectEgress == true`.
  - `internal/model/model_test.go`: Added unit tests covering valid configurations, validation errors, `C-02` bypass rejections (exact and wildcard rules across all 5 providers + `expose: gateway` credential binding), `UnsafeAllowDirectEgress` escape hatch, and gateway-neutrality assertions.
  - `docs/roadmap/wave-01/W1-P06-model-governance-schema.md`: Updated acceptance checklist, `status: review`, and handoff notes.
- **Exact upstream versions/commits used**:
  - Repository baseline: `3a6e417106b83ae4861f093bfdab6f9acd1203b7` (`W0-P09` / `ADR-010` / `ADR-014`).
  - No new Go module dependencies added.
- **Commands run and results**:
  - `go test -v -count=1 ./internal/model/...` -> PASS (all 5 test functions and subtests passed).
  - `go test -count=1 ./api/v1alpha1/...` -> PASS.
  - Note: `make generate` was intentionally skipped per coordinator parallel-slice ownership rules (`coordinator` runs `make generate` after parallel schema slices finish).
- **Decisions made**:
  - `C-02` checks both the primary provider and any configured fallback providers against `network.Allow` rules whenever `gateway.Required` is true (default) or any credential uses `expose: gateway`.
  - `BaseURL` is rejected when `provider != custom` (and no `custom` fallback is configured) to prevent ambiguous upstream overrides.
  - `internal/model` reads `CredentialSpec.Expose` via `string(cred.Expose)` to stay decoupled from parallel `W1-P05` type refinements.
- **Unresolved risks**:
  - `config/crd/bases/kubeclaw.ai_openclaws.yaml` and `api/v1alpha1/zz_generated.deepcopy.go` still require `make generate` by the coordinator once all parallel `W1-P03..W1-P07` schema slices land.
- **Follow-up phase IDs**:
  - `W1-P02` (intent normalization integration), `W1-P10` (public abstraction leak review), `W2-P02` (`ModelGatewayBackend` interface), `W2-P04` (policy compiler C-02 enforcement), `W4-P08` (production model gateway adapter).
