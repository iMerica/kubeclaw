---
id: "W1-P01"
wave: 1
title: "OpenClaw CRD and API conventions"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P12"
agent:
  tier: "reasoning"
  role: "api-architecture-agent"
parallel_group: "api-foundation"
ownership:
  read:
    - "api/**"
    - "config/crd/**"
    - "docs/roadmap/evidence/**"
  write:
    - "api/v1alpha1/**"
    - "config/crd/**"
    - "docs/roadmap/evidence/W1-P01-api.md"
acceptance:
  - "CRD expresses an OpenClaw workload without backend terms."
  - "Versioning/deprecation policy is documented."
  - "Schema generation is deterministic."
verification:
  - "go test ./..."
  - "make generate"
deliverables:
  - "api/v1alpha1/**"
  - "config/crd/**"
  - "docs/roadmap/evidence/W1-P01-api.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P01 OpenClaw CRD and API conventions

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

OpenClaw CRD and API conventions.

## Tasks

1. Define the top-level OpenClaw resource, naming, versioning and compatibility policy.
2. Keep backend implementation concepts out of the schema.
3. Define defaulting versus explicit user intent rules.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] CRD expresses an OpenClaw workload without backend terms.
- [x] Versioning/deprecation policy is documented.
- [x] Schema generation is deterministic.

## Verification

```bash
go test ./...
```
```bash
make generate
```

## Handoff

- **Changed files**:
  - `api/v1alpha1/doc.go`, `groupversion_info.go`, `openclaw_types.go`, `runtime_types.go`, `network_types.go`, `credential_types.go`, `model_types.go`, `storage_types.go`, `tool_types.go`, `status_types.go`
  - `api/v1alpha1/cmd/crdgen/main.go` (deterministic pure-Go DeepCopy + CRD generator)
  - `api/v1alpha1/zz_generated.deepcopy.go`
  - `api/v1alpha1/openclaw_test.go`
  - `config/crd/bases/kubeclaw.ai_openclaws.yaml`
  - `docs/roadmap/evidence/W1-P01-api.md`
  - `Makefile` (added `generate` target invoking `go generate ./api/...`)
- **Upstream versions**: Go `1.26.1`, `k8s.io/apimachinery v0.35.3`, `gopkg.in/yaml.v3 v3.0.1`
- **Commands run & results**:
  - `make generate` (twice + `diff -u`): exit `0`, zero diff (deterministic)
  - `go test -count=1 ./...`: exit `0` (`api/v1alpha1`, `cmd/kubeclaw`, `hack/spikes/policy-parity` all PASS)
- **Decisions**: Pure-Go AST/marker `crdgen` avoids external `controller-gen` downloads while preserving `+kubebuilder:*` marker compatibility; pointer types (`*bool`, `*int32`) preserve omitted vs explicit user intent for `W1-P02`.
- **Unresolved risks**: None.
- **Follow-up phases**: `W1-P02`, `W1-P03`..`W1-P08`.
