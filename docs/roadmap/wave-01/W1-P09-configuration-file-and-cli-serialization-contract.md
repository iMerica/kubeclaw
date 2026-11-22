---
id: "W1-P09"
wave: 1
title: "Configuration file and CLI serialization contract"
status: "complete"
priority: "high"
dependencies:
  - "W1-P03"
  - "W1-P04"
  - "W1-P05"
  - "W1-P06"
  - "W1-P07"
agent:
  tier: "economical"
  role: "serialization-agent"
parallel_group: "api-integration"
ownership:
  read:
    - "internal/configfile/**"
    - "examples/**"
  write:
    - "internal/configfile/**"
    - "examples/openclaw.local.yaml"
    - "examples/openclaw.production.yaml"
acceptance:
  - "Local and production examples differ only where environment placement requires it."
  - "Round-trip tests pass."
verification:
  - "go test ./internal/configfile/..."
deliverables:
  - "internal/configfile/**"
  - "examples/openclaw.local.yaml"
  - "examples/openclaw.production.yaml"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P09 Configuration file and CLI serialization contract

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Configuration file and CLI serialization contract.

## Tasks

1. Define canonical YAML loading, validation and round-trip behavior.
2. Prove one config can switch target without policy rewrite.
3. Add representative invalid fixtures.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Local and production examples differ only where environment placement requires it.
- [x] Round-trip tests pass.

## Verification

```bash
go test ./internal/configfile/...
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

### Handoff Report (`W1-P09`)

- **Changed files**:
  - `internal/configfile/configfile.go`: Implemented `LoadBytes`, `LoadFile`, `Validate`, `Encode`, and `WithTarget` using `gopkg.in/yaml.v3` with `KnownFields(true)`, single-document enforcement, `kubeclaw.ai/v1alpha1` / `OpenClaw` type validation, deterministic 2-space YAML encoding (including full W1-P08 `status` fields: `observedGeneration`, `phase`, `target`, `durabilityTier`, `endpoint`, `conditions`, `diagnostics`), deep-copy target switching, and full validation across `ValidateRuntimeSpec`, `policyschema.ValidateAndNormalize` (defaulting empty target to `local`), `credentials.ValidateCredentials`, `model.ValidateModel`, `storage.NormalizePersistence`, and `tools.NormalizeTools`.
  - `internal/configfile/configfile_test.go`: Added tests verifying canonical examples (load, validate, byte-for-byte round-trip, 1-line `spec.runtime.target` diff, zero backend terms), `WithTarget` promotion without policy rewrite, fail-closed `ErrCapability` when promoting `Extensions` to `kubernetes`, W1-P08 `status` round-trip (`TestStatusFieldsRoundTrip`), and representative invalid fixtures (unknown/legacy Helm keys, wrong `apiVersion`/`kind`, multi-doc YAML, duplicate keys, `network.default: allow`, C-01 bare `*`, C-02 direct `api.anthropic.com` bypass, C-03 `expose: env` without opt-in and under `strict` isolation, uncovered mediated host, invalid persistence/scale).
  - `examples/openclaw.local.yaml`: Canonical `kubeclaw.ai/v1alpha1` `OpenClaw` manifest for `local` target.
  - `examples/openclaw.production.yaml`: Canonical `kubeclaw.ai/v1alpha1` `OpenClaw` manifest for `kubernetes` target (1-line diff in `spec.runtime.target`).
  - `docs/roadmap/wave-01/W1-P09-configuration-file-and-cli-serialization-contract.md`: Checked acceptance criteria, appended handoff, set `status: review`.
- **Exact upstream versions/commits used**:
  - Repo commit: `93f4fc198c9100e82e26489d4aac651831e68470` (drifted forward from roadmap baseline `3a6e417106b83ae4861f093bfdab6f9acd1203b7` with Wave 0 and Wave 1 `W1-P01`, `W1-P03..W1-P07` changes in working tree).
  - `gopkg.in/yaml.v3 v3.0.1` (`go.mod`).
- **Commands run and results**:
  - `go test -v -count=1 ./internal/configfile/... && go vet ./internal/configfile/...`: PASS (`ok github.com/iMerica/kubeclaw/internal/configfile 0.174s`; exit `0`).
  - `diff -u examples/openclaw.local.yaml examples/openclaw.production.yaml`: verified exact 1-line diff (`target: local` vs `target: kubernetes`).
- **Decisions made**:
  - Wrapped `v1alpha1.OpenClaw` in an internal `openClawDocument` YAML envelope inside `internal/configfile` so `apiVersion`, `kind`, `metadata`, and `status` fields (which come from `k8s.io/apimachinery/pkg/apis/meta/v1` and lack `yaml` struct tags) decode strictly with `yaml.v3` `KnownFields(true)` and encode cleanly with 2-space indent without modifying `api/v1alpha1/**`.
  - Preserved unwrapped/wrapped validator errors (`policyschema.ErrCapability`, `policyschema.ErrValidation`, `credentials.ErrValidation`, `credentials.ErrCapability`, `model.ErrDirectEgressBypass`) directly from `Validate` and `WithTarget` so callers can match typed errors with `errors.Is`.
- **Unresolved risks**:
  - None within `internal/configfile/**` or `examples/**`. Future CLI/controller callers (`W2-*`, `W6-*`) should consume `configfile.LoadFile` / `LoadBytes` / `Encode` / `WithTarget`.
- **Follow-up phase IDs**:
  - `W1-P10` (Public abstraction leak review), `W2-*` (CLI/controller wiring), `W6-*` (local-to-production promotion UX).
