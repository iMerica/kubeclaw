---
id: "W1-P05"
wave: 1
title: "Credential intent schema"
status: "complete"
priority: "critical"
dependencies:
  - "W1-P01"
  - "W0-P03"
  - "W0-P10"
agent:
  tier: "reasoning"
  role: "credential-schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/credentials/**"
    - "config/crd/**"
  write:
    - "api/v1alpha1/credential_types.go"
    - "internal/credentials/**"
    - "config/crd/**"
acceptance:
  - "Schema never requires literal secret values."
  - "Mediated credential path is first-class."
  - "Unsafe fallback is explicit and opt-in if retained."
verification:
  - "go test ./internal/credentials/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/credential_types.go"
  - "internal/credentials/**"
  - "config/crd/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P05 Credential intent schema

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Credential intent schema.

## Tasks

1. Define credential sources and exposure modes.
2. Prefer mediated/gateway modes over environment injection.
3. Represent references, not secret values, in durable KubeClaw resources.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Schema never requires literal secret values.
- [x] Mediated credential path is first-class.
- [x] Unsafe fallback is explicit and opt-in if retained.

## Verification

```bash
go test ./internal/credentials/...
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

### Handoff Record (2026-11-22)

- **Changed files**:
  - `api/v1alpha1/credential_types.go`: Refined `CredentialSpec` (`Source`, `Expose`, `Env`, `Hosts`, `Inject`, `UnsafeAllowEnv`), typed `CredentialExposeMode` (`mediated` default, `gateway`, `env`), `CredentialSource` (`SecretRef`, `Provider` enum `default;env;vault;aws;gcp;1password`), `SecretKeyRef`, and `CredentialInjection` (`Location` enum `header`, `Header`, `Prefix`). Zero inline plaintext secret fields and zero backend-specific terms.
  - `internal/credentials/validate.go`: Implemented `ValidateCredentials`, `NormalizedCredential`, `NormalizedInjection`, `HasUnsafeEnv`, and typed `ErrValidation` (`*ValidationError`) vs `ErrCapability` (`*CapabilityError`). Enforces C-01 (strict regexes for credential names, secret names/keys without `..`, POSIX env var names, RFC 7230 HTTP header names, printable-ASCII header prefixes), ADR-009/ADR-013 (header-only injection rejecting `query`/`body` with `ErrCapability`; mediated host coverage strictly against `http`/`https` rules in `spec.network.allow`, never `tls`, never bare `*`, never implicit egress widening), and C-03 (`expose: env` fails closed without `unsafeAllowEnv: true`, fails closed under `isolation: strict`, and sets `IncompatibleWithMemorySnapshot = true`).
  - `internal/credentials/validate_test.go`: Unit tests covering empty input, mediated normalization/deduplication/sorting, gateway mode and all providers, C-03 unsafe env opt-in & strict rejection & snapshot incompatibility flag, ADR-009/ADR-013 `ErrCapability` rejections (`query`/`body`, unallowed host, `tls`-only host, wildcard apex/nested/narrowing, bare `*`), C-01 RFC 7230 headers/prefixes and strict identifiers, and a static no-backend-terms check on `api/v1alpha1/credential_types.go`.
  - `docs/roadmap/wave-01/W1-P05-credential-intent-schema.md`: Updated status to `review`, checked acceptance items, and recorded handoff.
- **Exact upstream versions/commits used**:
  - Grounded on baseline commit `3a6e417106b83ae4861f093bfdab6f9acd1203b7` and Wave 0 decisions (`ADR-009`, `ADR-013`, `W0-P11` §6.2, `W0-P12` Security Conditions `C-01` & `C-03`). No new Go module dependencies added.
- **Commands run and results**:
  - `go test -v -count=1 ./internal/credentials/... ./api/v1alpha1/...` — PASS (`ok github.com/iMerica/kubeclaw/internal/credentials`, `ok github.com/iMerica/kubeclaw/api/v1alpha1`).
  - `go test -count=1 ./internal/credentials/...` — PASS (`0.144s`).
  - `git diff --check api/v1alpha1/credential_types.go internal/credentials/` — PASS (exit 0).
  - `make generate` intentionally NOT run here per coordinator parallel-slice ownership rules (`config/crd/**` and `zz_generated.deepcopy.go` will be regenerated by coordinator once all parallel Wave 1 API slices complete).
- **Decisions made**:
  - Used named string type `CredentialExposeMode` with constants `CredentialExposeMediated`, `CredentialExposeGateway`, `CredentialExposeEnv` (compatible with untyped string literals in `api/v1alpha1/openclaw_test.go`).
  - Rejected duplicate sandbox `env` variable names across credentials to prevent silent placeholder/secret collisions.
  - Treated bare `*` allow rules in `spec.network.allow` as non-covering for mediated credential hosts (defense-in-depth for C-01 even before `W1-P04` network validation runs).
  - Returned `ErrCapability` for non-header injection locations (`query`/`body`) and for mediated hosts uncovered by `http`/`https` rules (including `tls`-only coverage), matching ADR-009, ADR-013, and `W0-P11` §3.
- **Unresolved risks**:
  - Coordinator must run `make generate` after parallel slices merge so `zz_generated.deepcopy.go` deep-copies `CredentialSpec.Hosts`/`CredentialSpec.Inject` and `config/crd/bases/kubeclaw.ai_openclaws.yaml` reflects the new fields.
  - `W1-P08` and `W2-P04` must wire `HasUnsafeEnv` / `IncompatibleWithMemorySnapshot` into `CredentialsMediated=False` status reporting and memory-snapshot rejection (C-03).
- **Follow-up phase IDs**: `W1-P02`, `W1-P08`, `W1-P10`, `W2-P04`, `W3-P04`, `W4-P07`.
