---
id: "W1-P04"
wave: 1
title: "Portable network policy schema"
status: "complete"
priority: "critical"
dependencies:
  - "W1-P01"
  - "W0-P11"
agent:
  tier: "reasoning"
  role: "policy-schema-agent"
parallel_group: "api-schema"
ownership:
  read:
    - "api/v1alpha1/**"
    - "internal/policy/schema/**"
    - "config/crd/**"
  write:
    - "api/v1alpha1/network_types.go"
    - "internal/policy/schema/**"
    - "config/crd/**"
acceptance:
  - "Portable schema maps to both backend prototypes."
  - "Unsupported semantics are rejected, not ignored."
verification:
  - "go test ./internal/policy/..."
  - "make generate"
deliverables:
  - "api/v1alpha1/network_types.go"
  - "internal/policy/schema/**"
  - "config/crd/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W1-P04 Portable network policy schema

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Portable network policy schema.

## Tasks

1. Define default deny, host patterns, ports, protocols and optional HTTP constraints.
2. Model only semantics proven portable by Wave 0 in the default contract.
3. Define explicit advanced/backend-specific extension mechanism separately.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Portable schema maps to both backend prototypes.
- [x] Unsupported semantics are rejected, not ignored.

## Verification

```bash
go test ./internal/policy/...
```
```bash
make generate
```

## Handoff

- **Changed files**:
  - `api/v1alpha1/network_types.go`
  - `internal/policy/schema/errors.go`
  - `internal/policy/schema/network.go`
  - `internal/policy/schema/network_test.go`
  - `docs/roadmap/wave-01/W1-P04-portable-network-policy-schema.md`
- **Exact upstream versions/commits used**:
  - Go `1.26.1` (`go.mod`), `k8s.io/apimachinery v0.35.3`
  - Grounded against `W0-P11` (`sbx v0.54.0` + Agent Substrate `v1.0.1` parity intersection) and `W0-P12` (`ADR-004`, `ADR-008`, `ADR-013`, Security Condition `C-01`, Gate `NT-12`)
- **Commands run and results**:
  - `go test -v -count=1 ./internal/policy/...`: PASS (`ok github.com/iMerica/kubeclaw/internal/policy/schema`)
  - `go test -count=1 ./api/v1alpha1/...`: PASS (`ok github.com/iMerica/kubeclaw/api/v1alpha1`)
  - `go vet ./internal/policy/... ./api/v1alpha1/...`: PASS (exit `0`)
  - Note: `make generate` intentionally deferred to coordinator after parallel Wave 1 slices land (per parallel ownership boundaries; `config/crd/**` and `api/v1alpha1/zz_generated.deepcopy.go` untouched).
- **Decisions made**:
  - Modeled `NetworkSpec` (`Default` locked to `"deny"`, `Allow`, and capability-gated `Extensions *NetworkExtensions` with `Deny`, `HTTPConstraints`, `CIDRs`, `AllowWebSocketOnHTTP`) with zero backend-specific terms in types, tags, or comments.
  - Separated typed `ErrValidation` (`*ValidationError`) for schema/C-01 invariant violations from `ErrCapability` (`*CapabilityError`) for non-portable `Extensions` rejected fail-closed on `kubernetes` and `portable` (or empty) targets.
  - Enforced `C-01` strictly in `ValidateAndNormalize`: rejects bare `"*"`, TLD-only wildcards (`*.com`), `**.domain`, IP/CIDR literals in `allow[].host`, embedded `:port`, URLs, leading/trailing dots, uppercase/invalid RFC 1123 labels, all-numeric top-level labels, `udp`, raw `tcp`, `tls` without explicit port, and any non-`"deny"` default.
  - Exported `HostCoveredByHTTPAllow(host string, rules []NormalizedAllowRule) bool` enforcing `http`/`https`-only matching (excluding `tls`, apex domains for `*.domain`, and nested multi-label subdomains) for `W1-P05` and `W1-P06` cross-checks.
- **Unresolved risks**:
  - Coordinator must run `make generate` after parallel Wave 1 schema slices complete to regenerate `api/v1alpha1/zz_generated.deepcopy.go` and `config/crd/bases/kubeclaw.ai_openclaws.yaml` for the new `NetworkExtensions` / `NetworkDenyRule` / `NetworkHTTPConstraint` types.
- **Follow-up phase IDs**:
  - `W1-P02`, `W1-P05`, `W1-P06`, `W1-P10`, `W2-P04`, `W3-P03`, `W4-P06`
