# Abstraction Boundary

KubeClaw's primary architectural rule is simple: **the public contract describes user intent, never backend plumbing.**

## Contract vs. Backend

| Layer | Owns | Examples |
|---|---|---|
| **Public contract** (`api/v1alpha1`, `cmd/kubeclaw`) | Portable intent, policy semantics, CLI workflows, status conditions | `spec.runtime.target`, `spec.network.default: deny`, `spec.network.allow`, `spec.credentials.*.expose`, `kubeclaw dev`, `kubeclaw deploy` |
| **Policy & capability core** (`internal/policy`, `internal/backend`) | Normalization, validation, capability checks, structured errors (`BackendError`, `ErrCapabilityUnsupported`) | `internal/policy/capability`, `internal/policy/credential`, `internal/policy/model`, `internal/backend/interfaces.go` |
| **Backend adapters** (`internal/backend/docker`, `internal/backend/kubernetes`) | Translating normalized intent into runtime-specific objects and APIs | `sbx` CLI/socket calls, Agent Substrate `WorkerPool`/`ActorTemplate`/`Actor`/`EgressPolicy`, Kubernetes `NetworkPolicy`, Agentgateway configs |

Normal users never author `WorkerPool`, `ActorTemplate`, `RuntimeClass`, `EgressPolicy`, or `sbx` proxy flags.

## Backend Interfaces

`internal/backend/interfaces.go` defines six backend component boundaries:

1. `runtime` — workload lifecycle (start, status, suspend/resume where supported, logs, teardown).
2. `network` — default-deny egress compilation and enforcement.
3. `credentials` — host- or cluster-side credential mediation so raw secrets stay out of the agent.
4. `model-gateway` — model provider routing and direct-egress blocking.
5. `storage` — durable state and workspace persistence.
6. `telemetry` — OpenTelemetry (`OTLP`) emission.

All adapters return structured `BackendError` values classified into a fixed taxonomy (`NotFound`, `BackendUnavailable`, `CapabilityUnsupported`, `PolicyViolation`, `Conflict`, `Transient`).

## Fail-Closed Capability Negotiation

Backends differ in what they can enforce. KubeClaw never silently drops or weakens a requested control to make a backend succeed.

- If a manifest requests a capability the target backend does not support (for example, CIDR egress rules, or explicit deny rules on Kubernetes per ADR-013), KubeClaw returns `ErrCapabilityUnsupported` (wrapping `intent.ErrCapability`, CLI exit code `2`) with a remediation hint.
- Model gateway enforcement fails closed on every backend (ADR-021): because the local backend has no model gateway, direct provider calls locally require an explicit, audited unsafe direct-egress escape hatch rather than a silent exemption.

## Advanced Escape Hatches

Escape hatches exist for cases where an operator deliberately opts into backend-specific or reduced-safety behavior:

- They are always explicit, never enabled by default.
- Unsafe hatches (such as local direct provider egress without a model gateway) emit structured audit events via `internal/policy/audit.go`.
- Escape hatches do not alter the portable `OpenClaw` schema for normal users.

## Backend Replacement Criterion

An upstream runtime or gateway can be replaced behind its adapter without breaking KubeClaw's contract if and only if:

1. **Zero manifest rewrites:** Existing `kubeclaw.ai/v1alpha1` `OpenClaw` manifests work unchanged.
2. **Conformance parity:** The replacement passes the shared backend conformance and security-negative suites (`test/conformance/`, `test/security/`).
3. **No weakened invariants:** Default-deny egress, fail-closed capability checks, and credential mediation hold without new exceptions.
4. **Pinned supply chain:** All replacement images, binaries, and charts are pinned by digest in `docs/roadmap/COMPATIBILITY.md`.

If swapping a runtime forces users to rewrite their `OpenClaw` manifests, the abstraction boundary has failed.
