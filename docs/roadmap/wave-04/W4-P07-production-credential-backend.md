---
id: "W4-P07"
wave: 4
title: "Production credential backend"
status: "review"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P10"
  - "W1-P05"
agent:
  tier: "reasoning"
  role: "credential-backend-agent"
parallel_group: "prod-policy"
ownership:
  read:
    - "internal/backend/kubernetes/credential/**"
  write:
    - "internal/backend/kubernetes/credential/**"
acceptance:
  - "Credential conformance tests pass."
  - "Injected credential failures fail closed."
  - "Secret-provider RBAC is reviewed."
verification:
  - "go test ./internal/backend/kubernetes/credential/..."
deliverables:
  - "internal/backend/kubernetes/credential/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P07 Production credential backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production credential backend.

## Tasks

1. Use approved Substrate credential provider/gateway mechanism.
2. Keep credentials outside actor environment/filesystem/snapshot where supported.
3. Apply least-privilege secret-provider authorization.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Credential conformance tests pass.
- [x] Injected credential failures fail closed.
- [x] Secret-provider RBAC is reviewed.

## Verification

```bash
go test -race -count=1 ./internal/backend/kubernetes/credential/...
go vet ./internal/backend/kubernetes/credential/...
```

## Handoff

### Changed files

- `internal/backend/kubernetes/credential/constants.go` — Pinned Agent Substrate `v1.0.1` / `k8s-credential-provider` constants (`ate-system`, `kubeclaw-model-gateway`, `kubeclaw-system`, `k8s-credential-provider-namespace-policy`, `ate-secret://k8s.io/default/`), default-forbidden namespaces (`kubeclaw-model-gateway`, `ate-system`, `kubeclaw-system`, `kube-system`, `kube-public`, `kube-node-lease`, `default`), and `Capabilities()` (`SupportsMemorySnapshotWithEnv: false`).
- `internal/backend/kubernetes/credential/types.go` — Internal `ateapi/v1` `EgressPolicy` / `HttpRuleEffects` / `ReplaceHeader` types, `NamespacePolicyDocument` / `NamespacePolicyEntry`, `ActorEnvVar`, `GatewaySecretBinding`, `UnsafeEnvSecretBinding`, `CredentialRBACBundle`, and `CompiledBinding` (all kept strictly behind `backend.CredentialBackend`).
- `internal/backend/kubernetes/credential/validate.go` — Fail-closed validator enforcing C-01 (RFC 7230 headers, forbidden HTTP framing headers, printable ASCII prefix, POSIX env var, RFC 1123 host/secret identifiers, zero bare `*`/`**`/IP/CIDR), C-03 (`expose: env` rejected without `UnsafeAllowEnv`, under `strict`, or with memory/golden snapshots/`idleSuspend`), C-04 (`OPENCLAW_GATEWAY_TOKEN` forbidden in Actor credential bindings), C-05 (hard-fail on `kubeclaw-model-gateway`, `kube-system`, `kube-public`, `kube-node-lease`, `ate-system`, `kubeclaw-system`, `default`, empty, or custom controller/gateway/forbidden namespaces), and ADR-009 (reject `location: query|body`, unallowed hosts, `protocol: tls` mediation, and `expose: gateway` env/hosts/inject).
- `internal/backend/kubernetes/credential/compiler.go` — Deterministic `ateapi/v1` `HttpRuleEffects.replaceHeaders` compiler with NT-08 wildcard narrowing (keeps `*.domain` clean and emits a dedicated exact-host rule carrying `replaceHeaders` when a credential targets a narrow host under an allowed wildcard), `ate-secret://k8s.io/default/<namespace>/<secret>/<key>` URI builder/parser, `k8s-credential-provider-namespace-policy` ConfigMap builder with default-deny `policies: []` and deterministic per-atespace upsert/pruning, non-secret `kc-ph-*` Actor placeholder env generator, and `ValidateActorEnv` / `ValidateSnapshotArtifacts` secret/canary hygiene scanners.
- `internal/backend/kubernetes/credential/rbac.go` — Least-privilege namespaced `rbacv1.Role` + `rbacv1.RoleBinding` manifest generator (`apiGroups: [""]`, `resources: ["secrets"]`, `verbs: ["get"]`, explicit sorted mediated `resourceNames` only, bound strictly to `ServiceAccount ate-system/k8s-credential-provider`) plus static `AuditRBAC` validator rejecting `ClusterRole`/`ClusterRoleBinding`, `cluster-admin`, any wildcard `*`, non-`get` verbs, empty `resourceNames`, forbidden namespaces, gateway secrets, unexpected subjects, and secret canaries.
- `internal/backend/kubernetes/credential/client.go` — Pluggable `Client` interface (never returns secret bytes) and thread-safe in-memory `FakeClient` with fault injection and an `EvaluateOutboundRequest` runtime simulator verifying `atenet-egress` + `k8s-credential-provider` behavior (`rankExact > rankWildcard`, no unsolicited injection, placeholder-only passthrough to non-matching hosts, fail-closed `403 PermissionDenied` / `403 NotFound` / `503 Unavailable` without forwarding).
- `internal/backend/kubernetes/credential/backend.go` — Production `backend.CredentialBackend` (`ValidateSources`, `BindCredentials`, `UnbindCredentials`) with serialized namespace-policy reconciliation, rollback of partial grants/RBAC on initial bind failure, deterministic pruning on re-bind/unbind, idempotent unbind, and secret-free error sanitization.
- `internal/backend/kubernetes/credential/credential_test.go` — Unit, negative security (`C-01`, `C-03`, `C-04`, `C-05`, `NT-08`, `NT-13`), secret-canary hygiene, concurrency (`-race`), rollback, and shared `conformance.RunPortableSuite` tests.
- `docs/roadmap/wave-04/W4-P07-production-credential-backend.md` — Checklist updated, handoff appended, status set to `review`.

### Upstream versions and commits used

- **Agent Substrate**: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`)
- **`k8s-credential-provider`**: `ghcr.io/agent-substrate/substrate/kubernetes-secrets:v1.0.1@sha256:46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5`
- **Model Gateway namespace (ADR-010 / C-05)**: `kubeclaw-model-gateway` (`internal/backend/kubernetes/model.DefaultGatewayNamespace`)

### Commands run and results

- `go vet ./internal/backend/kubernetes/credential/...` — **PASS** (exit 0)
- `go test -race -count=1 -v ./internal/backend/kubernetes/credential/...` — **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/credential 1.666s`, including all `conformance.RunPortableSuite` cases, `TestNT08RuntimeMediationCrossHostLeakAndFailClosed403`, `TestC05ForbiddenNamespacesAndDedicatedTenantRequirement`, `TestRBACGenerationAndAuditValidator`, `TestC03UnsafeEnvMemorySnapshotRejectionAndStatusReporting`, `TestC04ActorEnvAndSnapshotHygieneAudit`, and `TestUnbindIdempotencyMultiTenantPruningAndConcurrentSafety`)

### Decisions made

1. **Namespace-granular `k8s-credential-provider-namespace-policy` + dedicated tenant secret namespaces (C-05)**: Because upstream Agent Substrate's `k8s-credential-provider-namespace-policy` grants `<atespace> -> <k8s-namespace>` at Kubernetes namespace granularity (not per-Secret), the backend hard-fails if any mediated/env `SecretRef` resolves to `default`, `kubeclaw-model-gateway`, `ate-system`, `kubeclaw-system`, `kube-system`, `kube-public`, `kube-node-lease`, or configured controller/gateway/forbidden namespaces. Dedicated per-tenant namespaces are mandatory, and namespaced RBAC `Role` manifests with explicit `resourceNames` enforce per-Secret defense-in-depth.
2. **`expose: gateway` strict isolation (C-05 / ADR-010)**: Gateway credentials are validated strictly against `kubeclaw-model-gateway` and recorded only in `GatewayBindings`; they are never emitted into `EgressPolicy` `replaceHeaders`, `k8s-credential-provider-namespace-policy`, `k8s-credential-provider` RBAC, or Actor env.
3. **NT-08 wildcard narrowing**: When `network.allow` contains a single-label wildcard (e.g. `*.slack.com`) and a mediated credential targets a narrower host (e.g. `hooks.slack.com`), compilation leaves the wildcard rule without `effects` and emits a dedicated exact-host rule carrying `replaceHeaders`, preventing cross-host credential leaks to sibling subdomains (`other.slack.com`).
4. **Zero secret material in control-plane APIs**: `Client.VerifySecretKey` checks existence and non-emptiness without returning secret bytes, and all client/verification errors are sanitized to metadata-only `BackendError`s so third-party errors cannot leak secret values.

### Unresolved risks

- Upstream `k8s-credential-provider` reloads `k8s-credential-provider-namespace-policy` via ConfigMap volume mount/pod restart (observed in `W0-P10`); the production cluster `Client` implementation wired in `W4-P10` must trigger or verify `k8s-credential-provider` policy reload convergence after ConfigMap updates.
- `EgressPolicy` credential rule updates inherit `atenet-egress`'s `10s` `DefaultPolicyCacheTTL` (handled alongside network policy convergence in `W4-P06` / `W4-P10`).

### Follow-up phase IDs

- `W4-P10` (Production backend end-to-end gate: wire live Kubernetes/ateapi `Client` implementation alongside `W4-P02`, `W4-P06`, and `W4-P08`)
- `W5-P04` (Credential policy and least-privilege cross-backend parity)
- `W5-P06` (Cross-backend negative security suite including live cluster `NT-08` and `NT-09` execution)
