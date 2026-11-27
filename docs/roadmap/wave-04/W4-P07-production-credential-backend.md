---
id: "W4-P07"
wave: 4
title: "Production credential backend"
status: "complete"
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

## Revision 2

Addresses Board #78 (`rev-w4-p07`) findings 1-7 in `docs/roadmap/evidence/W3-W4-open-review-findings.md`. All negative tests live in `internal/backend/kubernetes/credential/revision2_test.go`.

### Finding -> fix -> test

| # | Fix | Test |
|---|-----|------|
| 1 (C-03) | `isMemoryOrGoldenSnapshotActive` fails closed: `expose: env` is allowed only when `SnapshotFidelity` is explicitly `SNAPSHOT_FIDELITY_NONE`, memory/golden snapshots are off, and `idleSuspend` is false. `""`, `UNSPECIFIED`, `ROOTFS`, `VOLUMES`, `MEMORY` all reject. `New()` normalizes (trim, upper-case) and rejects unknown fidelity values. Conformance test now passes `SnapshotFidelityNone`. | `TestRev2F1SnapshotFidelityFailsClosedForExposeEnv` (subtests per fidelity, `default_config_rejects_env`, `none_with_golden_rejected`, `unknown_fidelity_rejected_in_New`, `explicit_none_allows_env`) |
| 2 (C-05) | New `mergeForbiddenNamespaces` always unions `DefaultForbiddenNamespaces`, the caller map, and configured namespaces. Used by `ValidateEgressPolicy`, `ValidateNamespacePolicy`, `BuildNamespacePolicyConfigMap` (variadic `protectedNamespaces`; substrate ns always added), and `BuildCredentialProviderRBAC` (new `RBACOptions.ControllerNamespace`). `validateTenantSecretNamespace` also checks the default list. `AuditRBAC` now receives `GatewayNamespace` and `ControllerNamespace`. Removed hardcoded `DefaultGatewayNamespace` in `ValidateNamespacePolicy`. | `TestRev2F2ForbiddenNamespacesAlwaysMerged` (nil and partial maps for every default namespace across all four helpers, custom gateway/substrate/controller, `AuditRBAC_custom_gateway_namespace`, backend custom gateway) |
| 3 (NT-13) | `AuditRBAC` rejects `TypeMeta.Kind` other than `Role`/`RoleBinding`, non-`rbac.authorization.k8s.io/v1` apiVersion, empty or non-RFC 1123 names, `cluster-admin` in Role or RoleBinding names, duplicate `ns/name` Roles and RoleBindings, ServiceAccount subjects with non-empty `apiGroup`, `rbac.authorization.k8s.io/aggregate-to-*` labels, and fails closed on `json.Marshal` errors. `rbacNameForAtespace` uses the unhashed name only when `san == atespace`. | `TestRev2F3AuditRBACBypasses` (one subtest per bypass, `rbac_name_no_collision_for_sanitized_inputs`) |
| 4 | `BuildNamespacePolicyConfigMap` no longer accepts ownership labels; the shared ConfigMap carries only cluster-level management labels (`kubeclaw.ai/managed-by`, `app.kubernetes.io/managed-by`, `app.kubernetes.io/name`, component, target, `credential-provider-managed`). Per-workload RBAC keeps owner labels. | `TestRev2F4SharedNamespacePolicyConfigMapHasNoOwnerLabels` |
| 5 (NT-08) | `ValidateEgressPolicy` rejects: same host with different protocols on overlapping ports; same host+protocol with differing effects; an exact rule that shadows a mediated wildcard with a different protocol or without all of the wildcard's `replaceHeaders`. `compileEgressPolicy` propagates mediated wildcard effects onto covered exact http/https rules on the same port (so header conflicts across overlapping wildcard and exact credentials surface as `ErrConflict`). | `TestRev2F5ProtocolConflictAndWildcardShadowing` (reviewer payloads `*.slack.com https` + `hooks.slack.com tls`, `hooks.slack.com` https+tls, mediated `*.slack.com` shadowed by exact tls, overlapping header conflict, exact https under mediated wildcard keeps mediation at runtime, direct validator cases) |
| 6 | Per-workload mutex serializes `BindCredentials`/`UnbindCredentials`. Bind snapshots live RBAC (new `Client.GetRBAC`) and the live namespace-policy grant before mutating (snapshot read failure aborts with no mutation); on any later failure it restores exactly that state (re-bind narrows back, post-restart keeps live grants) using `context.WithoutCancel`. Rollback errors are joined into the returned error. `UnbindCredentials` with `Force` attempts every step and returns joined revocation errors; the binding record is kept until revocation succeeds. | `TestRev2F6RollbackConcurrencyAndForceUnbind` (`rebind_failure_restores_previous_narrower_rbac`, `post_restart_transient_failure_keeps_live_grants`, `snapshot_read_failure_mutates_nothing`, `concurrent_bind_unbind_same_workload_consistent`, `force_unbind_continues_but_returns_error_*`), existing `TestInitialBindFailureRollsBackPartialGrantsAndRBAC` |
| 7 (C-04) | `validateEnvVar` rejects any name containing `OPENCLAW_GATEWAY_TOKEN` (case-insensitive, applies to mediated and env exposure). `ValidateSnapshotArtifacts` is case-insensitive. | `TestRev2F7GatewayTokenChecksCaseInsensitive` |

### Changed files (Revision 2)

- `internal/backend/kubernetes/credential/{backend,client,compiler,constants,rbac,validate}.go`
- `internal/backend/kubernetes/credential/types.go` (gofmt only)
- `internal/backend/kubernetes/credential/credential_test.go` (conformance backend sets `SnapshotFidelityNone`)
- `internal/backend/kubernetes/credential/revision2_test.go` (new)

### API changes (package-internal consumers only; no importers outside the package)

- `Client` gains `GetRBAC(ctx, workloadKey)`; `FakeClientFaults` gains `GetRBACErr`.
- `ValidateEgressPolicy`, `ValidateNamespacePolicy` take variadic `protectedNamespaces`.
- `BuildNamespacePolicyConfigMap(substrateNS, doc, forbidden, protectedNamespaces...)` (ownership labels parameter removed).
- `RBACOptions.ControllerNamespace` added.

### Verification

- `go vet ./internal/backend/kubernetes/credential/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/credential/...`: PASS
- Mutation check: disabling `validateEgressRuleConflicts` fails 5 F5 subtests.

### Residual risks

- (Superseded in Revision 3: the probabilistic concurrency test was replaced and lock entries are now evicted.)
- The `json.Marshal` fail-closed branch in `AuditRBAC` has no direct test: typed `Role`/`RoleBinding` values cannot be made to fail marshaling.
- Rollback restore of a namespace-policy grant re-validates the whole shared document; if config changed so that the previous grant is now forbidden, restore fails closed and the error is returned (new, valid grant stays).
- Same-host protocol conflicts are now rejected even without credentials; the network backend (W4-P06) should apply the same rule for parity.

## November 26 resumption

The production constructor now requires an explicit client. Bind reads live egress policy before mutating grants. When a write acknowledgment is lost, rollback restores prior policy, namespace grants and RBAC. If the policy cannot be confirmed, the backend invalidates its cached binding, prunes access and attempts policy removal. Independent security re-review passed. The package's portable conformance and race tests passed with `go test -race -count=1 ./internal/backend/kubernetes/credential/...`. Live provider verification remains for W4-P10.

## Revision 3

Addresses the W4-P07 re-review (B1 blocking + non-blocking items). Tests live in `internal/backend/kubernetes/credential/revision3_test.go`.

| Item | Fix | Test |
|------|-----|------|
| B1 (blocking, finding 6 follow-up) | New `CanonicalWorkloadKey(ref)` (trim, `""` namespace -> `default`, same as `network/compiler.go` `canonicalRefParts`). Bind/Unbind/Binding/ActorPlaceholders use it for the workload lock, the RBAC key, and the `bindings` map; `PlaceholderForCredential` hashes it too. Aliases such as `{tenant-a,"w"}`/`{tenant-a,"w "}` and `{"",x}`/`{default,x}` now share one lock, RBAC key, and record. | `TestRev3CanonicalWorkloadKeyAliases` (`aliases_share_canonical_key`, `whitespace_alias_unbind_revokes_everything`, `empty_namespace_alias_of_default`), `TestRev3GatedBindBlocksUnbindIncludingAliases/whitespace_alias` |
| Deterministic concurrency test | Removed the 40-goroutine test. `gatedClient` blocks `UpsertEgressPolicy` on a channel; the test waits until Bind enters, starts Unbind, asserts Unbind stays blocked for 150 ms, opens the gate, and asserts no ghost state. Covers same ref and whitespace alias. | `TestRev3GatedBindBlocksUnbindIncludingAliases` |
| Lock eviction | `workloadLocks` entries are reference-counted (incremented under `b.mu` before waiting) and deleted when the count reaches zero, so an entry is never replaced while a caller holds or waits on it. | `TestRev3GatedBindBlocksUnbindIncludingAliases` asserts `workloadLockCount() == 0` |
| Rollback narrowing | If restoring the previous grant fails, rollback prunes the grant to nil and deletes the RBAC. The RBAC snapshot is re-audited with `AuditRBAC` (backend config namespaces/SA) before being restored; a snapshot that fails audit is deleted instead and the audit error is returned. | `TestRev3RollbackFallsBackToStrictlyNarrower` (`grant_restore_failure_prunes_grant_and_deletes_rbac`, `unaudited_rbac_snapshot_is_deleted_not_restored`) |
| Duplicate host:port | `validateAndNormalizeAllowRules` rejects any duplicate `host:port` in `network.allow` (identical, default-port equivalent, or different protocol) with `intent.ErrValidation`, matching the network backend. | `TestRev3DuplicateHostPortRejected` |

Mutation checks: reverting Unbind to `ref.Key()` fails 3 alias subtests; removing the workload lock fails both gated subtests.

### Note for W4-P10 (not changed here)

Two writers own the same workload EgressPolicy: the credential backend (`Client.UpsertEgressPolicy` with `replaceHeaders`) and the network backend (W4-P06) both upsert an ateapi/v1 EgressPolicy for the same atespace/actor. W4-P10 must make one component the single writer (or merge both inputs) so one backend's upsert never drops the other's rules or credential effects.

### Verification (Revision 3)

- `go build ./internal/backend/kubernetes/credential/...`: PASS
- `go vet ./internal/backend/kubernetes/credential/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/credential/...`: PASS

### Residual risks (Revision 3)

- Rollback fallbacks are best-effort: if the ConfigMap write keeps failing, the prune fails too. The joined error is returned and the forward state stays (a valid, audited grant).
- `PlaceholderForCredential` now hashes the canonical key, so placeholders change for refs with an empty or whitespace namespace or name. Placeholders are non-secret and regenerated on bind.
- The EgressPolicy two-writer issue above is open until W4-P10.

## Revision 4

Addresses the W4-P07 rev3 re-review. Tests are in `internal/backend/kubernetes/credential/revision4_test.go`. Note: `backend.go` also contains EgressPolicy rollback (`prevEgress`, `pruneAccess`) added outside this agent between Revisions 3 and 4. This revision builds on it unchanged.

| Item | Fix | Test |
|------|-----|------|
| B1 (blocking) | New `validateWorkloadRefParts`: the canonical namespace must be an RFC 1123 DNS label and the trimmed name an RFC 1123 DNS subdomain. Enforced in `validateWorkloadIntent` (Bind, ValidateSources) and `UnbindCredentials`; `Binding` and `ActorPlaceholders` return nothing for invalid refs. `CanonicalWorkloadKey` now joins with `\x00` (defense-in-depth). | `TestRev4SlashRefsRejectedAndKeysDistinct` (reviewer payloads `{tenant-a,"b/c"}` and `{"tenant-a/b","c"}`, plus uppercase/underscore refs: Bind with no credentials and Force Unbind both rejected, victim binding/EgressPolicy/RBAC/grant intact) |
| Explicit port 0 | `{Port: 0, PortExplicit: true}` is rejected with `intent.ErrValidation`, matching `network/compiler.go`. | `TestRev4ExplicitZeroPortRejected` |
| restoreRBAC upsert failure | If re-applying the previous RBAC fails, rollback deletes the RBAC (strictly narrower) and returns both errors. | `TestRev4RestoreRBACFallbacks/restore_upsert_failure_deletes_rbac` |
| Snapshot ownership | `auditSnapshotRBAC` requires every Role/RoleBinding to be named `rbacNameForAtespace(plan.atespace)`, live in `plan.tenantSecretNS`, carry the matching `kubeclaw.ai/atespace` label (and RoleBinding roleRef name), then runs `AuditRBAC`. Otherwise it deletes instead of restoring. | `TestRev4RestoreRBACFallbacks/foreign_snapshot_deleted_*` (other atespace, other namespace, missing label), `own_snapshot_restored` |

Mutation check: removing the ref-part validation from Bind and Unbind fails all 4 `TestRev4SlashRefsRejectedAndKeysDistinct` subtests.

### Verification (Revision 4)

- `go build ./internal/backend/kubernetes/credential/...`: PASS
- `go vet ./internal/backend/kubernetes/credential/...`: PASS
- `go test -race -count=1 ./internal/backend/kubernetes/credential/...`: PASS

### Residual risks (Revision 4)

- If `SecretNamespaceForWorkload` changes a workload's tenant secret namespace between binds, the previous RBAC no longer matches the ownership check and is deleted (not restored) on rollback. That leaves less access, not more, so it is fail-closed.
- The EgressPolicy two-writer issue (credential + network backends) remains open for W4-P10.

## Orchestrator acceptance (2026-11-26)

Independent focused re-review of Revision 4 (`10e39e2`): **PASS**. Status set to `complete`.

Carried to W4-P10 (non-blocking):
- Single writer for the per-workload `EgressPolicy` (credential and network backends both upsert it).
- Atespace hash suffix is 40 bits (`shortHash` `sum[:5]`); consider 64+ bits.
- Placeholder values rotate once because of the `\x00` key separator.
- Live namespace-policy reload convergence and the 10s `atenet-egress` cache TTL.
