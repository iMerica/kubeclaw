---
id: "W4-P08"
wave: 4
title: "Production model gateway backend"
status: "complete"
priority: "high"
dependencies:
  - "W0-P09"
  - "W1-P06"
agent:
  tier: "economical"
  role: "model-gateway-agent"
parallel_group: "prod-gateway"
ownership:
  read:
    - "internal/backend/kubernetes/model/**"
    - "deploy/model-gateway/**"
  write:
    - "internal/backend/kubernetes/model/**"
    - "deploy/model-gateway/**"
acceptance:
  - "Model conformance tests pass."
  - "Direct model endpoint bypass is blocked when governance is enabled."
verification:
  - "go test ./internal/backend/kubernetes/model/..."
deliverables:
  - "internal/backend/kubernetes/model/**"
  - "deploy/model-gateway/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P08 Production model gateway backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production model gateway backend.

## Tasks

1. Implement selected model gateway behind ModelGatewayBackend.
2. Route approved model traffic through gateway.
3. Expose model policy/status without gateway-specific public fields.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Model conformance tests pass.
- [x] Direct model endpoint bypass is blocked when governance is enabled.

## Verification

```bash
go test ./internal/backend/kubernetes/model/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/model/constants.go`: Pinned Agentgateway `v1.7.0` digest (`cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`), isolated namespace default (`kubeclaw-model-gateway`), default CEL `x-api-key` + `Authorization: Bearer` expression, `PrivateCIDRs` exclusion list, and `Capabilities()` matching `ADR-010`.
  - `internal/backend/kubernetes/model/policy.go`: Implemented `ValidateDirectEgressBlocked` (`C-02` across `anthropic`, `openai`, `gemini`, `vertex`, `custom`, wildcards, fallbacks, `expose: gateway` credentials, and `isolation.level: strict` opt-out rejection), `ValidateNamespaceIsolation` (`C-05`), `ValidateNoSecretLeaks`, and `NormalizeAnthropicBaseURL` (`ADR-010` `/v1` suffix).
  - `internal/backend/kubernetes/model/config.go`: Implemented deterministic Agentgateway `v1.7.0` YAML config renderer (`RenderConfig`, `MarshalConfigYAML`, `ParseConfigYAML`) and static security validator (`ValidateConfig`, `ValidateConfigWithOptions`, `ValidateConfigYAML`) enforcing hardcoded `apiKey.mode: strict`, CEL dual-header extraction, Secret-backed `$ENV` client API keys (rejecting hardcoded plaintext literals), `config.session.key: disabled` / `$SESSION_KEY` for `readOnlyRootFilesystem: true`, DB-free `localRateLimit` (`type: requests` & `type: tokens`, forbidding `apiKey.keys[].budgets` without `config.database`), `allowedModels`, ordered provider + `fallbacks` groups, Anthropic `/v1` `baseUrl`, and zero literal secrets.
  - `internal/backend/kubernetes/model/manifests.go`: Implemented hardened Kubernetes `ManifestBundle` builder (`Namespace`, `ServiceAccount`, `ConfigMap`, `Deployment`, `Service`, `NetworkPolicy`) and static auditor (`ValidateManifestBundle`, `ValidatePinnedImage`, `ValidateNetworkPolicy`) enforcing `C-05`, `C-06`, `C-07`, and `C-10` (digest-pinned `@sha256:`, zero `:latest`, zero cluster RBAC, `automountServiceAccountToken: false`, `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `privileged: false`, `capabilities.drop: [ALL]`, `capabilities.add: []`, `seccompProfile: RuntimeDefault`, no `hostNetwork`/`hostPID`/`hostIPC`/`hostPath`, `ClusterIP`-only Service with zero `externalIPs`, default-deny Ingress/Egress `NetworkPolicy` requiring explicit ports, non-empty `MatchLabels`/`MatchExpressions`, and `net/netip` CIDR overlap rejection of all IPv4+IPv6 private/metadata/CGNAT/loopback ranges unless excluded).
  - `internal/backend/kubernetes/model/applier.go`: Implemented pluggable `Applier` interface with thread-safe `MemoryApplier` (for unit/conformance tests) and `ClientSetApplier` (backed by `k8s.io/client-go/kubernetes.Interface`).
  - `internal/backend/kubernetes/model/backend.go`: Implemented `ModelGateway` satisfying `backend.ModelGatewayBackend` (`ReconcileGateway`, `DeleteGateway`, `GatewayStatus`) reporting gateway-neutral status with `StrictAuthVerified: true` and `DirectEgressBlocked` without leaking provider secrets or Agentgateway internals.
  - `internal/backend/kubernetes/model/evaluator.go`: Implemented in-process Agentgateway `v1.7.0` HTTP policy evaluator (`Evaluator`, `NewTestServer`) for executable `NT-06` and `NT-07` verification (`401`/`403`/`429`/`503`/`200`, header stripping/injection, Anthropic `/v1/messages` routing, ordered fallback failover).
  - `internal/backend/kubernetes/model/model_test.go`: Unit tests covering lifecycle/idempotency/dry-run, all 5 providers + fallbacks, `ClientSetApplier` (`client-go` fake clientset), shared `conformance.RunPortableSuite` (all 10 portable cases passing with real `ModelGateway`), and static security audit of checked-in `deploy/model-gateway/**`.
  - `internal/backend/kubernetes/model/nt06_nt07_test.go`: Automated `NT-06` & `NT-07` negative security test suite verifying `401` on missing/invalid/empty keys, `mode: optional` fail-open negative control + static validator rejection, `403` on disallowed model, `429` on RPM & DB-free TPM limits, ordered fallbacks + `503` fail-closed, Anthropic `/v1/messages`, `C-02` direct provider bypass rejection across all providers/wildcards/fallbacks, `C-05` namespace isolation, and `C-06`/`C-10` manifest hardening.
  - `deploy/model-gateway/{namespace,serviceaccount,configmap,deployment,service,networkpolicy,kustomization}.yaml`: Version-pinned, hardened standalone Agentgateway `v1.7.0` manifests (0 CRDs, 0 RBAC, `ClusterIP` only, default-deny `NetworkPolicy`).
  - `docs/roadmap/wave-04/W4-P08-production-model-gateway-backend.md`: Checked off acceptance criteria, appended handoff, set `status: "complete"`.
- **Exact upstream versions/commits used**:
  - Agentgateway: `v1.7.0` (`cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`, Apache-2.0) per `COMPATIBILITY.md` & `ADR-010`.
  - Kubernetes client libraries: `k8s.io/{api,apimachinery,client-go} v0.35.3` (already in `go.mod`; no `go.mod` modifications).
- **Commands run and results**:
  - `go vet ./internal/backend/kubernetes/model/...` -> PASS (exit 0).
  - `go test -v -race -count=1 ./internal/backend/kubernetes/model/...` -> PASS (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/model`, all unit, `ClientSetApplier`, 10/10 `conformance.RunPortableSuite`, `deploy/model-gateway/**` audit, `NT-06`, and `NT-07` tests green).
  - `git diff --check` -> PASS (exit 0).
- **Decisions made**:
  - Adopted the `agentgateway-standalone` pattern (0 CRDs, 0 cluster RBAC, `automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `config.session.key: disabled` default with optional `$SESSION_KEY` Secret opt-in) per `ADR-010`.
  - Combined `backend.ErrPolicyViolation`, `intent.ErrCapability`, and `coremodel.ErrDirectEgressBypass` in `C-02` errors so callers checking any sentinel fail closed consistently (`backend.IsFailClosed(err) == true`).
  - Built `nt06_nt07_test.go` using `httptest.ResponseRecorder` and an in-process `http.RoundTripper` so HTTP `NT-06`/`NT-07` tests execute deterministically with `-race` even in network-restricted sandboxes.
  - Enforced `C-05` namespace isolation at both backend construction and per-workload reconciliation (`gatewayNamespace != workloadNamespace` and `gatewayNamespace` absent from `AuthorizedAgentNamespaces`).
  - Addressed `rev-w4-p08` review findings: required `$ENV` reference on `apiKey.keys[].key`, hardened `ValidateNetworkPolicy` with non-empty selectors + explicit ports + `net/netip` IPv4/IPv6 private-overlap checks, gated `GatewayStatus.DirectEgressBlocked` on active gateway mediation (`gatewayMediated && !UnsafeAllowDirectEgress`), and hardened `ValidateManifestBundle` against `Capabilities.Add`, `Privileged`, `HostNetwork`/`HostPID`/`HostIPC`, `HostPath`, and `Service.Spec.ExternalIPs`.
- **Unresolved risks**:
  - Live cluster verification against a real `cr.agentgateway.dev/agentgateway:v1.7.0` pod behind Agent Substrate `atenet-egress` and active CNI `NetworkPolicy` enforcement remains for `W4-P10` (production backend conformance / live cluster gate) and `W5-P06` (policy parity & negative security gate).
  - Multi-replica shared RPM/TPM ceilings across >1 Agentgateway replica would require optional Redis `remoteRateLimit` (per `ADR-010` revisit trigger); standalone default uses `replicas: 1` with DB-free `localRateLimit`.
- **Follow-up phase IDs**:
  - `W4-P06` (production egress `NetworkPolicy` allowing `atenet-egress` -> `kubeclaw-model-gateway:8080`), `W4-P07` (production credential mediation & `k8s-credential-provider-namespace-policy` excluding `kubeclaw-model-gateway`), `W4-P09` (production telemetry OTLP collector wiring), `W4-P10` (production backend conformance & integration), `W5-P06` (end-to-end negative security suite `NT-06`/`NT-07`).
