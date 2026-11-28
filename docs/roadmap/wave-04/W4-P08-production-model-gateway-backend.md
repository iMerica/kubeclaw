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

## Revision 2 (W4-P10 prerequisite)

Finding: live `atenet-egress` pods on `kind-substrate` carry only `app=atenet-egress,pod-template-hash=...` (read-only `kubectl --context kind-substrate get pods -A -l app=atenet-egress --show-labels`, ns `ate-system`). The default ingress podSelector used `app.kubernetes.io/name`, so the NetworkPolicy admitted nothing.

- Fix: `model/constants.go` `DefaultEgressPodLabelKey = "app"` (value unchanged `atenet-egress`). The peer still ANDs it with `namespaceSelector kubernetes.io/metadata.name=ate-system`; no widening (one label each, no expressions).
- Test: `model/egress_selector_test.go` `TestAtenetEgressSelectorMatchesLiveUpstreamLabels`: live labels in `ate-system` admitted; negatives: same labels in `attacker`, `agents`, `kube-system`; `app=atenet-router` in `ate-system`; stale `app.kubernetes.io/name=atenet-egress` only; unlabeled pod; plus a selector-cardinality guard.
- Verify: `go build`, `go vet`, `go test -race -count=1 ./internal/backend/kubernetes/model/...` PASS.
- Live check for W4-P10: with CNI enforcement active, connect from the `atenet-egress` pod to `kubeclaw-model-gateway:8080` (must succeed) and from a pod labeled `app=atenet-egress` in a non-`ate-system` namespace (must fail).

## Orchestrator acceptance, Revision 2 (2026-11-27)

Independent review: **PASS** (selector `app=atenet-egress` ANDed with `kubernetes.io/metadata.name=ate-system`; live pod confirmed). Status set to `complete`.

Carried to W4-P10 (non-blocking):
- `ManifestOptions.EgressPodLabels` accepts any non-empty label map; consider pinning or validating it.
- Anyone who can create pods in `ate-system` can impersonate the egress peer (RBAC assumption).
- Live CNI check from Revision 2 runs in W4-P10.

## Revision 3 (W4-P10 blocker)

Reopened for W4-P10 live-gate findings F3, F4, F9. The pinned binary (`cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aaf...`) was run locally in Docker to validate; the live cluster was not modified.

- [x] F9 fixed and checked against the real binary (config load plus request matrix).
- [x] F3: model backend creates and owns the client key Secret.
- [x] F4: Ready follows live pods.
- [ ] `deploy/model-gateway/configmap.yaml` still has the rejected expression (outside this task's write scope; see Handoff).

| Finding | Fix | Tests (`model/revision_w4p10_test.go`) |
|---|---|---|
| F9 | `DefaultAPIKeyLocationExpression` uses `'x-api-key' in request.headers ? ... : ('authorization' in request.headers && ...startsWith('Bearer ') ? ...substring(7) : '')`. `validateRoute` rejects any `has(request.headers` expression. The real binary then exposed more schema errors in the rendered config, fixed in new `wire.go` (YAML marshaling only; Go structs, evaluator, and validators unchanged; unmarshal accepts old and new forms): `keys[].name` -> `keys[].metadata.name`; route `allowedModels` -> `authorization.rules: ["llm.requestModel in [...]"]` (an unknown or edited rule parses to no allowlist, which validation rejects); provider -> `{name, provider: {<kind>: {model}}, hostOverride, pathPrefix, policies: {backendAuth: {key}, backendTLS: {}}}` (custom maps to `openAI` with suffix `-custom`); tracing `otlp: URL` -> `{host, protocol}`. | `TestW4P10_F9_APIKeyExpressionUsesMembership`; negative `TestW4P10_F9_ValidatorRejectsHasMacroOnHeaders`; opt-in (`KUBECLAW_AGENTGATEWAY_VALIDATE=1`) `TestW4P10_F9_RealAgentgatewayValidatesRenderedConfig` (anthropic, openai, gemini, custom plus fallback and OTLP load in the pinned binary; negative control: the old `has()` form is rejected by the same binary) and `TestW4P10_F9_RealAgentgatewayRuntimeMatrix` (no key, wrong x-api-key, wrong Bearer, `Basic` -> 401; valid x-api-key or Bearer -> 503 upstream stage; disallowed model -> 403) |
| F3 | `ClientSetApplier.Apply` creates `ClientKeySecretNameFor(ref)` = `<ResourceName>-client-keys` (key `client-api-key`, 32 random bytes base64url, Deployment ownership labels plus `kubeclaw.ai/client-key-managed=true`) before the Deployment; the Deployment env references it. It never rotates an existing managed key, refuses to adopt an unmanaged Secret of that name (planted key), and `Delete` removes it only when managed. The value never enters status, messages, or errors. | `TestW4P10_F3_ClientKeySecretLifecycle`; negative `TestW4P10_F3_RefusesForeignClientKeySecret` (planted key refused, not in error text, not deleted on teardown) |
| F4 | `ClientSetApplier.Get` and new `LiveReady` derive Ready from the Deployment (available and ready replicas) and its pods: at least one pod `Running`, `Ready=True`, every container ready, running, and not waiting. `ReconcileGateway` uses `LiveReadinessReporter` after apply; a dry run on a live applier reports Ready=false. `MemoryApplier` behavior is unchanged. | `TestW4P10_F4_ReadinessFromLivePods` (running-ready true; CreateContainerConfigError, CrashLoopBackOff, waiting reason with stale Running phase, Pending, no pods -> false); `TestClientSetApplierReconcileAndDelete` updated (no pods -> not ready) |

Verification (2026-11-27): `go build`, `go vet` PASS; `go test -race -count=1 ./internal/backend/kubernetes/model/...` FAIL only in `TestDeployModelGatewayStandaloneManifestsHardened`, which correctly flags the `has()` expression in `deploy/model-gateway/configmap.yaml`; all other tests PASS. `KUBECLAW_AGENTGATEWAY_VALIDATE=1 go test -run F9_Real` PASS. `go test ./internal/conformance/...` PASS.

Handoff / risks:
- `deploy/model-gateway/configmap.yaml` (lines 32 and 71) needs the new expression, and ideally the new wire shape (`keys[].metadata.name`, provider/backendAuth, `authorization` rule). My edit there was denied as outside the write scope. Until it changes, that test fails and the static manifests would crash-loop.
- The client key Secret name is now per workload (`ClientKeySecretNameFor(ref)`), not the shared `kubeclaw-gateway-client-keys`, so one workload's teardown cannot delete another's key. `test/e2e/production/live_gate_test.go:187` still plants the shared name by hand and should drop that. Delivering the key to OpenClaw (mediated) is still open for the credential/runtime owners: read `client-api-key` from `ClientKeySecretNameFor(ref)` in `kubeclaw-model-gateway`.
- Vertex: agentgateway requires `vertex.projectId`; it comes from `ProviderConfig.Params["projectId"]`, which nothing sets yet. Vertex configs will fail to load until that is plumbed.
- `pathPrefix` derived from a custom base URL (for example `/v1`) passed `--validate-only` but was not checked against a real upstream.
- `test/e2e/production` currently fails for reasons in other packages (credential `SNAPSHOT_FIDELITY_NONE`, runtime "no model gateway endpoint"), not in this one.

## Orchestrator note (2026-11-27)

Applied F9 to `deploy/model-gateway/configmap.yaml` (lines 32, 71): `has(request.headers[...])` replaced with `'x-api-key' in request.headers` membership (identical to `DefaultAPIKeyLocationExpression`). `go test -race ./internal/backend/kubernetes/model/...`: ok. Carry: static manifest still uses the pre-`wire.go` shape (keys[].name, allowedModels, provider layout); validate it against the real agentgateway v1.7.0 binary in W4-P10. Client key delivery to OpenClaw (`ClientKeySecretNameFor(ref)`, key `client-api-key`) is open for credential/runtime; `test/e2e/production/live_gate_test.go:187` must stop creating the shared Secret by hand.

## Revision 4 (review fixes)

Reviewer REVISE on Revision 3: blocking item 1, non-blocking items 4 (validator part), 5, 6.

| Finding | Fix | Test (`model/review_fixes_test.go`, `model/revision_w4p10_test.go`) |
|---|---|---|
| 1 backendAuth over cleartext | New `ValidateProviderBaseURL`: lowercase `https://` prefix, parsed scheme `https`, non-empty host, no userinfo, not opaque. Enforced in `validateAIProvider` for every provider kind (so `RenderConfig` and `ValidateConfig` fail) and again in `AIProvider.MarshalYAML` (via `splitBaseURL`), which now always emits `backendTLS`. `NormalizeAnthropicBaseURL` no longer accepts `http`. | `TestReview_RejectsNonHTTPSProviderBaseURL`: `http://evil.example:443/v1`, `http://evil.example/v1`, `HTTP://...`, `HTTPS://...`, `//evil.example/v1`, `evil.example/v1`, `evil.example:443/v1`, `https:///v1`, userinfo; each through custom render, OpenAI render, `ValidateConfig`, and `MarshalConfigYAML`. Wire form without `backendTLS` parses to `http://host:443`, which validation rejects. |
| 4 `has(` validator | Whitespace stripped with `strings.Fields` (tabs, newlines, CR), not only spaces. | `TestReview_HasMacroWhitespaceNormalized` |
| 5 rollout readiness | `liveReadiness` requires `ObservedGeneration >= Generation`, `UpdatedReplicas == Replicas == spec.replicas`, and counts only pods whose `pod-template-hash` matches the controller-owned ReplicaSet at the Deployment's current `deployment.kubernetes.io/revision`. | `TestReview_LiveReadinessRollout` (generation not observed, updated replicas behind, only an old-ReplicaSet pod ready); F4 fixture now models a completed rollout |
| 6 round-trip drift | Custom always gets `-custom` appended and Unmarshal strips exactly one, so names round-trip. An OpenAI provider named `*-custom` is refused at marshal. Without `backendTLS` the port is kept (no `:443` loss), and the URL is rejected anyway. | `TestReview_ProviderRoundTrip` |

Residual (6, key tampering): the rendered ConfigMap is trusted input to agentgateway. Anyone who can edit it (or the provider env var name in `backendAuth.key`) can redirect the key or swap the allowlist rule; `ParseConfigYAML` plus `ValidateConfig` catch our own drift but not a live edit between reconciles. Mitigation is RBAC on the gateway namespace and reconcile-on-drift; not solved here.

Verification (2026-11-27): `go build`, `go vet`, `go test -race -count=1 ./internal/backend/kubernetes/model/...` PASS; `go test ./internal/conformance/...` PASS. The opt-in real-binary tests (`KUBECLAW_AGENTGATEWAY_VALIDATE=1`) were not rerun. `deploy/model-gateway/**` needed no change (no provider baseUrl there).

## Revision 5 (orchestrator, reviewer non-blocking 2)

`ValidateProviderBaseURL` also rejects query/fragment, invalid or zero-padded ports, `localhost`/`*.localhost`/`*.internal`/`metadata` hosts and loopback/link-local/private/unspecified/multicast IP literals (incl. IPv4-mapped). Test fixtures renamed from `mock-*.internal` to `mock-*.example`. Test: `TestReview_ProviderBaseURLStrict`. `go test -race ./internal/backend/kubernetes/model/...`: ok. Not yet re-reviewed.
