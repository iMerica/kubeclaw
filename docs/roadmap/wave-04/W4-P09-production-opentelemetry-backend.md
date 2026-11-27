---
id: "W4-P09"
wave: 4
title: "Production OpenTelemetry backend"
status: "complete"
priority: "high"
dependencies:
  - "W4-P02"
agent:
  tier: "economical"
  role: "otel-agent"
parallel_group: "prod-observability"
ownership:
  read:
    - "internal/backend/kubernetes/telemetry/**"
    - "deploy/otel/**"
  write:
    - "internal/backend/kubernetes/telemetry/**"
    - "deploy/otel/**"
acceptance:
  - "Telemetry backend works without requiring a specific storage UI."
  - "Core audit/security events are observable."
verification:
  - "go test ./internal/backend/kubernetes/telemetry/..."
deliverables:
  - "internal/backend/kubernetes/telemetry/**"
  - "deploy/otel/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P09 Production OpenTelemetry backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production OpenTelemetry backend.

## Tasks

1. Use OpenTelemetry as the normalized telemetry interface.
2. Do not make ClickStack/HyperDX mandatory unless independently justified.
3. Emit runtime, policy and OpenClaw signals with stable attributes.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Telemetry backend works without requiring a specific storage UI.
- [x] Core audit/security events are observable.

## Verification

```bash
go test ./internal/backend/kubernetes/telemetry/...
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

## Handoff (implementation, Board #76)

Status: `review`. A prior worker died mid-implementation and left the package uncompiling (backtick inside a raw string in `manifests.go:29` and `validate.go:61`). I reviewed and reworked every file in the package and in `deploy/otel/**`.

### Changed files

- `internal/backend/kubernetes/telemetry/constants.go`: pinned version, verified digest, stable attribute, span, event and metric names, the forbidden CIDR lists, and the default cluster namespaces.
- `internal/backend/kubernetes/telemetry/validate.go`: endpoint, protocol, header-ref, attribute and image-pin validation, plus secret detection and redaction.
- `internal/backend/kubernetes/telemetry/backend.go`: `backend.TelemetryBackend` implementation.
- `internal/backend/kubernetes/telemetry/applier.go`: `Applier` interface, `MemoryApplier` fake, and `ClientSetApplier`, which refuses to overwrite or delete ConfigMaps it does not own.
- `internal/backend/kubernetes/telemetry/emitter.go`: audit and security emitter.
- `internal/backend/kubernetes/telemetry/manifests.go`: workload config, the collector bundle builder, and the static audit.
- `internal/backend/kubernetes/telemetry/load.go` (new): strict loader for `deploy/otel`.
- Tests: `telemetry_test.go`, `validate_test.go`, `emitter_test.go`, `manifests_test.go`.
- `deploy/otel/{configmap,deployment,networkpolicy}.yaml` and `README.md`. `namespace.yaml`, `serviceaccount.yaml`, `service.yaml` and `kustomization.yaml` were already sound and are unchanged.

### Upstream versions

- `otel/opentelemetry-collector-contrib:0.165.0@sha256:e40d61f10c9a617cca1ffd1be4d7e2b3a4b0f0001798ff07e58cabe82e618cea`. This is the multi-arch manifest list digest, verified on 2026-11-26 in three ways that agree: the `registry-1.docker.io` `Docker-Content-Digest` header, the SHA-256 of the served manifest list body, and the Docker Hub tag metadata. The image config has `User 10001:10001` and `Entrypoint /otelcol-contrib`. I chose 0.165.0, released 2026-11-07, over 0.166.0, which was pushed one day earlier. The previous draft used 0.120.0 with no digest. Because the digest is now verified, no C-10 required-pin follow-up remains for the collector.

### Requirements to implementation and tests

1. **TelemetryBackend.**
   - `ConfigureTelemetry` and `DeleteTelemetry` use OTLP on 4317/4318, `gen_ai.*` attributes, and stable `openclaw.name`, `openclaw.namespace`, `openclaw.target` and `openclaw.generation`. User attributes cannot override these. Values in `OTEL_RESOURCE_ATTRIBUTES` are percent-encoded.
   - The backend fails closed on a non-kubernetes target, an empty namespace, or a canceled context.
   - Delete is idempotent. Disabling telemetry removes the wiring. Headers exist only as `HeaderSecretRef` (a Secret name and key plus an allowlisted scheme prefix). They render as a SecretKeyRef env var followed by `$(VAR)` in `OTEL_EXPORTER_OTLP_HEADERS`.
   - Tests: `TestTelemetryLifecycleDryRunDisableAndIdempotentDelete`, `TestConfigureTelemetryFailClosedInputs`, `TestStableAttributesCannotBeSpoofedByUserAttrs`, `TestHeaderSecretRefsRenderOnlySecretReferences`, `TestResourceNameDeterministicAndCollisionFree`, `TestClientSetApplierReconcileOwnershipAndIdempotentDelete`, `TestConformancePortableSuiteWithProductionTelemetry` (all 10 portable cases pass, including Telemetry and OwnershipAndCleanupIntegration).
   - **Endpoint validation** rejects: schemes other than http/https, userinfo, query or fragment, backslash, whitespace and control characters, percent-encoded hosts, loopback, link-local and metadata addresses (including IPv4-mapped IPv6), unspecified and multicast addresses, localhost, bad ports, and secrets in the raw or decoded path. Plaintext http to a non-cluster host requires `AllowPlaintextNonClusterHTTP`.
   - The draft's guess that `<a>.<b>` hosts are cluster-local unless the last label is a public TLD was bypassable, for example with `http://collector.xyz`. I replaced it with explicit forms: `<svc>`, `<svc>.<ns>.svc[.cluster.local]`, or `<svc>.<ns>` where `<ns>` is on an allowlist (`ClusterServiceNamespaces`, defaulting to `otel-system`, `observability`, `monitoring`, `kubeclaw-system`).
   - Tests: `TestValidateEndpointRejectsUnsafeEndpoints` (34 subtests), `TestValidateEndpointAcceptsClusterAndTLSEndpoints`, `TestValidateProtocol`, `TestValidateConfigRejectsSecretsInAttributesAndServiceName`, `TestValidateHeaderSecretRefsRejectsLiteralTokens`.
   - There is no hostPath, no `insecure_skip_verify` (rejected even when forwarding is disabled), no root workload, and no DaemonSet.
2. **`deploy/otel/**`.**
   - A hardened gateway-mode Deployment with the digest-pinned image, `runAsNonRoot` (uid 10001), read-only root filesystem, drop ALL, privileged false, seccomp RuntimeDefault, `automountServiceAccountToken: false` on both the ServiceAccount and the pod, `enableServiceLinks: false`, and PSA `restricted`.
   - The Service is ClusterIP and exposes only 4317 and 4318.
   - The default-deny NetworkPolicy allows ingress only from the Model Gateway, `kubeclaw-system`, selected `ate-system` apps, and pods labeled `kubeclaw.ai/managed-by` in namespaces with the same label. Egress is now **DNS only by default**. The draft allowed 0.0.0.0/0 on 443/4317/4318 even with no forwarder configured.
   - The default exporter is `debug` with `verbosity: basic`.
   - `BuildCollectorManifests` renders OTLP forwarding to an operator backend. It produces one egress rule on the endpoint port only: selectors for an in-cluster backend (required), `BackendCIDRs` (validated as non-private), or public IPv4 minus every private range.
   - The audit allowlists the `otlp` receiver, the `debug`, `nop`, `otlp` and `otlphttp` exporters, and the `health_check` extension.
   - Tests: `TestBuildCollectorManifestsDefaultIsHardenedAndReleaseReady`, `TestBuildCollectorManifestsForwarding` (13 reject subtests), `TestBuildCollectorManifestsRejectsUnpinnedImages`, `TestValidatePinnedImage`.
3. **Audit and security events.**
   - Spans, events and metrics cover: policy allow and deny (an unknown decision is reported as deny), credential mediation, gateway 401, 403 and 429 (with `error.type` and `http.response.status_code`), sandbox verified and failed, preflight failure, runtime state, and `gen_ai.client.token.usage` / `gen_ai.client.operation.duration`.
   - Extra attributes cannot spoof reserved `openclaw.*`, `gen_ai.*`, `http.response.status_code`, `error.type` or `service.name` keys.
   - Fixed: the draft redacted `gen_ai.usage.*_tokens` because the key contained "token". Key matching now works on segments, with an allowlist of stable keys.
   - Tests: `TestEmitterCoreAuditSignals`, `TestEmitGenAIUsageKeepsTokenCounts`, `TestEmitterRedactsSecretsAndPlaceholders`, `TestEmitterSpoofedDecisionIgnoredAndCanceledContext`. The redaction test covers 8 secret types (Anthropic, OpenAI, GitHub, `kc-ph-` placeholders, Slack, AWS, JWT, and a canary) passed through every argument and extra attribute.
4. **Static audit of `deploy/otel`.**
   - `TestDeployOtelManifestsStaticAudit` runs the strict loader, the bundle audit, the C-10 release gate, a raw-text scan (`:latest`, hostPath, `insecure_skip_verify: true`, DaemonSet, RBAC, privileged, automount true, uid 0, NodePort/LoadBalancer, ClickStack/HyperDX), and a check that the kustomization resources match the files present.
   - `TestDeployOtelManifestsMatchBuilder` checks that the checked-in YAML matches the builder (collector config, pod spec, Service, NetworkPolicy, namespace labels).
   - `TestCollectorBundleAuditRejectsEachHardeningViolation` has 72 single-violation subtests. They cover init and ephemeral containers, envFrom, hostPort, NP podSelector mismatch, named ports, endPort, partial except, `::/0`, metadata CIDR, duplicate YAML keys, and pprof and filelog components.
   - `TestLoadCollectorManifestDirFailsClosed` rejects a DaemonSet, a ClusterRole, a duplicate kind, unknown fields, or a hidden second YAML document.

### Commands and results

- `gofmt -l internal/backend/kubernetes/telemetry`: no output.
- `go build ./internal/backend/kubernetes/telemetry/...`: OK.
- `go vet ./internal/backend/kubernetes/telemetry/...`: OK.
- `go test -race -count=1 ./internal/backend/kubernetes/telemetry/...`: `ok` (3.4s, 202 passing tests and subtests).

### Decisions

- OTLP ports are fixed at 4317/4318 because they are the normalized contract, so I removed the draft's port overrides.
- `ValidateReleaseReadiness` requires every container image to end in `@` + `OTelCollectorDigest`.
- I dropped the emitter `Sink` from the backend `Options`, since configuring telemetry is not a runtime state transition. Producers use `NewEmitter` directly.
- Collector TLS uses the image trust store. Mounting a custom CA is not implemented.

### Unresolved risks and follow-ups

- Ingress from tenant workload namespaces trusts the `kubeclaw.ai/managed-by` namespace label. A tenant who can label namespaces could send telemetry, which allows injection but no read or exfiltration. W4-P06 and W7-P04 could tighten this with admission control.
- (Corrected in Revision 2.) Forwarding to an external backend without `BackendCIDRs` fails closed. `BackendCIDRs` is limited to /16 or narrower for IPv4 and /32 or narrower for IPv6.
- Secret detection uses patterns. Opaque secrets with no known prefix are caught only through `ExtraSecretCanaries` or the type-level design, which has no literal-header field.
- The kubelet probes the health port 13133. This is not listed in the NetworkPolicy, so it relies on standard CNI host-traffic behavior.
- Follow-ups: W7-P04 and W8-P07 (NT-13 `kube-linter`/`trivy`/`checkov` over the rendered bundle); W7 release manifests (re-verify the digest on any version bump); producers wiring `Emitter` (W4-P06, W4-P07, W4-P08, W3-P06).

## Revision 2

Response to the security review verdict REVISE. Status stays `review`. Scope is unchanged: `telemetry/**`, `deploy/otel/README.md`, and this doc.

| Finding | Fix | Tests |
|---|---|---|
| 1. Plaintext accepted for non-cluster hosts that pass the cluster-local check | Cluster-local now means only `<svc>.<ns>.svc` or `<svc>.<ns>.svc.cluster.local`, with svc an RFC 1035 label and ns an RFC 1123 label. The absolute form with a trailing dot is allowed only for the full name; every other trailing dot is rejected. Single-label and two-label forms count only when listed in `ClusterServiceAliases`. `ValidateClusterServiceAliases` rejects aliases ending in a two-letter label, a listed public TLD, or a numeric label, and runs in `New`, `BuildCollectorManifests`, and `ValidateForwardConfig`. A host whose last label is numeric (decimal, octal, hex, or shortened, per WHATWG/inet_aton) is rejected unless it is a canonical dotted quad. IP literals are checked against loopback, link-local/metadata, reserved, and multicast ranges, plus `::/96`, mapped, NAT64, 6to4, Teredo, ULA, and site-local IPv6, including the unmapped IPv4. `ClusterServiceNamespaces` and `DefaultClusterServiceNamespaces` are removed. | `TestRevision2ClusterLocalBypasses` (one subtest per reviewer payload), `TestValidateEndpointAcceptsClusterAndTLSEndpoints`, `TestConfigureTelemetryFailClosedInputs` (aliases `com`, `evil.com`, `ai`, and others), `TestBuildCollectorManifestsRejectsPublicTLDAliases`, and the `public-TLD alias forward` case in `TestBuildCollectorManifestsForwarding` |
| 2. Collector Args/Command not audited | `Command` must be empty and `Args` must equal `[CollectorConfigArg]` exactly. | `TestCollectorBundleAuditRejectsEachHardeningViolation`: `args yaml pprof source`, `args yaml exporter source`, `args env config source`, `args feature gates`, `args empty`, `shell command` |
| 3. OTLP backend credential reaches the workload | Removed `Options.HeaderSecretRefs` and the workload header rendering. Workloads export unauthenticated to the in-cluster collector, and only `ForwardConfig.Headers` (on the collector) carries backend credentials. | `TestWorkloadNeverReceivesOTLPCredentials`; the collector header path is covered by `TestBuildCollectorManifestsForwarding` and `TestValidateHeaderSecretRefsRejectsLiteralTokens` |
| NB: CIDR breadth and handoff correction | Operator `BackendCIDRs` and NetworkPolicy `ipBlock` rules must be /16 or narrower (IPv4) and /32 or narrower (IPv6), so split tricks are rejected. The Handoff statement is corrected: forwarding without CIDRs fails closed. | Forwarding cases `IPv4 CIDR broader than /16`, `split half internet low`, `IPv6 CIDR broader than /32`, and `external without CIDRs`; audit cases `NP egress split internet` and `NP egress public /8` |
| NB: reserved resource attributes | `buildStableResourceAttributes` drops `isReservedAttrKey` keys case-insensitively (`openclaw.*`, `gen_ai.*`, `service.name`, `http.response.status_code`, `error.type`). | `TestStableAttributesCannotBeSpoofedByUserAttrs` (`OpenClaw.Name`, `openclaw.policy.decision`, `openclaw.runtime.state`, `service.name=kubeclaw-controller`, `GEN_AI.SYSTEM`) |
| NB: emitter key spoofing and pattern anchors | Attribute keys must be printable ASCII without spaces. Others are dropped in the emitter and `SanitizeAttributes` and rejected in resource attributes. Removed the `\b` anchors from the prefix token patterns (`sk-`, `ghp_`, `github_pat_`, `kc-ph-`, `tskey-`, `xox`, `AIza`, JWT). Added `glpat-` and `sk_`/`rk_` `live_`/`test_`. | `TestRevision2EmitterKeyAndPatternBypasses` (zero-width and NBSP keys, `x_sk-proj-...`, `reason_kc-ph-abcdef1234`, `sk_live_`, `glpat-`, `rk_test_`) |
| NB: ingress trust (documentation only) | See below. | none |

**Ingress trust note for W4-P06 and W7-P04.** The collector accepts OTLP from any pod labeled `kubeclaw.ai/managed-by=kubeclaw` in a namespace with the same label. Any such pod, including a hostile OpenClaw workload, can therefore forge audit and security events such as policy decisions, gateway rejections, or sandbox verification. Downstream consumers must not treat telemetry from this pipeline as authoritative audit evidence. Recommendation: run a separate authenticated control-plane audit pipeline (mTLS/SPIFFE-authenticated controller, Model Gateway, and Agent Substrate emitters to a collector or receiver that accepts no workload traffic), and keep workload OTLP as untrusted operational telemetry.

**Conformance aliases.** The shared conformance suite uses the fixed short endpoints `http://otel:4317` and `http://otel-collector.observability:4317`, and I cannot edit it. The conformance test therefore configures `ClusterServiceAliases: ["otel", "otel-collector.observability"]`, which is the same assertion an operator would make. Residual risk: an alias that later becomes a delegated gTLD would resolve publicly through search-path fallthrough. Prefer fully qualified `.svc.cluster.local` endpoints.

**Concurrent edits.** During this round, files in the package also changed from outside this session: `otlp_audit_test.go` was added, and `validate.go`/`manifests.go` were refactored (including the fail-closed `BackendCIDRs` requirement). I treated these as the base and kept them.

**Commands**
- `gofmt -l internal/backend/kubernetes/telemetry`: no output.
- `go build ./internal/backend/kubernetes/telemetry/...`: OK.
- `go vet ./internal/backend/kubernetes/telemetry/...`: OK.
- `go test -race -count=1 ./internal/backend/kubernetes/telemetry/...`: `ok` (239 passing tests and subtests).

## Revision 3

Response to the focused re-review verdict REVISE (base `f7a8933`). Status stays `review`. Scope is unchanged: `telemetry/**`, `deploy/otel/**`, and this doc.

| Finding | Fix | Tests |
|---|---|---|
| A. Config-provider substitution and wrong-typed nodes fail open | `ValidateCollectorConfigYAML` is rewritten with typed accessors (`cfgMap`, `cfgString`, `cfgStringList`). A present node of the wrong type is an error. `checkNoSubstitution` rejects `$` in any key or string value except `exporters.<otlp/otlphttp>.headers.<name>` values that exactly match `collectorHeaderValueRegex`. The count of `$` in the raw ConfigMap text must equal the count in those allowed values, which catches comments and anchors. Every section uses key allowlists: top level (no `connectors`), receiver protocols (`endpoint` only), processors (`memory_limiter`, `batch`, scalar settings only), extensions (`health_check`, `endpoint` only), debug and nop exporters, OTLP exporters (`endpoint`, `tls`, `headers`, `compression`, `timeout`, scalar `sending_queue`/`retry_on_failure` without `storage`; no `proxy_url` or `auth`), `tls` (`insecure` must be a bool, plus `ca_file`, `server_name_override`, `min_version`; no `cert_file`/`key_file` because nothing mounts them), and pipelines (traces/metrics/logs only, declared processors). `service.telemetry` is pinned to `logs.level` and `metrics.level` none/basic. The collector ConfigMap must contain only `CollectorConfigFileName` and no binaryData. Container env must be SecretKeyRef only, with no literal values, and each name must be referenced by an exporter header. `envFrom` is still rejected. Plaintext OTLP exporters must set `tls.insecure: true` explicitly. | `TestRevision3ConfigSubstitutionAndTypeBypasses`: one subtest per payload (tls `${env:TLSCFG}` with a literal or a Secret env, tls.insecure `${env:INS}` and the string `"true"`, extensions plus service.extensions env pprof smuggling, service.telemetry `${https://...}`, metrics readers, traces settings, `${file:}` log level, an extra ConfigMap key, binaryData, a `${file:}` endpoint, literal `HTTPS_PROXY`, an unreferenced Secret env, a configMapKeyRef env, the `resourcedetection` processor, a nested processor map, connectors, nine wrong-typed node cases, `proxy_url`, `auth`, queue storage, `cert_file`, receiver auth, a `profiles` pipeline, an undeclared processor, a header with trailing literal, `$` in a comment, and `$` in a key). A no-op round-trip control proves each failure comes from its payload. |
| B. The alias TLD denylist missed ICANN TLDs | `ValidateClusterServiceAliases` rejects an alias whose last label is an ICANN TLD (`publicsuffix.PublicSuffix` reports `icann` and the suffix equals the label), an alias that is itself a multi-label public suffix, a two-letter label, a reserved special-use name (`local`, `localhost`, `internal`, `home`, `corp`, `lan`, `svc`, `arpa`, `example`, `invalid`, `test`, `onion`), or a numeric label. It uses `golang.org/x/net/publicsuffix`, which is already a direct dependency; go.mod is unchanged. The conformance aliases `otel` and `otel-collector.observability` are not ICANN TLDs (`observability` is not on the list), so they stay unchanged and conformance passes. | `TestRevision3AliasICANNTLDs` (`zip`, `mov`, `google`, `bank`, `link`, `evil.zip`, `x.click`, `evil.amazon`, `xn--p1ai`, `evil.xn--p1ai`, `evil.app`, `otel.dev`, `otel.local`, `x.internal`, each through `ValidateClusterServiceAliases` and `New`), plus plaintext `http://evil.zip`, `http://zip`, `http://x.click`, and `http://evil.xn--p1ai` rejected without an alias |
| NB. `::/96` parity | Added `::/96` to `DefaultPrivateIPv6CIDRs`. | covered by the existing CIDR and NetworkPolicy audit tests |
| NB. Path tokens | Documented below. | none |

**Residual risk: opaque tokens in endpoint paths.** `ValidateEndpoint` scans the raw URL and the decoded path for known secret patterns and canaries. A path segment carrying an opaque token that matches no pattern (for example a vendor ingest key embedded as `/v1/<random>`) is not detected. Operators must put backend credentials in `ForwardConfig.Headers` (Secret-backed), never in the endpoint URL. The workload endpoint goes to the in-cluster collector and carries no credential by design.

**Also changed:** the deploy ConfigMap comments no longer contain `${...}` (the raw `$` count check covers comments). The forwarding example moved to the README.

**Commands**
- `gofmt -l internal/backend/kubernetes/telemetry`: no output.
- `go build ./internal/backend/kubernetes/telemetry/...`: OK.
- `go vet ./internal/backend/kubernetes/telemetry/...`: OK.
- `go test -race -count=1 ./internal/backend/kubernetes/telemetry/...`: `ok` (290 passing tests and subtests).

## Orchestrator acceptance (2026-11-26)

Revision 3 focused re-review (`4dd3c6b`) returned REVISE on one item: Secret-backed process-affecting env (`HTTPS_PROXY`, `GODEBUG`, `SSL_CERT_FILE`, `GRPC_*`) referenced by a dummy header passed the audit. Orchestrator applied the reviewer's exact prescribed fix: collector env names must match `^KUBECLAW_OTLP_HEADER_[A-Z0-9_]+$` (`collectorHeaderEnvNameRegex`), with negative tests for each payload plus a passing control (`TestRevision4ProcessEnvViaDummyHeaderRejected`). All other findings were verified fixed. Status set to `complete`.

Carried forward (non-blocking):
- The raw `$` count check can be offset by a comment `$`; do not treat it as an independent control.
- TLD coverage depends on the `x/net/publicsuffix` vintage; consider reserving never-delegated names (`mail`, `intranet`, `private`).
- `extensions.health_check.endpoint` and receiver endpoints are free-form beyond the port suffix (bounded by ingress NetworkPolicy).
- Ingress trust in the `kubeclaw.ai/managed-by` namespace label allows audit-event forgery from labeled namespaces (W4-P06/W7-P04).
- W4-P10: wire producers to `NewEmitter`.
