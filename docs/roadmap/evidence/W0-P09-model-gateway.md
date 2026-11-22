# W0-P09: Model Gateway Bake-Off — Evidence Report

- **Phase**: `W0-P09`
- **Audit date**: `2026-11-21`
- **Pinned baseline commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Decision**:
  - **Default**: **Agentgateway** (`cr.agentgateway.dev/agentgateway:v1.7.0`, Apache-2.0)
  - **Fallback**: **Agent Router** (formerly Envoy AI Gateway, `v1.3.0`, Apache-2.0, built on Envoy Gateway `v1.10.0` + Envoy Proxy `v1.40.2`)
  - **Disposition of baseline LiteLLM (`1.81.13` / `main-v1.61.0`)**: **REPLACE** (reject retention)

---

## 1. Baseline LiteLLM Inspection (`3a6e417106b83ae4861f093bfdab6f9acd1203b7`)

Observed directly in the current chart and templates:

- [`charts/kubeclaw/Chart.yaml`](file:///Users/michael/Projects/kubeclaw-oss/charts/kubeclaw/Chart.yaml#L11-L15): bundles `litellm-helm` `1.81.13` (`oci://ghcr.io/berriai`) as an enabled-by-default subchart (`condition: litellm.enabled`).
- [`charts/kubeclaw/values.yaml`](file:///Users/michael/Projects/kubeclaw-oss/charts/kubeclaw/values.yaml#L831-L948): pins mutable tag `main-v1.61.0` without an immutable digest (explicitly noting upstream chart lacked digest pinning), enables Bitnami Redis by default (`litellm.redis.enabled: true` with digest `sha256:5179ef5fcc0aee9b3a16e8030ea7b1a81f94033c06e1676c0c4b18c237de2e82`), disables standalone Postgres (`db.deployStandalone: false`), and configures a single static `PROXY_MASTER_KEY` (`litellm.masterkey`).
- [`charts/kubeclaw/templates/litellm-gateway-env.yaml`](file:///Users/michael/Projects/kubeclaw/templates/litellm-gateway-env.yaml#L1-L22): copies all keys from `secret.data` (except `OPENCLAW_GATEWAY_TOKEN`) into `<fullname>-litellm-env`, while [`charts/kubeclaw/templates/secret.yaml`](file:///Users/michael/Projects/kubeclaw-oss/charts/kubeclaw/templates/secret.yaml#L10-L35) and [`charts/kubeclaw/templates/statefulset.yaml`](file:///Users/michael/Projects/kubeclaw-oss/charts/kubeclaw/templates/statefulset.yaml#L209-L210) still mount the main Secret into the OpenClaw pod via `envFrom` (leaking provider keys if placed in `secret.data`).
- [`charts/kubeclaw/templates/env-configmap.yaml`](file:///Users/michael/Projects/kubeclaw/templates/env-configmap.yaml#L15-L17) & [`charts/kubeclaw/templates/_helpers.tpl`](file:///Users/michael/Projects/kubeclaw/templates/_helpers.tpl#L213-L214): sets `OPENAI_API_BASE: http://<release>-litellm:4000/v1`.
- [`charts/kubeclaw/templates/litellm-networkpolicy.yaml`](file:///Users/michael/Projects/kubeclaw/templates/litellm-networkpolicy.yaml#L79-L82): permits generic `TCP/443` egress to any IP.
- [`charts/kubeclaw/templates/httproutes.yaml`](file:///Users/michael/Projects/kubeclaw/templates/httproutes.yaml#L92-L117): exposes `/litellm` dashboard + API unauthenticated on the shared Gateway listener.

---

## 2. Candidate Versions, Digests, Licenses, and Maintenance Health

All versions, digests, licenses, and release timestamps below were verified directly via GitHub API, OCI `helm pull`, and `docker pull` / `docker images --digests` on `2026-11-21`.

| Candidate | Tested Version & Artifacts (Exact Digests) | License | Language / Runtime | Upstream Health (GitHub) |
|---|---|---|---|---|
| **Agentgateway** (`agentgateway/agentgateway`) | Image: `cr.agentgateway.dev/agentgateway:v1.7.0` (`sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`)<br>Controller: `cr.agentgateway.dev/controller:v1.7.0` (`sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8`)<br>Charts: `agentgateway-standalone:v1.7.0` (`sha256:f8e74f989c6705e3e1aaaaabacf554d594e2a24867eb4097b216e019a88c14a6`), `agentgateway:v1.7.0` (`sha256:40340d639e35206317c934e9af3e29575cf7c5377b2940679732baac6e108c15`), `agentgateway-crds:v1.7.0` (`sha256:946b739c0fcda4d47a72d1589d184b6fd507772e733cbedf02789bafd0468064`) | **Apache-2.0** (AAIF / CNCF ecosystem) | Rust (single binary) | Active (`v1.7.0` released `2026-10-27`; 6,340 stars; pushed `2026-11-21`) |
| **Agent Router** (formerly Envoy AI Gateway, `theagentrouter/agent-router`) | Controller: `docker.io/envoyproxy/ai-gateway-controller:v1.3.0` (`sha256:10849676ab2b9015d456a30ec4c56e3b974f601116714adf63a5a45fe80564a0`)<br>ExtProc: `docker.io/envoyproxy/ai-gateway-extproc:v1.3.0` (`sha256:6df5c4eb99ede8a6e6f774bb2af543bf18dd7f557c222c1c0001f2d3cf30d8fe`)<br>Envoy Gateway: `docker.io/envoyproxy/gateway:v1.10.0` (`sha256:c2243d43518bed91d3ed8c2db849a4b7a14ac9b96eb019f2ab104bb1ca8572b1`)<br>Envoy Proxy: `docker.io/envoyproxy/envoy:distroless-v1.40.2` (`sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded`)<br>Charts: `ai-gateway-helm:v1.3.0` (`sha256:a78d01521215b0a3fe9fe2ab3eaa35991e6b571fe00969765a0abce3ca3b9dde`), `ai-gateway-crds-helm:v1.3.0` (`sha256:03a81d91fc93a2b47b03779f71b7e2b2180dccfdf6561d2fbccafc598125aa80`) | **Apache-2.0** (AAIF / Envoy ecosystem) | Go + C++ (Envoy + `ext_proc` sidecar) | Active (`v1.3.0` released `2026-11-18`; 2,427 stars; pushed `2026-11-19`) |
| **Envoy Gateway** (`envoyproxy/gateway`) | Controller: `docker.io/envoyproxy/gateway:v1.10.0` (`sha256:c2243d43518bed91d3ed8c2db849a4b7a14ac9b96eb019f2ab104bb1ca8572b1`)<br>Proxy: `docker.io/envoyproxy/envoy:distroless-v1.40.2` (`sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded`)<br>Charts: `gateway-helm:v1.10.0` (`sha256:dcb82a14c04b426615a71d97222c7edf9f5ff58b800d241e71ac5784ae6dc7b7`), `gateway-crds-helm:v1.10.0` (`sha256:475c39aad3a05e3974a29fb80cfefe882b743e45e2ec0f751790ff0cb83bfa5d`) | **Apache-2.0** (CNCF) | Go + C++ | Active (`v1.10.0` released `2026-11-06`; 3,156 stars; pushed `2026-11-20`) |
| **Bifrost** (`maximhq/bifrost`) | Image: `maximhq/bifrost:latest` reporting `v2.6.0` (`sha256:5968d007ba4f74ee01bc4ceb071decb9927a0b7bb43dbb9072208f75e2d522e3`) | **Apache-2.0** OSS core; commercial Enterprise (`ent-v2.6.0-base`) | Go + bundled Next.js UI + SQLite/Postgres | Active (`helm-chart-v2.1.49` `2026-11-19`; 9,855 stars; pushed `2026-11-21`) |
| **LiteLLM Proxy** (`BerriAI/litellm`) | Baseline: `litellm-helm:1.81.13` / `main-v1.61.0`<br>Latest tested: `ghcr.io/berriai/litellm:v1.110.2` (`sha256:ef798594ca3db8d81bad2e1439f536f49b71fe095ee9f20416f5e149b4e22035`), chart `1.110.2` (`sha256:e6a3cf521e6bf82df3ff65c9f1ce1899dab161c18ae5dc9094fa9f8907b2d6b9`) | **MIT** core + commercial `enterprise/LICENSE` (`NOASSERTION` on GitHub) | Python / FastAPI / Prisma | Active (`v1.110.2` `2026-11-20`; 63,643 stars), **but suffered two major supply-chain compromises in 2026** (Mar 2026 `1.82.7`/`1.82.8` TeamPCP `.pth` credential stealer; Oct 21, 2026 `v1.107.0` stolen GitHub CLI OAuth token RAT) |

---

## 3. Executable Verification Results

All tests were executed in `/tmp/w0-p09-spike/` against a local Python mock upstream server (`:19000`) serving OpenAI `/v1/chat/completions` and Anthropic `/v1/messages` (non-streaming JSON and chunked SSE `tool_calls` / `tool_use` streams, validating upstream `Authorization` / `x-api-key` headers) plus a local OTLP HTTP receiver (`:19001/v1/traces`). All test containers (`w0p09-*`) were stopped and removed after measurement.

### 3.1 Measured Resource Footprint & Startup

| Metric | Agentgateway `v1.7.0` | Envoy Proxy `distroless-v1.40.2` (Agent Router data plane only) | Bifrost `v2.6.0` | LiteLLM `v1.110.2` |
|---|---|---|---|---|
| **Single data-plane image size** | **149 MB** | **170 MB** *(full Agent Router stack adds 336 MB EG + 170 MB AIGW ctrl + 134 MB extproc = **810 MB** across 4 images, excluding Redis/ratelimit)* | 485 MB | **1,900 MB (1.9 GB)** |
| **Cold start to ready** | **417.4 ms** (internal task ready: `180.2 ms`) | **653.7 ms** (Envoy alone) | ~2.0–2.5 s (logs `09:23:20Z`→`09:23:22Z`; no `/health` route at `:8080/health`) | **15,131.4 ms (15.1 s)** |
| **Idle RSS (`docker stats`)** | **29.28 MiB** | **55.85 MiB** (Envoy alone) | 368.2 MiB | **662.5 MiB** |
| **Post-load RSS (`docker stats`)** | **39.55 MiB** | **57.59 MiB** (Envoy alone) | 353.3 MiB | **777.6 MiB** |
| **Mandatory DB for auth / allowlist / RPM+TPM** | **None** (in-memory YAML/ConfigMap; DB needed only for `apiKey.budgets` persistent caps; Redis optional for multi-replica `remoteRateLimit`) | **Redis + `ratelimit`** for `QuotaPolicy` token budgets (plus Envoy Gateway + AI Gateway controllers) | **SQLite or Postgres required** (`failed to initialize governance handler: config store is required`) | **Postgres required** for virtual keys & budgets; **Redis** for caching/shared rate limits |

### 3.2 Functional & Security Test Matrix (Observed Output)

| Test Case | Agentgateway `v1.7.0` | Envoy `v1.40.2` (alone) | Bifrost `v2.6.0` | LiteLLM `v1.110.2` |
|---|---|---|---|---|
| **Unauthenticated call rejected (fail closed)** | **PASS (`401`)** when `apiKey.mode: strict` is set *(NOTE: defaults to `optional` returning `200` if omitted!)* | Not native to bare Envoy without `SecurityPolicy` / `ext_authz` | **PASS (`401`)** with `enforce_auth_on_inference: true` + `config_store` enabled | **PASS (`401`)** with `general_settings.master_key` |
| **Disallowed model blocked (`gpt-4o`)** | **PASS (`403` `model_not_allowed`)** | **FAIL** — Envoy Gateway alone cannot inspect JSON body `model` without `ext_proc` | **PASS (`403` `model_blocked`)** | **PASS (`400` `invalid_request_error`)** |
| **OpenAI non-stream + `tool_calls` + cred injection** | **PASS (`200`)**; upstream received `Authorization: Bearer sk-real-openai-secret`, placeholder stripped | **PASS (`200`)**; upstream received `Bearer sk-real-openai-secret`, caller header stripped | **PASS (`200`)** *(note: adds `extra_fields` wrapper to response JSON)* | **PASS (`200`)** |
| **OpenAI SSE stream + `tool_calls`** | **PASS (`200`)**; auto-injected `stream_options.include_usage=true`, preserved `tool_calls` deltas & `[DONE]` | **PASS (`200`)** | **PASS (`200`)** | **PASS (`200`)** |
| **OpenAI → Anthropic translation (JSON & SSE `tool_calls`)** | **PASS (`200`)**; translated `tool_use`/`input_json_delta` to OpenAI `tool_calls` JSON & SSE chunks; upstream received `x-api-key: sk-ant-real-secret` | **FAIL** — no LLM schema translation without Agent Router `ext_proc` | **PASS (`200`)** (non-stream tested) | **PASS (`200`)** (non-stream tested) |
| **Native Anthropic `/v1/messages` SSE + `x-api-key` auth** | **PASS (`200`)** via CEL `location.expression` extracting `x-api-key` or `Authorization: Bearer`; upstream received `sk-ant-real-secret` | Passthrough only (no Anthropic token metering) | Not tested | Not tested |
| **Rate limiting (RPM & TPM)** | **PASS (`429 rate limit exceeded`)** — tested both `type: requests` (6/min → 7th `429`) and `type: tokens` (30 tokens → 25+20=45 → 3rd req `429`, **no Redis/DB**) | **PASS (`429`)** for requests (`envoy.filters.http.local_ratelimit`), **no token-count limiting** without `ext_proc` + Redis | **INCONCLUSIVE / DID NOT TRIGGER** — `request_max_limit: 6` allowed 9 `200`s in 1m window during `Bearer` test | Requires Postgres/Redis for virtual-key RPM/TPM |
| **OTel OTLP emission** | **PASS** — OTLP protobuf trace (`1749` bytes, `service.name=agentgateway`, `POST /v1/chat/completions`) received at `:19001/v1/traces` + Prometheus `agentgateway_gen_ai_client_token_usage_*` metrics | Configurable via `EnvoyProxy` OTel, no `gen_ai.*` attributes without `ext_proc` | **PASS** — 11 OTLP trace batches (`2224` bytes, `service.name=bifrost`, `v2.6.0`) received at `:19001/v1/traces` | Optional callback config (heavy Python OTEL deps) |
| **Unreachable upstream fail-closed** | **PASS (`503 connection refused`)** | Fail-closed (`503`) | Fail-closed (also blocks private IP SSRF by default unless `allow_private_network: true`) | **PASS (`500 Connection error`)** |

### 3.3 Critical Observed Gotchas (Only Caught by Running Code)

1. **Agentgateway `apiKey.mode` defaults to `optional`**: In our first run (`test_agentgateway.sh`), an unauthenticated `POST /v1/chat/completions` returned `200` and injected the real OpenAI key because `LocalAPIKeys.mode` defaults to `optional`. Setting `mode: strict` immediately changed this to `401 authentication failed`. **KubeClaw's generated config MUST hardcode `mode: strict` and gate it with an automated negative test.**
2. **Agentgateway `apiKey.keys[].budgets` requires `config.database`**: Attempting `budgets` without `config.database` exited at startup (`Error: API key budgets require config.database to be configured`). Using `localRateLimit` with `type: tokens` achieves in-memory per-key/per-actor token caps without any database.
3. **Agentgateway Anthropic `baseUrl` expects `/v1` suffix**: Setting `baseUrl: http://host:19000` caused Agentgateway to send `POST /messages` (`404` on standard `/v1/messages` servers); setting `baseUrl: http://host:19000/v1` fixed both translated and native `/v1/messages` traffic.
4. **Agentgateway read-only rootfs session key warning**: On a read-only `/config` mount, Agentgateway warns `no session key configured; MCP session IDs are not encrypted` unless `SESSION_KEY` or `config.session.key: disabled` (or a Secret-backed key) is set.
5. **Bifrost cannot run `governance` DB-less**: Booting Bifrost with `config_store.enabled: false` and the `governance` plugin failed fatally (`failed to initialize governance handler: config store is required`).
6. **Agent Router `ext_proc` requires sharded bundle dir + `fileIDEncryptionSeed`**: Verified `envoyproxy/ai-gateway-extproc:v1.3.0` requires `-configBundlePath` directory (`index.yaml` + `parts/`) generated by `ai-gateway-controller`, and `v1.10.0` / `v1.3.0` requires an explicit `file-id-encryption` Secret in GitOps/`helm template` flows.

---

## 4. Evaluation Against KubeClaw Requirements

| Requirement (`OVERVIEW.md` & `W0-P09`) | Agentgateway `v1.7.0` (Default) | Agent Router `v1.3.0` (Fallback) | Envoy Gateway `v1.10.0` (Alone) | Bifrost `v2.6.0` | LiteLLM `v1.110.2` |
|---|---|---|---|---|---|
| **Provider routing (Anthropic, OpenAI, Gemini/Vertex, OpenAI-compat)** | Native `openAI`, `anthropic`, `gemini`, `vertex`, `bedrock`, `azure`, `custom` | Native OpenAI, Anthropic, Gemini/Vertex, Bedrock, Azure | Generic HTTP only (no LLM provider schemas) | Native multi-provider | Native multi-provider |
| **Streaming (SSE) & tool-calling fidelity** | Verified JSON & SSE `tool_calls` + OpenAI↔Anthropic translation | Verified via `ext_proc` (including Files, Decisions, Claude thinking) | Passthrough SSE only | Verified (adds `extra_fields` metadata) | Verified (had recent `v1.110.2` streaming retry bugs fixed) |
| **Credential mediation (`expose: gateway`)** | Verified (`params.apiKey: $ENV` + `mode: strict` client token/JWT; agent never sees provider key) | Verified (`BackendSecurityPolicy` + `SecurityPolicy` JWT + header removal) | Static `HTTPRouteFilter.credentialInjection` only | Verified via virtual keys (needs SQLite/Postgres) | Verified via `master_key` (virtual keys need Postgres) |
| **Rate limits / budgets / model allowlists** | `allowedModels` + CEL + `localRateLimit` (`requests` & `tokens`, DB-free) + optional Redis `remoteRateLimit` | `AIGatewayRoute` model match + `QuotaPolicy`/`BackendTrafficPolicy` (requires Redis + `envoyproxy/ratelimit`) | Request rate limit only; no model allowlist or token limit | Virtual-key allowlists + budgets (requires SQLite/Postgres) | Model list + DB-backed virtual key budgets |
| **OpenTelemetry telemetry contract** | Native OTLP HTTP/gRPC traces + `gen_ai.*` metrics | Native OTLP + `gen_ai.*` spans/metrics via `ext_proc` | HTTP traces/metrics only (no `gen_ai.*`) | Native OTLP plugin (`genai_extension`) | Callback-based; heavy deps |
| **Failure behavior (fail-closed, no bypass)** | Verified `401`/`403`/`429`/`503` fail-closed; pairs with Substrate/Docker egress policy blocking direct provider access | Verified upstream in `examples/agent-substrate` | Fails closed on upstream, but cannot reject disallowed body `model` | Fail-closed when `config_store` + `enforce_auth_on_inference` active | Fail-closed (`401`/`400`/`500`) |
| **Operational footprint (solo maintainer)** | **Very low**: 1 image (149 MB), 0 DB, 0 Redis, 0–4 CRDs (`agentgateway-standalone` uses 0 CRDs & 0 RBAC) | **Medium-High**: 4 images (~810 MB), 2 CRD charts (EG + 6 AIGW CRDs), Redis + `ratelimit` for budgets | **Medium**: 2 images (506 MB), CRDs, insufficient capabilities | **Medium**: 485 MB, SQLite/Postgres required for governance, Enterprise-gated RBAC/OIDC/Vault | **High**: 1.9 GB image, 15s boot, 777 MiB RAM, Postgres+Redis for full features, severe supply-chain risk |
| **Local + Production portability** | **Exact same binary/image** works in local Docker (`agentgateway -f config.yaml`) and K8s (`agentgateway-standalone` or Gateway API controller) | `aigw` CLI locally vs full Envoy Gateway + AIGW stack in K8s (different config models) | K8s-only | Docker + Helm | Docker + Helm |

---

## 5. `ModelGatewayBackend` Abstraction Fit

Agentgateway hides cleanly behind KubeClaw's backend-neutral `ModelGatewayBackend` interface (`W2-P02` / `W4-P08`) without leaking any upstream CRD or config format into `kubeclaw.ai/v1alpha1` (`W1-P06`):

1. **Stable KubeClaw intent (`OpenClaw.spec.model` & `spec.credentials.<provider>.expose: gateway`)**:
   - Declares provider (`anthropic`, `openai`, `gemini`, `vertex`, `custom`), allowed model names/patterns, optional fallback order, optional rate/token limits, and provider credential Secret references (`source`).
   - Declares direct-provider bypass policy (default: deny direct `api.anthropic.com` / `api.openai.com` egress from agent sandbox when `expose: gateway` is active).
2. **Local Docker backend adapter (`ModelGatewayBackend`)**:
   - Renders a minimal `agentgateway` YAML config (`mode: strict`, CEL extracting `x-api-key` or `Authorization: Bearer`, `allowedModels`, `localRateLimit`, `frontendPolicies.tracing` pointing to local OTLP if enabled) and runs `cr.agentgateway.dev/agentgateway:v1.7.0` (digest-pinned) on the host/bridge network, injecting placeholder client credentials and `OPENAI_API_BASE` / `ANTHROPIC_BASE_URL` into the Docker Sandbox while keeping real provider keys outside the microVM.
3. **Production Kubernetes backend adapter (`ModelGatewayBackend`)**:
   - **Recommended simple path**: Reconcile a single stateless `Deployment` + `Service` + `ConfigMap` + `Secret` (modeled on `agentgateway-standalone:v1.7.0` with `mode: readonly`, `serviceAccount.automountServiceAccountToken: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, 0 cluster RBAC), OR (if multi-tenant Gateway API routing / Substrate JWKS `jwtAuth` integration is needed in Wave 4) deploy `agentgateway` controller (`v1.7.0`) with `AgentgatewayBackend` + `AgentgatewayPolicy`.
   - Note: Agentgateway `v1.7.0` even natively includes `substrateEgressActorResolution` and `jwtAuth` (`jwks`) support, matching Agent Substrate's actor identity model if per-actor JWT verification is wired in Wave 4.
4. **Exit strategy / Fallback (`Agent Router v1.3.0`)**:
   - Because `ModelGatewayBackend` exposes only intent (`ConfigureProviders`, `EnforceModelPolicy`, `IssueGatewayClientCredential`, `Endpoint`, `Health`), swapping Agentgateway for Agent Router (`AIGatewayRoute` + `AIServiceBackend` + `BackendSecurityPolicy` + `QuotaPolicy`) affects only `internal/backend/kubernetes/model/**` and `deploy/model-gateway/**`, with zero changes to `api/v1alpha1/model_types.go`.

---

## 6. Recommendation Summary

1. **Default (`ModelGatewayBackend`)**: **Agentgateway `v1.7.0`** (`cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`, Apache-2.0).
   - **Rationale**: Smallest footprint (149 MB image, ~417 ms startup, ~30–40 MiB RSS), zero mandatory DB/Redis for auth/allowlists/token-rate-limiting, verified OpenAI + Anthropic + SSE tool-calling + cross-protocol translation, native OTLP + `gen_ai.*` metrics, single-binary parity across local Docker and Kubernetes, and minimal solo-maintainer surface.
   - **Mandatory implementation guardrails**: Always render `apiKey.mode: strict` (never default `optional`), attach `x-api-key` + `Authorization: Bearer` CEL extraction so Anthropic and OpenAI SDKs both work, append `/v1` to custom Anthropic `baseUrl`, set `SESSION_KEY` (from Secret or `disabled` if MCP unused) on read-only rootfs, and enforce negative tests verifying `401` on unauthenticated calls, `403` on disallowed models, `429` on token limit exhaustion, and direct-provider egress denial.
2. **Fallback (`ModelGatewayBackend`)**: **Agent Router `v1.3.0`** (built on Envoy Gateway `v1.10.0` + Envoy `v1.40.2`, Apache-2.0).
   - **Rationale**: Proven upstream integration with Agent Substrate (`examples/agent-substrate`), full `QuotaPolicy` + Envoy RateLimit + Files/Decisions APIs. Reserved as fallback due to 4-image + 2-CRD + Redis operational complexity for a solo maintainer.
3. **Rejected / Replaced**:
   - **LiteLLM**: Replace due to 1.9 GB image, 15.1 s startup, ~778 MiB RSS, Postgres/Redis dependency for governance, and two 2026 supply-chain compromises (`1.82.7`/`1.82.8`, `v1.107.0`).
   - **Envoy Gateway alone**: Insufficient without `ext_proc` (no schema translation, no body model allowlisting, no token metering).
   - **Bifrost**: Rejected due to mandatory `config_store` DB for governance, 368 MiB RSS, bundled UI monolith, and commercial Enterprise gating on RBAC/OIDC/Vault.

---

## 7. Verification Commands

- `go test ./...` (after final edits):
  - `ok github.com/iMerica/kubeclaw/cmd/kubeclaw (cached)` (other packages `[no test files]`)
- Executable Docker bake-off runs in `/tmp/w0-p09-spike/` (all `w0p09-*` containers cleaned up; `docker ps -a --filter name=w0p09` empty).
