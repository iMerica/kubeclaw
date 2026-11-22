---
id: "W0-P09"
wave: 0
title: "Model gateway bake-off"
status: "complete"
priority: "high"
dependencies:
  - "W0-P01"
agent:
  tier: "economical"
  role: "gateway-research-agent"
parallel_group: "gateway-spikes"
ownership:
  read:
    - "hack/spikes/model-gateway/**"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/evidence/W0-P09-model-gateway.md"
acceptance:
  - "Recommendation cites executable evidence where practical."
  - "Maintenance cost is explicit."
  - "The chosen gateway can be hidden behind ModelGatewayBackend."
verification:
  - "go test ./..."
deliverables:
  - "docs/roadmap/evidence/W0-P09-model-gateway.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P09 Model gateway bake-off

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Model gateway bake-off.

## Tasks

1. Compare the current LiteLLM path with current Envoy AI/Envoy Gateway capabilities and other credible options.
2. Test provider routing, streaming, auth, credential handling, rate limits, telemetry and failure behavior.
3. Measure operational footprint and dependency count.
4. Recommend a default and fallback. Do not preserve LiteLLM by inertia.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Recommendation cites executable evidence where practical.
- [x] Maintenance cost is explicit.
- [x] The chosen gateway can be hidden behind ModelGatewayBackend.

## Verification

```bash
go test ./...
```

## Handoff

- **changed files**:
  - Created `docs/roadmap/evidence/W0-P09-model-gateway.md`
  - Updated `docs/roadmap/wave-00/W0-P09-model-gateway-bake-off.md` (acceptance checklist, `## Handoff`, `status: "review"`)
- **exact upstream versions/commits used**:
  - Repo baseline: `3a6e417106b83ae4861f093bfdab6f9acd1203b7` (no tracked drift; untracked `docs/roadmap/`, `roadmap/`, `hack/spikes/` present in working tree)
  - Agentgateway `v1.7.0` (`cr.agentgateway.dev/agentgateway:v1.7.0` `sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b`, `cr.agentgateway.dev/controller:v1.7.0` `sha256:87c1363bf0cbc7fdb375866e592294114c8763097d2d0c9fc45fcb1fe00a4ab8`, charts `agentgateway-standalone:v1.7.0`, `agentgateway:v1.7.0`, `agentgateway-crds:v1.7.0`; Apache-2.0)
  - Agent Router `v1.3.0` (`envoyproxy/ai-gateway-controller:v1.3.0` `sha256:10849676ab2b9015d456a30ec4c56e3b974f601116714adf63a5a45fe80564a0`, `envoyproxy/ai-gateway-extproc:v1.3.0` `sha256:6df5c4eb99ede8a6e6f774bb2af543bf18dd7f557c222c1c0001f2d3cf30d8fe`, charts `ai-gateway-helm:v1.3.0`, `ai-gateway-crds-helm:v1.3.0`; Apache-2.0)
  - Envoy Gateway `v1.10.0` (`envoyproxy/gateway:v1.10.0` `sha256:c2243d43518bed91d3ed8c2db849a4b7a14ac9b96eb019f2ab104bb1ca8572b1`, `envoyproxy/envoy:distroless-v1.40.2` `sha256:09ca6f2140a61ad8df11779a4a30d52b48433d444466328494f9188c9c35eded`; Apache-2.0)
  - Bifrost `v2.6.0` (`maximhq/bifrost:latest` `sha256:5968d007ba4f74ee01bc4ceb071decb9927a0b7bb43dbb9072208f75e2d522e3`, Apache-2.0 OSS / commercial Enterprise)
  - LiteLLM `v1.110.2` (`ghcr.io/berriai/litellm:v1.110.2` `sha256:ef798594ca3db8d81bad2e1439f536f49b71fe095ee9f20416f5e149b4e22035`, chart `1.110.2`; baseline in chart `1.81.13` / `main-v1.61.0`; MIT / commercial `enterprise/LICENSE`)
- **commands run and results**:
  - `git rev-parse HEAD` -> `3a6e417106b83ae4861f093bfdab6f9acd1203b7`; `git diff --exit-code` -> exit 0
  - Docker bake-off against local mock OpenAI + Anthropic + OTLP server (`/tmp/w0-p09-spike/`):
    - Agentgateway `v1.7.0`: 149 MB image, 417.4 ms ready, 29.28 MiB idle / 39.55 MiB post-load RSS; verified `401` on missing/bad key with `mode: strict`, `403` on disallowed model, `200` on OpenAI/Anthropic JSON & SSE `tool_calls` + cross-protocol translation, `429` on RPM and DB-free TPM (`localRateLimit` `type: tokens`), `503` fail-closed on unreachable upstream, OTLP `/v1/traces` emission (1749-byte protobuf) + `agentgateway_gen_ai_client_token_usage_*` Prometheus metrics.
    - LiteLLM `v1.110.2`: 1.9 GB image, 15,131.4 ms ready, 662.5 MiB idle / 777.6 MiB post-load RSS; verified `401`/`400`/`200`/`500`.
    - Bifrost `v2.6.0`: 485 MB image, 368.2 MiB idle / 353.3 MiB post-load RSS; failed to boot governance DB-less (`config store is required`); with SQLite enabled verified `401`/`403`/`200` and OTLP traces, though `request_max_limit: 6` did not trigger `429` in 9 requests.
    - Envoy `distroless-v1.40.2`: 170 MB image (810 MB combined in full Agent Router stack), 653.7 ms ready, 55.85 MiB idle / 57.59 MiB post-load RSS; verified header injection, SSE passthrough, and `429` local request rate limit (no LLM translation or token limiting without `ext_proc` + Redis).
  - `docker rm -f ...` + `docker ps -a --filter name=w0p09` -> empty (all spike containers removed).
  - `go test ./...` -> `ok github.com/iMerica/kubeclaw/cmd/kubeclaw` (all other packages `[no test files]`).
- **decisions made**:
  - **Default**: **Agentgateway `v1.7.0`** (Apache-2.0, Rust).
  - **Fallback**: **Agent Router `v1.3.0`** (Envoy AI Gateway, Apache-2.0, Go).
  - **Replace / Reject**: Baseline **LiteLLM** (`1.81.13`/`v1.110.2`), **Envoy Gateway alone** (insufficient without `ext_proc`), and **Bifrost** (`v2.6.0`).
- **unresolved risks**:
  - Agentgateway `llm.policies.apiKey.mode` defaults to `optional` if omitted; Wave 4/Wave 5 must hardcode `mode: strict` and enforce an automated unauthenticated negative test.
  - Persistent multi-replica token/cost budgets (`apiKey.keys[].budgets` or `remoteRateLimit`) require `config.database` or Redis if deployed across >1 replica; single-replica `localRateLimit` (`type: tokens`) works DB-free.
  - Gemini / Vertex AI and AWS Bedrock paths were verified in schema/CRDs (`v1.7.0`), not against live cloud provider endpoints in this offline mock spike.
- **follow-up phase IDs**:
  - `W0-P12` (Architecture decision gate)
  - `W1-P06` (Model governance schema)
  - `W2-P02` (Backend interfaces and registry — `ModelGatewayBackend`)
  - `W4-P08` (Production model gateway backend)
