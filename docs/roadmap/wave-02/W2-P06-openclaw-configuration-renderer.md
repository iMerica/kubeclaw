---
id: "W2-P06"
wave: 2
title: "OpenClaw configuration renderer"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P03"
  - "W1-P09"
agent:
  tier: "economical"
  role: "config-renderer-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "internal/openclaw/**"
  write:
    - "internal/openclaw/**"
acceptance:
  - "Renderer produces deterministic config."
  - "No wildcard origin or disabled device-auth default is inherited without explicit ADR."
verification:
  - "go test ./internal/openclaw/..."
deliverables:
  - "internal/openclaw/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P06 OpenClaw configuration renderer

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

OpenClaw configuration renderer.

## Tasks

1. Render OpenClaw application config from KubeClaw intent.
2. Remove dangerous defaults from current config unless explicitly justified.
3. Do not embed durable provider secrets.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Renderer produces deterministic config.
- [x] No wildcard origin or disabled device-auth default is inherited without explicit ADR.

## Verification

```bash
go test ./internal/openclaw/...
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

- **changed files**:
  - `internal/openclaw/config.go`
  - `internal/openclaw/config_test.go`
  - `docs/roadmap/wave-02/W2-P06-openclaw-configuration-renderer.md`
- **exact upstream versions/commits used**:
  - OpenClaw `2026.6.10` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052...`, WS `protocol: 4`, Ed25519 device auth)
  - Baseline branch `platform-runtime-overhaul`
- **commands run and results**:
  - `go test -race -count=1 ./internal/openclaw/...` — PASS (`ok github.com/iMerica/kubeclaw/internal/openclaw 1.255s`)
  - `go test -count=1 ./...` — PASS (all packages green)
- **decisions made**:
  - Hardcoded `gateway.mode: "local"`, `gateway.bind: "lan"`, `gateway.protocol: 4`, `gateway.auth.mode: "device-ed25519"`, `requireDeviceIdentity: true`, and `tokenEnvVar: "OPENCLAW_GATEWAY_TOKEN"`.
  - Intentionally omitted `gateway.host` and `dangerouslyDisableDeviceAuth`; `ValidateRenderedJSON` rejects both if present anywhere in JSON.
  - Enforced fail-closed validation on `AllowedOrigins` (rejecting `"*"` and wildcards, requiring explicit `http`/`https` origins without paths/userinfo) and endpoints (rejecting non-http(s), userinfo, raw CDP `:9222`, `--no-sandbox`, and secret-like literals).
  - Sorted and deduplicated `AllowedOrigins` and `AllowedModels` while preserving `Fallbacks` order for deterministic JSON + SHA-256 output.
- **unresolved risks**:
  - None for the renderer itself; runtime injection of `OPENCLAW_GATEWAY_TOKEN` and `KUBECLAW_MODEL_GATEWAY_TOKEN` per actor is owned by Wave 3/4 runtime adapters (`C-04`, `C-05`).
- **follow-up phase IDs**:
  - `W3-P05`, `W4-P02`, `W4-P05`, `W4-P08`

## Revision 1 (W3-P07 prerequisite)

Reopened for the W3-P05 acceptance carry-item: OpenClaw must authenticate to the browser broker.

| Item | Fix | Test |
|---|---|---|
| Typed bearer field | `browser.brokerAuth {header: "Authorization", scheme: "Bearer", tokenEnvVar}` rendered whenever `tools.browser` and a broker endpoint are set. `RenderOptions.BrowserBrokerTokenEnvVar` defaults to `KUBECLAW_BROWSER_BROKER_TOKEN`. | `TestW3P07BrokerAuthRenderedByReference` |
| Reference only, never literal | Env name must match `^[A-Z_][A-Z0-9_]{0,127}$` and not look like a secret; the error never echoes the value. Rendered JSON contains no `kc-cdp-`/`kc-ph-` material. | `TestW3P07BrokerTokenNeverLiteral` (token, `Bearer <token>`, placeholder, `$VAR`, `${VAR}`, lowercase, whitespace) |
| Static validator | `ValidateRenderedJSON` requires `brokerAuth` iff `brokerEndpoint`, exact header/scheme, valid env ref, and no other keys (no inline `token`/`value`). | `TestW3P07ValidateRenderedBrokerAuth` |

Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/openclaw/...` PASS; `go test ./internal/conformance/...` PASS.

Carry-item (outside ownership): `internal/backend/docker/openclaw` `TestRev3BrokerEndpointAndNoTokenInConfig` now fails because it forbids the strings `Bearer` and `BROKER_TOKEN` anywhere in openclaw.json. The launcher owner should narrow that assertion to `kc-cdp-`/`kc-ph-` token material. Upstream OpenClaw consuming `browser.brokerAuth` is unverified; confirm in W3-P07.

## Orchestrator acceptance, W3-P07 prerequisite (2026-11-27)

Independent review of the W3-P07 prerequisite revision(s): **PASS** (after orchestrator-applied W3-P03 Revisions 2-3). Status set to `complete`.

Carried to W3-P07 (live): verify the sbx v0.54 proxy refuses destinations resolving to loopback or the host gateway (DNS rebinding); verify OpenClaw honours `browser.brokerAuth`; verify a network-only broker rule lets the WebSocket upgrade through the sbx proxy; composer sets network `BrowserBrokerEndpointFunc` and applies policy after tools reconcile. Non-blocking: `EnableCIDRs` allows host-gateway/RFC 1918; credential table-text prune fallback skips a whole line that mentions the reserved env.

## Revision 2 (ADR-015 / B3)

Reopened for W3-P07 blocker B3: OpenClaw 2026.6.10 rejected `models`, `agents`, `tools`, `gateway` and `gateway.auth` (`docs/roadmap/evidence/W3-P07-local-e2e.md`). The renderer is re-derived from the pinned schema captured at `internal/openclaw/testdata/openclaw-2026.6.10.schema.json` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052...`).

| Finding | Fix | Test |
|---|---|---|
| B3 gateway/auth: `device-ed25519`, `protocol`, `requireDeviceIdentity`, `tokenEnvVar` do not exist | `gateway` = `mode/bind/port/auth/controlUi` only. `gateway.auth` = `{mode: "token", token: {source: "env", provider: "kubeclaw", id: "OPENCLAW_GATEWAY_TOKEN"}}`. `secrets.providers.kubeclaw` = env provider with an explicit allowlist (`OPENCLAW_GATEWAY_TOKEN`, plus `KUBECLAW_MODEL_GATEWAY_TOKEN` when the Model Gateway is used). Control UI device identity stays on because `controlUi.dangerouslyDisableDeviceAuth`, `allowInsecureAuth` and host-header fallback are never rendered and are rejected. | `TestB3RenderShape`, `TestB3ValidateRenderedJSONNegative/{inline_token_literal,token_file_source,token_exec_source,token_undeclared_provider,token_wrong_id,token_extra_key,token_missing,auth_mode_none,auth_mode_trusted_proxy,auth_allowTailscale,gateway_protocol,gateway_trustedProxies,controlui_*,secrets_*}` |
| B3 models: only `mode/providers/pricing` | Model Gateway required: `models.mode: "replace"` (no built-in direct provider); one `providers.<provider>` entry per referenced provider (primary, allowed, fallbacks) with `baseUrl` = gateway endpoint, `api` adapter, `apiKey` env SecretRef `KUBECLAW_MODEL_GATEWAY_TOKEN`, `models[{id,name}]`. Gateway required without an endpoint fails closed. Unsafe direct egress: `mode: "merge"`, provider entry only for an explicit `model.baseURL`; `custom` without a baseURL fails closed. Unknown providers fail closed. | `TestB3RenderShape`, `TestB3RenderFailsClosed/*`, `TestB3ValidateRenderedJSONNegative/{apikey_*,provider_*,models_mode_bad}` |
| B3 agents: only `defaults/list` | `agents.defaults.model = {primary, fallbacks}` (`provider/model`), `agents.defaults.models` allowlist (only when `allowedModels` is set; includes primary and fallbacks), `agents.defaults.maxConcurrent` = `scale.maxSessions`. Name, namespace, target, isolation and persistence are not OpenClaw config and are no longer rendered (runtime-enforced). | same |
| B3 tools: top-level shape invalid | `tools.deny` only: `group:runtime` when shell is off, `browser` when browser is off (tool ids read from the pinned image). Git is not an OpenClaw tool (it runs via exec); explicit `git: true` with `shell: false` fails closed. `git: false` with shell on is enforced by the tool kit and network policy, not by openclaw.json. | `TestB3ToolsDenyMapping`, `TestB3RenderFailsClosed/explicit_git_without_shell`, `TestB3ValidateRenderedJSONNegative/tools_*` |
| B3 browser: strict, no `brokerEndpoint`/`brokerAuth` | `browser = {enabled, cdpUrl, attachOnly: true, noSandbox: false}`; disabled renders only `enabled: false`. New `RenderOptions.BrowserCDPURL` (legacy `BrowserBrokerEndpoint` is an alias; both set and different fails). `ValidateCDPURL` (http/https, host, no userinfo, query, fragment, escapes, traversal, raw 9222) never echoes the URL, since it carries the ADR-015 capability. | `TestB3CDPURLRejectedWithoutEcho/*`, `TestB3ValidateRenderedJSONNegative/browser_*` |
| Validation | `ValidateRenderedJSON` is closed-world: every key outside the rendered subset is rejected, per path, plus the existing secret-literal and `--no-sandbox` walk. | `TestB3ValidateRenderedJSONNegative/*`, `TestValidateRenderedJSONRejectsInsecureConfigs` |
| Schema conformance | No JSON Schema library in go.mod, so `schema_test.go` has a focused structural validator (type/const/enum/pattern/minLength/min/max/properties/required/additionalProperties/propertyNames/items/anyOf/oneOf) run against the captured schema for every render variant, with a non-vacuity check on the legacy shapes. Live: `KUBECLAW_LIVE_DOCKER=1` runs `docker run --rm --network none --entrypoint node <pinned image> /app/dist/index.js config validate --json` per variant plus a negative control. | `TestRenderedConfigMatchesPinnedSchema`, `TestPinnedSchemaRejectsLegacyRender`, `TestLiveOpenClawConfigValidate` (live PASS, 5/5 incl. negative control) |

Compatibility: exported `BrowserBrokerAuthConfig`, `DefaultBrowserBrokerTokenEnvVar`, `BrowserBrokerAuthHeader/Scheme`, `RequiredGatewayProtocol`, `RequiredDeviceAuthMode`, `Config.Gateway.Protocol`, `Auth.RequireDeviceIdentity`, `Auth.TokenEnvVar`, `Browser.BrokerEndpoint`, `Browser.BrokerAuth` still compile; the struct fields are `json:"-"` mirrors and are not serialized. `broker_auth_test.go` (Revision 1) is removed: header broker auth cannot be expressed.

Behaviour change for `internal/backend/kubernetes/substrate`: `TestC04ZeroSharedSecretsInGoldenTemplatesNT09AndHardenedOpenClawConfig` unmarshals openclaw.json and expects `protocol: 4` and `auth.mode: device-ed25519`; it now sees `token` and `Protocol: 0` and fails. The production renderer output also no longer carries `brokerAuth`, so the production broker needs the capability URL scheme too (W4 owner). `internal/backend/kubernetes/browser` tests pass.

Verification: `go build`, `go vet`, `go test -race -count=1 ./internal/openclaw/...` PASS; `KUBECLAW_LIVE_DOCKER=1 go test -run Live ./internal/openclaw/` PASS; `go test ./internal/conformance/...` PASS.

## Orchestrator acceptance, W3-P07 blocker + ADR-015 revisions (2026-11-27)

Combined independent W3 review: **PASS** (after orchestrator-applied W3-P03 Revision 6 NAT64 blocks). Orchestrator also made the W3-P01 post-start and post-409 re-inspect fail closed (`runtime/backend.go`; tests pass). Status set to `complete`.

Carried to W3-P07 rerun (non-blocking): browser-sandbox inspect decode should require `secrets`/`host_mounts` keys present; preflight wildcard check misses `0.0.0.0/0` and `::/0`; `forbiddenBrowserAllow` misses bracketed IPv4-mapped and numeric loopback forms; `ValidateCDPURL` should require the `/s/kc-ph-<64hex>/` path when the browser is enabled; capability at rest in openclaw.json; Docker Hub pull window; Chromium trust of the sbx proxy CA for HTTPS.
