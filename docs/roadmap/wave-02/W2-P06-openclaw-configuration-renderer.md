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
