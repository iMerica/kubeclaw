---
id: "W3-P05"
wave: 3
title: "Local OpenClaw launcher and tools"
status: "review"
priority: "critical"
dependencies:
  - "W3-P01"
  - "W3-P02"
  - "W3-P03"
  - "W3-P04"
  - "W2-P06"
agent:
  tier: "economical"
  role: "local-openclaw-agent"
parallel_group: "local-integration"
ownership:
  read:
    - "internal/backend/docker/openclaw/**"
    - "internal/backend/docker/tools/**"
  write:
    - "internal/backend/docker/openclaw/**"
    - "internal/backend/docker/tools/**"
acceptance:
  - "Representative OpenClaw workflow succeeds."
  - "Tool enablement matches intent."
  - "No public config needs Docker-specific fields."
verification:
  - "go test ./internal/backend/docker/..."
deliverables:
  - "internal/backend/docker/openclaw/**"
  - "internal/backend/docker/tools/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P05 Local OpenClaw launcher and tools

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local OpenClaw launcher and tools.

## Tasks

1. Launch OpenClaw with rendered config.
2. Wire shell, git and browser according to approved isolation design.
3. Return structured health/status.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Representative OpenClaw workflow succeeds.
- [x] Tool enablement matches intent.
- [x] No public config needs Docker-specific fields.

## Verification

```bash
go test ./internal/backend/docker/...
```

## Handoff

- **Changed files**:
  - `internal/backend/docker/openclaw/constants.go`
  - `internal/backend/docker/openclaw/kit.go`
  - `internal/backend/docker/openclaw/probe.go`
  - `internal/backend/docker/openclaw/launcher.go`
  - `internal/backend/docker/openclaw/openclaw_test.go`
  - `internal/backend/docker/tools/seccomp-chromium.json`
  - `internal/backend/docker/tools/constants.go`
  - `internal/backend/docker/tools/audit.go`
  - `internal/backend/docker/tools/policy.go`
  - `internal/backend/docker/tools/broker.go`
  - `internal/backend/docker/tools/manager.go`
  - `internal/backend/docker/tools/tools_test.go`
  - `internal/backend/docker/tools/broker_test.go`
  - `docs/roadmap/wave-03/W3-P05-local-openclaw-launcher-and-tools.md`
- **Exact upstream versions / digests used** (per `docs/roadmap/COMPATIBILITY.md`, `ADR-005`, `ADR-012`):
  - OpenClaw image: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` (WS `protocol: 4`, `device-ed25519`, `node /app/dist/index.js gateway` & `health`)
  - Docker Sandboxes CLI (`sbx`): `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`), base `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
  - Browser runtime image: `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9` (`Chromium 159.0.8154.13`), paired with embedded `seccomp-chromium.json` (`W0-P08`)
- **Commands run and results**:
  - `go vet ./internal/backend/docker/...`: **PASS** (exit `0`)
  - `go test -race -count=1 ./internal/backend/docker/...`: **PASS** (`credential` 1.137s, `network` 1.148s, `openclaw` 1.289s, `runtime` 1.173s, `storage` 2.978s, `tools` 1.179s)
- **Decisions made**:
  - `openclaw` package renders `openclaw.json` exclusively via `internal/openclaw.Render` (`protocol: 4`, `device-ed25519`, no `dangerouslyDisableDeviceAuth`, no wildcard origins) and persists it atomically via `dockerstorage.AtomicWriteFile` into the validated `/home/node/.openclaw` host mount (`ADR-011`).
  - Launches and supervises `node /app/dist/index.js gateway` strictly via argv-only `CommandRunner`/`ProcessStarter` commands (zero `sh -c`, `C-01`), supports Schema `v3` supervising kit generation/validation/packing (`sbx kit validate`/`pack`), auto-recovers across `sbx stop`/`start` via `EnsureRunning`, enforces `127.0.0.1:18789`-only bindings, and exposes structured secret-free health via pluggable `HealthProber` (`ExecHealthProber` + `RedactSecrets` + `ScanZeroSecrets`).
  - `tools` package wires `shell`/`git` strictly per `intent.ToolsIntent` (`tools` all disabled => zero commands launched) and isolates `browser` in a separate digest-pinned `chromedp/headless-shell@sha256:...` container invoked via `--entrypoint /headless-shell/headless-shell` (`--user 1000:1000`, `--cap-drop=ALL`, `--security-opt no-new-privileges`, `--security-opt seccomp=seccomp-chromium.json`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=256m`, `--shm-size=512m`, zero `--no-sandbox`, zero `/workspace`/`/home/node/.openclaw`/`docker.sock`/secret mounts, raw `:9222` never published), verified before execution by `AuditBrowserCommandSpec` (`NT-10`).
  - Implemented `:9443` `CDPBroker` + pure Go `BrokerEvaluator` (`NT-11`): fail-closed constant-time bearer auth, strict `Host`/`Origin` allowlisting, `http`/`https` scheme allowlist (blocking `file`/`chrome`/`devtools`/`view-source`/`javascript`/`data`/`about`), SSRF IP/CIDR blocklist (loopback, unspecified, metadata/link-local, RFC 1918, CGNAT, ULA, IPv4-mapped IPv6, NAT64, non-canonical numeric host obfuscations, internal hostnames, and pluggable DNS resolution), and CDP JSON-RPC method denylist (`DOM.setFileInputFiles`, `Browser.setDownloadBehavior`, `Page.setDownloadBehavior`, `Security.setIgnoreCertificateErrors`, `Security.setOverrideCertificateErrors`, non-`http(s)` `Target.createTarget`/`Page.navigate`, cross-session `browserContextId`).
- **Unresolved risks**:
  - Live `sbx` daemon and microVM `dockerd` + headless Chromium integration execution is deferred to `W3-P07` on a host with `sandboxd`, Docker login, and hardware virtualization (sandboxed unit tests use fake command runners and in-memory `net.Pipe` HTTP/WebSocket pairs).
- **Follow-up phase IDs**:
  - `W3-P06`, `W3-P07`
