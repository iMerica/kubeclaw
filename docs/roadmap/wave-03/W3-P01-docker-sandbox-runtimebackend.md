---
id: "W3-P01"
wave: 3
title: "Docker Sandbox RuntimeBackend"
status: "complete"
priority: "critical"
dependencies:
  - "W2-P08"
agent:
  tier: "economical"
  role: "docker-backend-agent"
parallel_group: "local-runtime"
ownership:
  read:
    - "internal/backend/docker/runtime/**"
  write:
    - "internal/backend/docker/runtime/**"
acceptance:
  - "RuntimeBackend conformance lifecycle tests pass."
  - "Delete semantics are explicit."
verification:
  - "go test ./internal/backend/docker/runtime/..."
deliverables:
  - "internal/backend/docker/runtime/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P01 Docker Sandbox RuntimeBackend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker Sandbox RuntimeBackend.

## Tasks

1. Implement create/start/stop/status/delete lifecycle through supported Docker Sandbox interfaces.
2. Map KubeClaw local target to a sandbox without leaking sbx concepts upstream.
3. Handle missing Docker login/runtime cleanly.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] RuntimeBackend conformance lifecycle tests pass.
- [x] Delete semantics are explicit.

## Verification

```bash
go test ./internal/backend/docker/runtime/...
```

## Handoff

- **Changed files**:
  - `internal/backend/docker/runtime/constants.go`
  - `internal/backend/docker/runtime/runner.go`
  - `internal/backend/docker/runtime/preflight.go`
  - `internal/backend/docker/runtime/backend.go`
  - `internal/backend/docker/runtime/runtime_test.go`
  - `docs/roadmap/wave-03/W3-P01-docker-sandbox-runtimebackend.md`
- **Exact upstream versions / digests used** (per `docs/roadmap/COMPATIBILITY.md` and `ADR-005`):
  - Docker Sandboxes CLI (`sbx`): `>= v0.54.0` (tested against `sbx v0.54.0` `4bec4a5ce093466e54b034146965b143d065dc09`)
  - OpenClaw image: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
  - Docker Sandboxes base `shell` kit (Schema `v3`): `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
- **Commands run and results**:
  - `go test -race -count=1 ./internal/backend/docker/runtime/...`: **PASS** (all unit, security-negative, fail-closed preflight, v3 kit manifest, and `conformance.RunPortableSuite` tests pass with `-race`).
- **Decisions made**:
  - Enforced `C-01` at the `ExecCommandRunner` boundary by invoking `exec.CommandContext(ctx, spec.Bin, spec.Args...)` exclusively and explicitly rejecting shell binaries (`sh`, `bash`, `zsh`, etc.), plus strict regex validation on workload identifiers (`SandboxNameForRef`, `ValidateSandboxName`), mount paths (`ValidateHostDir`), and `@sha256:` digest-pinned image/kit references (`ValidateDigestPinnedRef`).
  - Enforced `ADR-005` create/delete/mount invariants: always `--no-input` on `sbx create`, never `--clone`, always `--force` on `sbx rm`, loopback-only `127.0.0.1:18789` port binding, and explicit `<WS_DIR>` + `<STATE_DIR>:/home/node/.openclaw` mounts (no rootfs overlay for OpenClaw state).
  - Implemented fail-closed `Preflight(ctx)` checking `sbx` binary + semver `>= v0.54.0`, host virtualization (`kern.hv_support=1` on darwin, `/dev/kvm` on linux), `sandboxd` daemon & Docker login (`sbx diagnose --json`), and Locked Down `default-deny-all` baseline policy (`sbx policy ls --json`). `Capabilities(ctx)` and `RuntimeCapabilities()` dynamically reflect actual preflight verification rather than hardcoding `VerifiedSandboxRuntime=true`.
  - Defaulted `SupportsIdleSuspend` to `false` (matching `PortableBaselineCapabilities` and `ADR-005` since `shell` kit PID 1 does not supervise OpenClaw Gateway across `sbx stop`), returning `backend.ErrCapabilityUnsupported` / `intent.ErrCapability` from `Suspend`/`Resume` when false while also supporting `SupportsIdleSuspend=true` (for supervising `v3` kits) and explicit `Stop`/`Start` helpers.
  - Added Schema `v3` `KitManifest` modeling, validation, and YAML rendering (`DefaultOpenClawKitManifest`, `RenderKitManifestYAML`) for custom supervising `v3` kits (`W3-P05`).
- **Unresolved risks**:
  - Live end-to-end `sbx` daemon execution tests could not run inside the restricted sandbox environment (`docker login service unavailable (-50)` / `sandboxd.sock: operation not permitted`); live `sbx` tests remain gated on `W3-P07` on a host with `sandboxd`, Docker login, and hardware virtualization.
  - `SupportsIdleSuspend` remains `false` by default until the supervising `v3` kit is packed and verified in `W3-P05`.
- **Follow-up phase IDs**:
  - `W3-P02`, `W3-P03`, `W3-P04`, `W3-P05`, `W3-P06`, `W3-P07`
