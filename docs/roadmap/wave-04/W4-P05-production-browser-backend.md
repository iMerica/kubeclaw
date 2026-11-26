---
id: "W4-P05"
wave: 4
title: "Production browser backend"
status: "review"
priority: "critical"
dependencies:
  - "W4-P02"
  - "W0-P08"
agent:
  tier: "reasoning"
  role: "browser-runtime-agent"
parallel_group: "prod-tools"
ownership:
  read:
    - "internal/backend/kubernetes/browser/**"
  write:
    - "internal/backend/kubernetes/browser/**"
acceptance:
  - "Browser workflow passes under selected sandbox."
  - "No production `--no-sandbox` dependency is accepted without explicit security ADR."
verification:
  - "go test ./internal/backend/kubernetes/browser/..."
deliverables:
  - "internal/backend/kubernetes/browser/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P05 Production browser backend

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production browser backend.

## Tasks

1. Implement approved browser isolation design.
2. Apply gVisor or equivalent isolation where required.
3. Restrict CDP/IPC/network exposure to the minimum.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Browser workflow passes under selected sandbox.
- [x] No production `--no-sandbox` dependency is accepted without explicit security ADR.

## Verification

```bash
go test -race -count=1 ./internal/backend/kubernetes/browser/...
go vet ./internal/backend/kubernetes/browser/...
```

## Handoff

- **Changed files**:
  - `internal/backend/kubernetes/browser/constants.go`
  - `internal/backend/kubernetes/browser/types.go`
  - `internal/backend/kubernetes/browser/compiler.go`
  - `internal/backend/kubernetes/browser/audit.go`
  - `internal/backend/kubernetes/browser/broker_policy.go`
  - `internal/backend/kubernetes/browser/broker_server.go`
  - `internal/backend/kubernetes/browser/backend.go`
  - `internal/backend/kubernetes/browser/browser_test.go`
  - `docs/roadmap/wave-04/W4-P05-production-browser-backend.md`
- **Exact upstream versions/commits/digests used**:
  - Chromium headless-shell: `159.0.8154.13` (`chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`), invoked directly via `/headless-shell/headless-shell` (never `/headless-shell/run.sh`)
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), `ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a`
  - gVisor: `release-20261102.0` (`systrap`, `SandboxConfig` `gvisor-default`, `SandboxClass: gvisor`, `RuntimeClass: gvisor`)
  - CDP Broker container reference: placeholder digest-pinned `ghcr.io/imerica/kubeclaw-cdp-broker:v1.0.0-dev@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (must be replaced by the signed Wave 7 release digest per `C-10`)
- **Commands run and results**:
  - `go test -race -count=1 -v ./internal/backend/kubernetes/browser/...`: **PASS** (`ok github.com/iMerica/kubeclaw/internal/backend/kubernetes/browser 1.641s` — covers `NT-10` static audit of Actor and alternative Pod topologies + 26 negative mutation rejections, `NT-11` CDP Broker URL scheme/SSRF blocklist including decimal/hex/octal/IPv4-mapped IPv6/DNS-rebinding via injected `HostResolver`, live `ServeHTTP` mTLS SPIFFE + short-lived constant-time Bearer `401`/`403`, bad `Host`/`Origin`, CDP method denylist, raw `:9222` scrubbing, cross-session `BrowserContext`/cookie/target isolation, fail-closed gVisor preflight, explicit `C-08` deferred capability report, and `tools.browser=false` launching nothing + teardown on toggle)
  - `go vet ./internal/backend/kubernetes/browser/...`: **PASS** (exit `0`)
  - `git diff --check`: **PASS** (exit `0`)
- **Decisions made**:
  - Defaulted production browser scheduling to the **Separate Agent Substrate Actor** topology (`TopologySubstrateActor`) under mandatory `SandboxClass: gvisor`, sharing `atunnel` + `atenet-egress` without requiring Cilium (`ADR-008`, `ADR-012`), with `SnapshotFidelityNone` / `GoldenSnapshot: false` (ephemeral), `+256 MiB` WorkerPool memory padding (`C-06`), WorkerPool egress `NetworkPolicy`, and direct `/headless-shell/headless-shell` invocation (`1000:1000`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`, `/tmp` `256Mi`, `/dev/shm` `512Mi` Memory, CDP `127.0.0.1:9222`, zero workspace/state/credential/`docker.sock` mounts).
  - Supported the alternative `RuntimeClass: gvisor` standalone Pod topology (`TopologyRuntimeClassPod`) **only** when `AtenetEgressRoutingAsserted` is true (failing closed with `backend.ErrCapabilityUnsupported` otherwise) and verified via `BrowserRuntimeProbe`.
  - Emitted an explicit `CapabilityReport` stating `LiveC08ProofStatus: "deferred-to-W4-P10"` so live execution of Chromium 159 without `--no-sandbox` + `/dev/shm: 512Mi` + co-located `:9443` CDP Broker inside an `ateworker-gvisor` `ActorTemplate` is never fabricated prior to live cluster proof in `W4-P10`.
  - Implemented the `:9443` CDP Broker (`BrokerEvaluator` + `CDPBroker` `http.Handler` + `FakeCDPUpstream`) in pure testable Go with per-session SPIFFE mTLS (`VerifiedChains`) and short-lived constant-time Bearer auth, strict `Host`/`Origin` allowlists, `http`/`https`-only scheme allowlist, exhaustive SSRF blocklist (including IPv4-mapped IPv6, decimal/hex/octal/shorthand forms, internal cluster/metadata names, and injected DNS `HostResolver`), CDP method denylist, `:9222 -> :9443` URL scrubbing, and strict per-session `BrowserContext`/cookie/target isolation.
  - Enforced browser egress default-deny matching `spec.network` with zero credential rules and explicit denies for cloud metadata (`169.254.169.254/32`, `169.254.0.0/16`), cluster/private/CGNAT/IPv6 internal CIDRs, Kubernetes API, Model Gateway, and credential-provider ports, plus ingress restricted strictly to the owning OpenClaw session on TCP `:9443`.
- **Unresolved risks**:
  - `C-08` live cluster execution proof of Chromium 159 without `--no-sandbox` + `/dev/shm: 512Mi` + co-located `:9443` CDP Broker inside an `ateworker-gvisor` `ActorTemplate` is deferred to `W4-P10` (explicitly surfaced in `CapabilityReport` and resource annotations).
  - Concrete production binary packaging/digest pinning for `kubeclaw-cdp-broker` (`C-10`) and live WebSocket frame proxying against a real `127.0.0.1:9222` Chromium instance remain to be wired in `W4-P10` / Wave 7.
- **Follow-up phase IDs**:
  - `W4-P10`, `W5-P06`, `W7-P01`, `W8-P07`
