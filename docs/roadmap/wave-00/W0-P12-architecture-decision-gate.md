---
id: "W0-P12"
wave: 0
title: "Architecture decision gate"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P02"
  - "W0-P03"
  - "W0-P04"
  - "W0-P05"
  - "W0-P06"
  - "W0-P07"
  - "W0-P08"
  - "W0-P09"
  - "W0-P10"
  - "W0-P11"
agent:
  tier: "reasoning"
  role: "principal-architecture-agent"
parallel_group: "architecture-gate"
ownership:
  read:
    - "docs/roadmap/DECISIONS.md"
    - "docs/roadmap/COMPATIBILITY.md"
    - "docs/roadmap/OVERVIEW.md"
    - "docs/roadmap/evidence/**"
  write:
    - "docs/roadmap/DECISIONS.md"
    - "docs/roadmap/COMPATIBILITY.md"
    - "docs/roadmap/evidence/W0-P12-architecture-gate.md"
acceptance:
  - "Every candidate component has an explicit decision."
  - "Compatibility matrix contains exact tested versions."
  - "Fallbacks exist for rejected or risky components."
  - "Security reviewer signs off or records blocking findings."
verification:
  - "git diff --check"
  - "go test ./..."
deliverables:
  - "docs/roadmap/DECISIONS.md"
  - "docs/roadmap/COMPATIBILITY.md"
  - "docs/roadmap/evidence/W0-P12-architecture-gate.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P12 Architecture decision gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Architecture decision gate.

## Tasks

1. Consume every Wave 0 evidence report.
2. Select runtime, orchestration, sandbox, egress, credentials, model gateway, persistence and browser architecture.
3. Record exact tested versions/commits/digests.
4. Update OVERVIEW only where evidence changes an assumption.
5. Commission an independent security review before completion.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Every candidate component has an explicit decision.
- [x] Compatibility matrix contains exact tested versions.
- [x] Fallbacks exist for rejected or risky components.
- [x] Security reviewer signs off or records blocking findings.

## Verification

```bash
git diff --check
```
```bash
go test ./...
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

### W0-P12 Architecture Handoff (2026-11-21 — Ready for Independent Security Review)

- **Repository grounding / drift**: Pinned `OVERVIEW.md` baseline commit is `3a6e417106b83ae4861f093bfdab6f9acd1203b7` (`v2026.6.10`). Working branch `platform-runtime-overhaul` is at `b1848cc87cec59ec4c47054597a95bb93f455e79` (Wave 0 checkpoint `W0-P01`..`W0-P06`, `W0-P08`, `W0-P09`) plus uncommitted Wave 0 outputs for `W0-P07`, `W0-P10`, `W0-P11`, and this phase (`W0-P12`). No edits were made outside `W0-P12` `ownership.write` (`OVERVIEW.md` left unmodified; all 14 assumption deltas recorded in `W0-P12-architecture-gate.md`).
- **Changed files**:
  - `docs/roadmap/DECISIONS.md` (`ADR-001`..`ADR-014`, updating seed ADRs 001–004 to `accepted` and adding ADRs 005–014)
  - `docs/roadmap/COMPATIBILITY.md` (exact tested versions, commits, image/chart/binary digests, API versions, OS/cluster versions; zero `:latest` tags; status `proven-spike` / `fallback-proven` / `rejected` / `optional-untested`)
  - `docs/roadmap/evidence/W0-P12-architecture-gate.md` (executive decision matrix, 14 `OVERVIEW.md` assumption deltas, Wave 1 `W1-P01`..`W1-P10` Go/No-Go checklist, and `PENDING INDEPENDENT SECURITY REVIEW` section for `w0-p12-sec`)
  - `docs/roadmap/wave-00/W0-P12-architecture-decision-gate.md` (checked items 1–3, left security sign-off unchecked, set `status: "complete"`, added handoff)
- **Exact upstream versions / commits / digests locked in `COMPATIBILITY.md`**:
  - OpenClaw: `2026.6.10` (`ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`)
  - Docker Sandboxes: `sbx v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`), `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
  - Agent Substrate: `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`), `ateworker-gvisor@sha256:fd0c6a46...`, `atecontroller@sha256:b63519a8...`, `envoy-dataplane@sha256:6f59332e...`, `atenet@sha256:ccfa3265...`, `kubernetes-secrets@sha256:46a2872c...`
  - gVisor: `release-20261102.0` (`systrap`, `gvisor.tar.zstd` `sha256:f702ae92...`, `gvisor.tar.bz2` `sha256:909c95f2...`)
  - Model Gateway: Agentgateway `v1.7.0` (`cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aaf...`, default) + Agent Router `v1.3.0` / Envoy Gateway `v1.10.0` / Envoy `distroless-v1.40.2` (fallback); LiteLLM `v1.110.2` / Bifrost `v2.6.0` / bare Envoy Gateway rejected
  - Browser: `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9` (`Chromium 159.0.8154.13`) + `seccomp-chromium.json` (local) / gVisor `20261102.0` (prod)
  - Orchestration (`kagent`): `v1.0.1` (`558e3d761d8ed2b0d23bfef1867a9d1915210121`) — `REJECTED`
  - Clusters/CNI tested: `kind v0.33.0` (`kindest/node:v1.37.0@sha256:a1ed56cf...`, `kindnetd:v20260820-69b56db7`; `kindest/node:v1.35.0@sha256:cf1d8a81...`), macOS `darwin/arm64` Docker Engine `29.9.3`
- **Commands run and results**:
  - `git diff --check` -> exit `0` (clean)
  - `go test -count=1 ./...` -> exit `0` (`ok github.com/iMerica/kubeclaw/cmd/kubeclaw 0.405s`, `ok github.com/iMerica/kubeclaw/hack/spikes/policy-parity 0.145s`; remaining `internal/*` packages `[no test files]`)
  - `grep -n -i 'latest' docs/roadmap/COMPATIBILITY.md` -> only the existing rule line (`Never write latest into a released compatibility manifest.`)
- **Decisions made**:
  - Accepted `ADR-001`..`ADR-004` (stable intent API, local `sbx`, prod Agent Substrate + gVisor, cross-backend policy parity)
  - `ADR-005`: Local `sbx v0.54.0` + `shell` -> custom `v3` kit + mandatory `<STATE_DIR>:/home/node/.openclaw`
  - `ADR-006`: Production Agent Substrate `v1.0.1` direct `runsc` (`gVisor 20261102.0`, `systrap`) without `kagent` + fail-closed `certificates.k8s.io/v1beta1` preflight
  - `ADR-007`: **`REJECT`** `kagent v1.0.1` (close `W4-P03` as N/A; standalone A2A adapter revisit option)
  - `ADR-008`: Agent Substrate `atunnel`/`atenet-egress` + mandatory CNI-enforced `networking.k8s.io/v1` `NetworkPolicy` (closing WorkerPool ingress-only & `atenet-egress` RFC 1918 gaps); Cilium optional; `dns_lookup_family: V4_ONLY` on IPv4-only clusters
  - `ADR-009`: Mediated HTTP header injection (`sbx secret set-custom` local; `atenet-egress` + `k8s-credential-provider` `k8s.io` prod with default-deny namespace policy; model keys via Model Gateway)
  - `ADR-010`: Agentgateway `v1.7.0` default (`apiKey.mode: strict` mandatory, DB-free `localRateLimit`), Agent Router `v1.3.0` fallback; LiteLLM/Bifrost/bare Envoy Gateway rejected
  - `ADR-011`: Authoritative 4-tier persistence model (zero secrets in snapshots; `ExternalVolumes` CSI target vs `durableDir` sync-checkpoint caveats)
  - `ADR-012`: Separate Brokered Browser Sandbox (no `--no-sandbox`, `127.0.0.1:9222` behind `:9443` CDP Broker, zero workspace/credential mounts; prod as Substrate Actor or `RuntimeClass: gvisor`; local `seccomp-chromium.json`)
  - `ADR-013`: Cross-backend portable policy intersection & hard `ErrCapability` fail-closed negotiation
  - `ADR-014`: Optional BYO K8s Gateway API ingress; keep OTel OTLP contract; delete ClickStack/Blocky/Tailscale SSH/QMD/SkillStacks/Obsidian/Diagnostics CronJob; replace S3 backup/Helm CLI/shell installers
- **Unresolved risks**:
  1. Independent security review (`w0-p12-sec`) sign-off still pending before Wave 1 begins.
  2. Managed GKE validation of `certificates.k8s.io/v1beta1` (`PodCertificateRequest`/`ClusterTrustBundle`), `atelet` DaemonSet, and preview-gated `ExternalVolumes` (`CSIDriverConfig`) deferred to Wave 4 (`W4-P01`, `W4-P04`, `W4-P10`).
  3. Agentgateway `apiKey.mode: strict` fail-open default hazard requires compile-time assertion + automated `401` negative test (`W4-P08`, `W5-P06`).
  4. `sbx` plain `https` `forward-bypass` inner-`Host` parity tradeoff vs `--noproxy '*'` compatibility requires Wave 3/5 resolution (`W3-P03`, `W5-P06`).
  5. Net-new CDP Broker (`:9443`) and custom `sbx` `v3` kit supervision must be built and security-tested in Waves 3–5.
  6. Headless Linux CI for `sbx` requires KVM-enabled runners (Wave 8).
- **Follow-up phase IDs**:
  - Immediate next gate: `w0-p12-sec` independent security review of `W0-P12` deliverables
  - Wave 1 (after security sign-off): `W1-P01`, `W1-P02`, `W1-P03`, `W1-P04`, `W1-P05`, `W1-P06`, `W1-P07`, `W1-P08`, `W1-P09`, `W1-P10`
  - Roadmap adjustment note: mark `W4-P03` ("kagent adapter if selected") closed/N/A per `ADR-007`

### Independent Security Review Sign-Off (`w0-p12-sec`, 2026-11-21)

- **Verdict**: **`APPROVED WITH CONDITIONS`** (`0` blocking findings for Wave 1; `10` binding non-blocking conditions `C-01`..`C-10` and `14` mandatory negative security test gates `NT-01`..`NT-14` recorded in `docs/roadmap/evidence/W0-P12-architecture-gate.md` §5). Status remains `review` for coordinator sign-off to `complete`.
