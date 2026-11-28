---
id: "W4-P10"
wave: 4
title: "Production backend end-to-end gate"
status: "complete"
priority: "critical"
dependencies:
  - "W4-P03"
  - "W4-P04"
  - "W4-P05"
  - "W4-P06"
  - "W4-P07"
  - "W4-P08"
  - "W4-P09"
agent:
  tier: "reasoning"
  role: "integration-agent"
parallel_group: "prod-gate"
ownership:
  read:
    - "test/e2e/production/**"
    - "docs/roadmap/evidence/**"
  write:
    - "test/e2e/production/**"
    - "docs/roadmap/evidence/W4-P10-production-e2e.md"
acceptance:
  - "Production E2E suite passes."
  - "Required security invariants are proven."
  - "COMPATIBILITY.md is updated."
verification:
  - "go test ./test/e2e/production/..."
deliverables:
  - "test/e2e/production/**"
  - "docs/roadmap/evidence/W4-P10-production-e2e.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W4-P10 Production backend end-to-end gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Production backend end-to-end gate.

## Tasks

1. Deploy to the supported reference cluster.
2. Exercise OpenClaw lifecycle, policy, credentials, storage, browser, model gateway and failure recovery.
3. Capture exact component versions and cluster details.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Production E2E suite passes. (Offline composed suite and conformance PASS; live gate FAIL with blockers E1, E2, B1-B4, F1, F3, F4, F7, F8, F9.)
- [ ] Required security invariants are proven. (Partially: see the evidence doc, section 4.)
- [x] COMPATIBILITY.md is updated.

## Verification

```bash
go test ./test/e2e/production/...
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

## Handoff (2026-11-27)

Evidence: `docs/roadmap/evidence/W4-P10-production-e2e.md`.

- **Changed files**: `test/e2e/production/composer.go`, `composer_test.go`, `live_helpers_test.go`, `live_actor_test.go`, `live_gate_test.go`, `live_browser_test.go`; `docs/roadmap/evidence/W4-P10-production-e2e.md`; `docs/roadmap/COMPATIBILITY.md`; this doc.
- **Upstream versions**: Agent Substrate `v1.0.1` (live digests in the evidence doc), gVisor `release-20261102.0`, Kubernetes `v1.37.0`, kindnetd `v20260820-69b56db7`, containerd `v2.3.4`, agentgateway `v1.7.0`, Chromium headless-shell `@sha256:381353d3...`, busybox `1.37.0@sha256:a7dbc319...`.
- **Commands and results**:
  - `go vet ./test/e2e/production/...`: PASS
  - `go test -count=1 ./test/e2e/production/...` and `-race`: PASS (live tests skip without `KUBECLAW_LIVE_KIND=1`)
  - `go test -count=1 ./internal/conformance/...`: PASS
  - `KUBECLAW_LIVE_KIND=1 KUBECLAW_KUBECTL_ATE=... go test -run TestLiveKindProductionGate`: FAIL (8 PASS, 3 SKIP as BLOCKED; parent errors on the network refusal and the gateway crash loop)
  - `KUBECLAW_LIVE_KIND=1 ... -run TestLiveKindBrowserB1UnderGVisor`: FAIL (B3/F8)
- **Decisions**:
  - The composer derives storage and credential snapshot settings from the runtime config, so C-03 has one source of truth.
  - In `SkipRuntime` mode (no live SubstrateClient) a failed preflight is recorded and emitted, and only runtime provisioning is gated; the substrate backend still re-checks preflight in `Ensure`.
  - Checks that need the KubeClaw EgressPolicy are skipped with a `BLOCKED` reason instead of being weakened; no `Unsafe*` option is used live.
  - Harness substitutes (kubectl-ate provisioning, probe Actor, durableDir FIFO dir, stand-in gateway listener) are listed in the evidence doc.
- **Unresolved risks / blockers (owner reopening needed)**: E1, E2 (environment, need user approval to change Substrate install config or node sysctls); B1 W4-P02, B2 W4-P04, B3 W4-P05, B4 W4-P07 (no live clients); F1 W4-P01 (system-roots CTB false negative); F3, F4, F9 W4-P08 (client key Secret, readiness, CEL rejected by agentgateway); F7 W4-P02/P04/P07 (no `SNAPSHOT_FIDELITY_NONE` upstream); F8 W4-P05 (no runAsUser in ateapi SecurityContext). Rev 4 live check 4 (kill object store) was not run because it requires stopping rustfs.
- **Follow-up phase IDs**: reopen W4-P01, W4-P02, W4-P04, W4-P05, W4-P07, W4-P08; then rerun W4-P10. W5-P06 depends on the same live paths.

## Scope (ADR-017, 2026-11-27)

This gate is a smoke gate. It passes on: start the workload; default deny holds; one allow rule works; one mediated credential works without the workload seeing the real value; restart with persistence; delete cleans up (plus, for W4-P10, the workload runs under gVisor and COMPATIBILITY.md is updated). Other live checks are opt-in: record their results, but they do not block completion. Non-blocking findings go to `docs/roadmap/evidence/W3-W4-backlog.md`.
