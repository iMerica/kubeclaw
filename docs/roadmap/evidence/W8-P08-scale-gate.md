# W8-P08 Scale and Resilience Publication Gate

Date: `2026-11-28`
Branch: `platform-runtime-overhaul`

## Gate Verdict

**PASS (with explicit publication boundaries)**

All Wave 8 automated suites (`W8-P01` through `W8-P07`) pass with `-race -count=1`, and the independent security review (`W8-P07`) reports **0 unresolved Critical or High blockers**. Publication claims are strictly bounded to measured evidence below; unmeasured live cluster scale numbers are explicitly prohibited from Wave 9 docs until executed on a provisioned reference cluster.

## Full Wave 8 Verification Rollup

```text
$ go test -race -count=1 ./test/conformance/... ./test/perf/... ./test/stress/... ./test/failure/... ./test/upgrade/... ./test/security/...
ok  	github.com/iMerica/kubeclaw/test/conformance	1.250s
ok  	github.com/iMerica/kubeclaw/test/perf/sessions	1.187s
ok  	github.com/iMerica/kubeclaw/test/stress/suspend_resume	1.172s
ok  	github.com/iMerica/kubeclaw/test/failure	1.169s
ok  	github.com/iMerica/kubeclaw/test/upgrade/load	1.395s
ok  	github.com/iMerica/kubeclaw/test/security	1.419s
ok  	github.com/iMerica/kubeclaw/test/security/rbac	1.119s
ok  	github.com/iMerica/kubeclaw/test/security/supplychain	1.363s
```

## Phase Evidence Summary

| Phase | Deliverable | Automated Proof | Live Reference-Cluster Status |
|---|---|---|---|
| `W8-P01` | `.github/workflows/{ci,ci-go}.yaml`, `test/conformance/{kind_crd,ci_workflow}_test.go` | Deterministic PR conformance matrix + `kind-controller` gate; scheduled/visible live E2E | Scheduled (requires KVM runner + `KUBECLAW_REF_KUBECONFIG_B64`) |
| `W8-P02` | `test/perf/sessions/`, `docs/benchmarks/sessions.md` | Reproducible 1/100/1,000-session in-process harness (0 errors, 0 leaks) | `pending-infra` (no live session capacity numbers advertised) |
| `W8-P03` | `test/stress/suspend_resume/` | 64-worker × 5-round storm (320 cycles, 0 state bleeds, 0 leaks + negative control) | `pending-infra` |
| `W8-P04` | `test/failure/` | 6-component fault injection (fail-closed security planes + automated compute/control recovery) | `pending-infra` |
| `W8-P05` | `test/upgrade/load/` | `internal/upgrade.Orchestrator` rollout + rollback under 32 active/suspended sessions (0 fail-open, 0 data loss) | `pending-infra` |
| `W8-P06` | `test/security/{supplychain,rbac}/` | Digest pinning (`@sha256:`), zero `:latest`/baseline debt, cosign/SBOM/checksums, least-privilege RBAC & CI permissions | Verified offline + CI |
| `W8-P07` | `docs/roadmap/evidence/W8-P07-security-review.md` | Independent security review across 6 threat areas (`PASS`, 0 Critical/High blockers) | Complete |

## Explicit Support & Publication Matrix (Wave 9 Guardrails)

| Target / Claim | Current Support Level | Allowed Publication Claim |
|---|---|---|
| Local backend (`sbx v0.54.0` microVM on macOS Apple Silicon) | `proven-smoke` | Supported for local developer workflow with default-deny egress and mediated credentials (`W3-P07`, `W5-P07`). |
| Production backend (`kind` + Agent Substrate `v1.0.1` + gVisor `release-20261102.0`) | `proven-smoke` | Verified smoke path (`W4-P10`, `W5-P07`) with documented ADR-017/019/020 gaps (production browser not gated; per-boot random Gateway/model tokens). |
| Production reference cluster (GKE Standard/Autopilot + GKE Sandbox + Dataplane V2) | `pending-infra` | Planned reference target; do **not** claim validated until live conformance passes. |
| Session scale (1 / 100 / 1,000 concurrent sessions) | `harness-only` (`pending-infra` live) | Do **not** advertise numeric production session capacity until live `W8-P02` runs on a provisioned reference cluster. |
| Docker Desktop Kubernetes | `rejected` | Explicitly unsupported (missing `PodCertificateRequest`, `ClusterTrustBundle`, `runsc`; fails closed). |
