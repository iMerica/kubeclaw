# W9-P08 Release Candidate Final Definition-of-Done Gate

Date: `2026-11-29`
Branch: `platform-runtime-overhaul`

## Gate Verdict

**PASS (local verification complete; explicit `proven-smoke` / `pending-infra` / ADR-017,019,020 boundaries preserved)**

All Go packages pass `go test ./...`, `git diff --check` is clean, all Wave 9 documentation deliverables (`W9-P01`–`W9-P04`, `W9-P06`) passed independent blocking-only review, and `W8-P07` (independent security review) + `W8-P08` (scale & resilience publication gate) passed with zero unresolved Critical or High blockers.

## Verification Results

```text
$ go test ./...
ok  (all packages pass; 0 failures)

$ git diff --check
(clean, exit 0)
```

## Final Definition of Done (`OVERVIEW.md`) Audit

| DoD Requirement | Status | Evidence / Notes |
|---|---|---|
| `kubeclaw dev` in Docker Sandbox microVM with policy & mediated credentials | `proven-smoke` | `W3-P07`, `W5-P07` (`sbx v0.54.0` on `darwin/arm64`). |
| `kubeclaw deploy` with the same config to Kubernetes | `proven-smoke` | `W4-P10`, `W5-P07`, `examples/openclaw.{local,production}.yaml` (`kind` + Agent Substrate `v1.0.1` + gVisor `release-20261102.0`). |
| Verified bootstrap installer (`curl -fsSL https://kubeclaw.ai/install.sh \| bash`) | Verified (offline + unit/e2e) | `scripts/web-install.sh` (SHA-256 enforced; cosign via `--verify-signature`), `release/verify.sh` (cosign unconditional), `test/e2e/install`, `test/security/supplychain`. |
| Sandbox isolation | `proven-smoke` | `sbx` microVM locally; `ateworker-gvisor` (`4.19.0-gvisor`, `runsc` `systrap`) on Kubernetes. |
| Default-deny egress & human-friendly policy | `proven-smoke` | `internal/policy`, `W5-P07` parity gate (`local` + `kubernetes`); fail-closed `ErrCapability` (exit `2`) for unsupported rules. |
| Mediated credentials | `proven-smoke` | `sbx` host proxy locally; `k8s-credential-provider` on Kubernetes (`W5-P07`). |
| Model governance | `proven-spike` / `harness-verified` | Agentgateway `v1.7.0` (`W0-P09`), fail-closed direct-provider blocking (`W5-P07`); live Kubernetes model calls wait on ADR-020 token delivery. |
| Durable state | `proven-smoke` | Local restart persistence (`W3-P07`); Kubernetes suspend/resume (`W4-P10`); S3 client unit/security tests (`internal/backend/kubernetes/storage`); live HTTPS object store untested (ADR-016.5). |
| Audit & telemetry | Verified (unit/offline) | `internal/policy/audit.go`, OpenTelemetry OTLP + `gen_ai.*` contract (`W0-P09`, `W4-P09`). |
| Failure recovery, deterministic upgrade, clean uninstall | Verified (harness + unit/e2e) | `test/failure/`, `test/upgrade/load/`, `internal/upgrade`, `internal/uninstall`, `docs/operations/{UPGRADE,UNINSTALL}.md`. |
| Abstraction invariant (no upstream objects in stable API) | Verified | `api/v1alpha1` frozen; `docs/architecture/{README,ABSTRACTION,RUNTIMES}.md`, `docs/policy/README.md`. |

## Explicit Known Gaps & Dispositions (Nothing Hidden)

- **GKE reference cluster (`pending-infra`):** Planned production target (`GKE Standard/Autopilot + GKE Sandbox + Dataplane V2`); not yet validated live.
- **Concurrent session scale (`harness-only` / `pending-infra`):** In-process 1/100/1,000-session harness passes (`W8-P02`, `docs/benchmarks/sessions.md`); no live cluster capacity numbers are advertised.
- **Production browser (`W4-P05`, ADR-019):** Remains at `review`, excluded from live gates.
- **Production token delivery (ADR-017.1, ADR-020):** Per-boot random Gateway and model gateway tokens (fails closed: no external client auth / model calls refused until SPIFFE-authenticated delivery lands).
- **Security review findings (`W8-P07`):** 0 Critical/High blockers; all Medium/Low items (`SEC-01`–`SEC-11`) documented in `docs/security/THREAT_MODEL.md` and `docs/roadmap/evidence/W3-W4-backlog.md`.
- **Skipped Wave 9 phases (user decision — scope creep):** `W9-P05` (canonical demo script) and `W9-P07` (upstream contribution map) marked `rejected`.
- **Release reproducibility:** All images, charts, and binaries are digest-pinned in `deploy/dependencies/compatibility-manifest.yaml` and `docs/operations/COMPATIBILITY.md` with zero `:latest` tags, verified by `test/security/supplychain`.
