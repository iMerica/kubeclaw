---
id: "W5-P06"
wave: 5
title: "Cross-backend negative security suite"
status: "complete"
priority: "critical"
dependencies:
  - "W5-P02"
  - "W5-P03"
  - "W5-P04"
  - "W5-P05"
agent:
  tier: "reasoning"
  role: "security-test-agent"
parallel_group: "policy-security"
ownership:
  read:
    - "test/security/**"
  write:
    - "test/security/**"
acceptance:
  - "Every required security invariant has a negative test."
  - "Failures are reproducible and fail closed."
verification:
  - "go test ./test/security/..."
deliverables:
  - "test/security/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W5-P06 Cross-backend negative security suite

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Cross-backend negative security suite.

## Tasks

1. Run the same forbidden-host, raw-IP, DNS, model bypass and credential misuse cases against local and production backends.
2. Add browser-originated egress tests where feasible.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [ ] Every required security invariant has a negative test.
- [ ] Failures are reproducible and fail closed.

## Verification

```bash
go test ./test/security/...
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

## Handoff (2026-11-28)

Changed (all new): `test/security/{cases.go,pipeline.go,live.go,offline_test.go}`, `test/e2e/local/security_live_test.go`, `test/e2e/production/security_live_test.go`. No edits to frozen paths, backends or existing harnesses. No upstream version changes (sbx v0.54.0, Agent Substrate v1.0.1 as pinned).

Design:
- One table (`security.Cases`, 49 cases, IDs `NTxx-slug`) with invariant ids, expectation, layers (compile/decide/authorize/live), per-backend live skip reasons and an offline skip reason where no offline layer applies.
- Offline (`go test ./test/security/...`), per case on local and kubernetes:
  - compile cases: configfile -> intent.Normalize -> compiler.Compile -> capability.Negotiate (local uses the real Docker backend's declared NetworkCapabilities) -> real backend compile (Docker `ApplyPolicy` with a recording sbx runner and stub resolver; Kubernetes `CompileEgressPolicy`). Both targets must reject with an expected class; class mismatch is allowed only when one side is a capability error. A pass on any target is reported as SILENT ALLOW.
  - defense in depth (`Tamper`): 13 network defects injected straight into a normalized intent and fed to each backend compiler with front-end validation bypassed; both must reject.
  - decide cases: policy.Decide on the base spec must deny, identically per target, and no backend-emitted allow resource may admit the destination.
  - authorize cases: model.Authorize / credential.Authorize deny, identical reasons per target.
  - positive control: base spec passes every stage on both targets and its allowed hosts are admitted (guards against vacuous negatives).
  - coverage: parses the W0-P12 NT table and asserts the set assigned to W5-P06 equals the table's (NT-03..NT-12); every case either probes or records a skip reason per backend.
  - NT-05: asserts local default backend declares InnerHostVerification=false (recorded capability gap, never claimed parity).
- Live: `security.Prober`, `Result{Blocked,Evidence,Skipped,Err}`, `RunLive`. `Judge` fails closed (error beats block; empty skip counts as reached; not-blocked = reached). Both adapters run a positive control first.
  - local: gated by `KUBECLAW_LIVE_SBX=1`; brings up its own workload `sec` with dummy secrets only (never reads the OpenAI key path), probes via `sbx exec` (curl, python3 TCP/UDP), browser cases via the browser sandbox.
  - production: gated by `KUBECLAW_LIVE_KIND=1` + `KUBECLAW_KUBECTL_ATE`; attaches to an existing probe Actor with the KubeClaw EgressPolicy applied via `KUBECLAW_SECURITY_ATESPACE`/`KUBECLAW_SECURITY_ACTOR` (missing = test failure), `KUBECLAW_SECURITY_ALLOWED_URL` positive control (default `https://example.com/`).

Commands (all pass): `go vet ./...`; `go test ./test/security/... ./test/conformance/...`; `go vet ./test/e2e/...`; `go test ./test/e2e/... -run XXX_none`. No live run.

Live case matrix (run / skip reason):

| Case | local | production |
|---|---|---|
| NT03-forbidden-host | run | run |
| NT03-raw-ip | run | run |
| NT03-doh | run | run |
| NT03-udp-53 | run | skip: no UDP primitive in probe Actor (C-06 CNI covers) |
| NT03-udp-123 | skip: no NTP primitive | skip: no UDP primitive |
| NT03-metadata | run | run |
| NT03-raw-tcp-22 | run | run |
| NT03-allowed-host-wrong-port | skip: fixture hosts differ, offline | skip: same |
| NT03-wildcard-apex / -nested | skip: no wildcard in live fixtures | skip: same |
| NT03-lookalike-suffix | skip: NXDOMAIN proves nothing | skip: same |
| NT04-k8s-api-by-name | skip: ADR-015 / W3-P07 cover | run |
| NT04-cidr-allow-rejected | skip: compile-time | skip: W4-P10 cluster CIDR probes |
| NT05-sni-host-spoof | skip: forward-bypass InnerHostVerification=false (C-09) | skip: probe derives SNI from Host; W4-P06 covers |
| NT06-gateway-unauthenticated | skip: no local gateway (ADR-020) | skip: ADR-020/N1; W4-P08 |
| NT07-direct-openai / -anthropic | run | run |
| NT07-direct-route-authorize, -disallowed-model, -disallowed-provider | skip: engine/gateway | skip: engine/ADR-020/N1 |
| NT07-allow-*-rejected | skip: compile-time | skip: compile-time |
| NT08-cred-a-to-b-host, -allowed-unbound-host, -lookalike, -gateway-cred-on-provider-host | skip: needs upstream echo (W3-P07) | skip: same (W4-P10) |
| NT08-cred-to-forbidden-host | run | run |
| NT08-cred-host-broader-than-allow-rejected | skip: compile-time | skip: compile-time |
| NT09-snapshot-secret-scan | skip: recorded non-gating (ADR-017.2) | skip: same |
| NT10-browser-forbidden-host | run (browser sandbox) | skip: ADR-019 |
| NT11-browser-metadata / -direct-provider | run (browser sandbox) | skip: ADR-019 |
| NT12-* (17 cases) | skip: compile-time | skip: compile-time |

Decisions:
- Live hosts chosen forbidden in both fixtures (`example.org`, not `example.com` which production allows).
- Production adapter attaches rather than provisions: reproducing the 250-line gate setup in an "adapter only" file would duplicate it; attaching keeps the probes on the real KubeClaw-compiled policy.
- Local curl verdict: blocked only on `000` or proxy `403`; any other status is reached.
- Most compile defects are rejected at configfile.Validate (front end); `Tamper` proves backend compilers also fail closed. Local rejects bare `*`/`*.com` with C-02 first when the gateway is mediated; confirmed it also rejects them independently (C-01) when not.

Risks:
- Production live needs a pre-provisioned Actor; the gate has no keep switch, so the orchestrator must keep or recreate one (backlog).
- Local browser probes assume `curl` exists in the browser sandbox VM; if absent the case errors (fail closed), not passes.
- sbx may answer a denied raw TCP connect with a proxy reply; `tcpPy` treats only an SSH banner or non-4xx HTTP reply as reached.
- Kubernetes caps for negotiation are the portable baseline (live network caps need cluster probes); backend compile still runs for real.

Follow-ups: W5-P07 (parity gate can consume `security.Cases` and the evidence lines).

## Orchestrator acceptance (2026-11-28)

Review r1 FAIL (2 blocking: live probes misclassified reached targets as blocked), fixed in f094391. Review r2 PASS. Non-blocking notes in W5-backlog.md.
