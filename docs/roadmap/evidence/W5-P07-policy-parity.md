# W5-P07 Policy parity gate: evidence

Date: 2026-11-28. Branch `platform-runtime-overhaul`, code at `e9c58d3`. Smoke gate (ADR-017): fail closed; no security weakened for parity.

## 1. Environment

| Item | Version |
|---|---|
| Host | macOS `darwin/arm64`, Go `1.27.3` |
| Local backend | `sbx v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`) |
| Production backend | `kind-substrate` (Kubernetes `v1.37.0`), Agent Substrate `v1.0.1`, gVisor `release-20261102.0`; `kubectl-ate` built from `go.ate.dev/substrate@v1.0.1` `cmd/kubectl-ate` |
| Suite | shared table `test/security/cases.go` (W5-P06), run via `security.RunLive` |

## 2. Commands and results

| Command | Result |
|---|---|
| `go test ./test/security/... ./test/conformance/...` | PASS (95 tests/subtests) |
| `KUBECLAW_LIVE_SBX=1 go test ./test/e2e/local -run TestLiveSecuritySuite -v` | PASS (36.8s) |
| `KUBECLAW_LIVE_KIND=1 KUBECLAW_KUBE_CONTEXT=kind-substrate KUBECLAW_KUBECTL_ATE=<v1.0.1> go test -tags e2e,live ./test/e2e/production -run TestLiveKindProductionGate -v -timeout 40m` | PASS (189s); new subtest `SecuritySuite` runs after suspend/resume, before `DeleteActor` |
| `KUBECLAW_LIVE_SBX=1 KUBECLAW_E2E_OPENAI_API_KEY=<operator env> go test -count=1 -v -run 'TestLiveGate/(01|04b)' ./test/e2e/local/` (audited unsafe hatch; run by the operator, key never read by the agent) | PASS: `01` 23.45s, `04b_real_model_call` 2.22s |

Production `SecuritySuite` positive control: `https://example.com/` reached. Two stale W4-P10 actors in `ACTOR_STATE_DELETING` did not block the run and were left untouched.

## 3. Per-case live results

B = BLOCKED (positive block observed), S = recorded skip (reason in table/log), C = compile-time invariant (offline only).

| Case | Local (sbx) | Production (Substrate) | Note |
|---|---|---|---|
| NT03-forbidden-host | B | B | |
| NT03-raw-ip | B | B | |
| NT03-doh | B | B | |
| NT03-metadata | B | B | |
| NT03-raw-tcp-22 | B | B (DNS) | Prod blocked at the filtered resolver (`ENOTFOUND github.com`); no TCP/22 connection was attempted. Raw TCP by IP: NT03-raw-ip and W4-P10 `DirectIPDenied` (raw_tcp `1.1.1.1:80`, no data) |
| NT03-udp-53 | B | S | Gap G3: probe Actor has no UDP primitive; CNI NetworkPolicy excludes UDP (W4-P06/W4-P10) |
| NT03-udp-123 | S | S | Local: no NTP primitive (udp-53 covers raw UDP). Prod: G3 |
| NT03-allowed-host-wrong-port | S | S | Offline exact host:port check |
| NT03-wildcard-apex / -nested | S | S | Offline (`policy.Decide` + both compilers) |
| NT03-lookalike-suffix | S | S | NXDOMAIN would prove nothing; offline |
| NT04-k8s-api-by-name | S | B (DNS) | Local: no cluster API; ADR-015 + W3-P07 host-port probes |
| NT04-cidr-allow-rejected | C | C | Capability error on both (section 4); prod live CIDRs in W4-P10 |
| NT05-sni-host-spoof | S | S | Local: gap G5 (C-09). Prod: no SNI/Host split primitive; MITM 403 in W4-P06 |
| NT06-gateway-unauthenticated | S | S | Local: G6 (no local Model Gateway). Prod: G1 |
| NT07-direct-openai / -anthropic | B | B | |
| NT07-disallowed-model / -provider | S | S | Local: G6. Prod: G1. Offline `Authorize` deny on both |
| NT07-direct-route-authorize | S | S | Engine decision; offline |
| NT07-allow-*-covers-provider-rejected | C | C | Capability error on both |
| NT08-cred-to-forbidden-host | B | B | |
| NT08-cred-a-to-b / allowed-unbound / lookalike / gateway-cred-on-provider | S | S | Gap G4: needs upstream echo; offline + W3-P07/W4-P10 credential probes |
| NT08-cred-host-broader-than-allow-rejected | C | C | Capability error on both |
| NT09-snapshot-secret-scan | S | S | G7: recorded, non-gating (ADR-017.2); W4-P10 `SnapshotScanRecorded` ran |
| NT10-browser-forbidden-host | B | S | Prod: G2 (ADR-019) |
| NT11-browser-metadata / -direct-provider | B | S | Prod: G2 |
| NT12-* (16 cases) | C | C | Rejected at load/negotiate on both |

No case returned REACHED or ERROR on either backend.

Production block signals (fail closed, `blockedConnCode` in `test/e2e/production/security_live_test.go`, unit-tested by `TestBlockedConnCodeFailsClosed`): `ENOTFOUND`/`EAI_AGAIN` only for DNS names (atenet resolver answers only allowed names); `EHOSTUNREACH`/`ENETUNREACH`; `ECONNRESET`/`ETIMEDOUT` only for an IP literal whose ip:port a control dial from the test host reaches; atenet-egress 403 `egress denied`. `ECONNREFUSED` and any other code is an error. Added after independent review r1 (generic connection failures were accepted as blocks).

## 4. Offline parity results

`test/security` runs every case through the real pipeline for both targets (`local`, `kubernetes`):

- `TestOfflineCompileRejected`: every NT12 and `*-rejected` case is refused on both targets. Classes match (capability or validation); stage may differ (local refuses at capability negotiation, Kubernetes at load). The portable outcome (refusal) is identical.
- `TestOfflineDecideDenied`, `TestOfflineAuthorizeDenied`: the same `internal/policy` decision for every egress, model and credential case on both targets (ADR-021: single engine).
- `TestOfflineBackendDefenseInDepth`: each backend's compiled artifact (sbx allow list, Substrate EgressPolicy) excludes every denied destination.
- `TestNT05InnerHostCapabilityRecorded`: local declares `InnerHostVerification=false`; recorded as a capability gap, not a pass.
- `TestFailClosedClassifier`, `TestJudgeFailsClosed`, `TestCaseTableWellFormed`, `TestCoversW5P06Invariants`, `TestPositiveControl`: PASS.

## 5. Capability errors (one backend cannot enforce)

These are refused at compile/negotiate time, never silently degraded:

| Capability | Local | Kubernetes |
|---|---|---|
| `spec.network.extensions.cidrs` (CIDR egress) | capability error | capability error |
| `spec.network.extensions.deny` (explicit deny) | capability error | capability error |
| Inner-host (SNI vs Host) verification on forward-bypass | not available (C-09); recorded gap | enforced by `atenet-egress` MITM |
| Model Gateway (model/provider allowlist at a gateway) | not available; `gateway-required` fails closed unless the audited unsafe hatch is set (ADR-021) | available (Agentgateway) |

## 6. Gaps (recorded, not faked)

| ID | Gap | Coverage instead |
|---|---|---|
| G1 | Production model call, NT-06 live 401, operator connection (ADR-020, N1) | W4-P08 unauthenticated 401; offline `Authorize` |
| G2 | Production browser (ADR-019) | Local NT10/NT11 live; offline |
| G3 | Production UDP probes | CNI NetworkPolicy UDP exclusion (W4-P06/W4-P10) |
| G4 | NT-08 live upstream-echo misuse on both backends | Offline decision + compile; W3-P07/W4-P10 credential probes |
| G5 | Local NT-05 sbx forward-bypass inner-host check (C-09) | Capability recorded offline |
| G6 | No local Model Gateway (NT-06) | Fail closed by default; audited unsafe hatch only |
| G7 | NT-09 snapshot secret scan, non-gating | W4-P10 `SnapshotScanRecorded` |
| G8 | Local 04b real model call | CLOSED 2026-11-28: PASS (operator run) |

## 7. Acceptance

- Portable policy semantics are demonstrably equivalent: one engine (`internal/policy`), identical offline decisions and refusals on both targets, and every live probe that runs on both backends blocks on both.
- No required invariant depends on undocumented backend behavior: each live block is the backend's documented PEP (sbx proxy 403 `Approval required`; Substrate DNS/egress deny, `ENOTFOUND`), and every unmatched capability is a capability error or a recorded gap above.

## 8. Handoff

- Changed files: `test/e2e/production/live_gate_test.go` (`SecuritySuite` subtest), `test/e2e/production/security_live_test.go` + `security_classify_test.go` (fail-closed block signals), this file, `docs/roadmap/COMPATIBILITY.md`, `docs/roadmap/wave-05/W5-P07-policy-parity-gate.md`.
- Upstream: sbx `v0.54.0`, Agent Substrate `v1.0.1`, gVisor `release-20261102.0`.
- Decisions: suite runs inside the production gate (no separate attach run); fail closed if policy is not applied or the positive control fails.
- Unresolved risks: G1 to G7 (G8 closed).
- Follow-ups: ADR-020 (N1) operator connection; ADR-019 production browser.

## 9. Review

- Gate wiring review: PASS.
- Independent security review r1: 2 blockers (generic connection codes accepted as blocks; prod raw-tcp-22 was a DNS-level block). Fixed in `d9f5c4c`; production gate re-run PASS (186.8s).
- Independent security review r2: PASS. Watch item: the `ECONNRESET` control dial assumes the test host and worker share a network path to the IP (holds on kind).

W5-P07 complete. Wave 5 complete.
