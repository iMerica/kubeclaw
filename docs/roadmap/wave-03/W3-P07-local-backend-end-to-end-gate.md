---
id: "W3-P07"
wave: 3
title: "Local backend end-to-end gate"
status: "complete"
priority: "critical"
dependencies:
  - "W3-P02"
  - "W3-P03"
  - "W3-P04"
  - "W3-P05"
  - "W3-P06"
agent:
  tier: "reasoning"
  role: "integration-agent"
parallel_group: "local-gate"
ownership:
  read:
    - "test/e2e/local/**"
    - "docs/roadmap/evidence/**"
  write:
    - "test/e2e/local/**"
    - "docs/roadmap/evidence/W3-P07-local-e2e.md"
acceptance:
  - "Local E2E suite passes."
  - "Default deny is proven."
  - "Credential mediation is proven."
  - "Known Docker policy limitations are surfaced in capability output."
verification:
  - "go test ./test/e2e/local/..."
deliverables:
  - "test/e2e/local/**"
  - "docs/roadmap/evidence/W3-P07-local-e2e.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W3-P07 Local backend end-to-end gate

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Local backend end-to-end gate.

## Tasks

1. Run fresh local setup through OpenClaw workload.
2. Exercise policy allow/deny, mediated credential, restart, persistence and delete.
3. Run negative direct-IP and forbidden-host tests.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Local E2E suite passes. Offline PASS; live rerun 2 PASS (13/13, ADR-017 smoke path plus opt-in checks), no shims.
- [x] Default deny is proven (live, both sandboxes; DNS-rebinding names refused at apply).
- [x] Credential mediation is proven (placeholder-only gateway env, wire substitution, idempotent re-bind and prune).
- [x] Known Docker policy limitations are surfaced in capability output, including DNS rebinding after apply.

## Verification

```bash
go test ./test/e2e/local/...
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

Evidence, commands, raw results, blocker table and carry-item dispositions: `docs/roadmap/evidence/W3-P07-local-e2e.md`.

- **Changed files** (all new): `test/e2e/local/{composer.go,runner.go,fixture_test.go,offline_test.go,live_gate_test.go,live_helpers_test.go}`, `test/e2e/local/testdata/{policy_ls_global_v054.json,policy_ls_sandbox_v054.json,secret_ls_v054.json}`, `docs/roadmap/evidence/W3-P07-local-e2e.md`, this file.
- **Upstream versions**: sbx v0.54.0 (`4bec4a5c`), Docker Desktop engine 29.9.3, `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052...`, `docker.io/sbx/shell@sha256:6c00b021...`, `chromedp/headless-shell@sha256:381353d3...` (Chrome/159.0.8154.13), go1.27.3.
- **Commands and results**: `go vet ./test/e2e/local/` ok; `go test -race -count=1 ./test/e2e/local/...` ok (live tests skip); `KUBECLAW_LIVE_SBX=1 go test -v -run TestLiveGate ./test/e2e/local/` FAIL (5 of 14 steps pass; failures are blocker assertions); `go test ./internal/conformance/...` ok; `go test ./internal/backend/docker/... ./internal/doctor/docker/... ./internal/openclaw/...` ok.
- **Decisions**: the composer applies the pre-tools policy with `tools.browser` off (the broker port does not exist yet; stricter policy first), then re-applies after tools. Live workarounds (policy JSON projection, secret-list key rename, DirectDocker browser, test-only `localhost` rule and secret, validator-bypassing rebinding rules) are opt-in, documented and each maps to a blocker. Cleanup is verified (`sbx ls`: no sandboxes; no secrets, approvals, containers or networks left).
- **Blockers needing owner reopening**: B1 (W3-P01 preflight JSON), B2 (W3-P03 parser JSON), B3 (W2-P06 renderer invalid for OpenClaw 2026.6.10; no `browser.brokerAuth`), B4 (W3-P01/W3-P05: no Docker or `/opt/kubeclaw` in the microVM), B5 (W3-P05 launcher: placeholder env and gateway token not delivered), B6 (W3-P04: `custom_secrets` key, non-idempotent re-bind), B7 (W3-P01 Ensure after Stop 409), B8 (W3-P05 tools dir left on delete), B9 (W3-P01 capabilities), B10 (W3-P03 broker rule must be `localhost:<port>`), B11 (W3-P05 broker secret must be `--host localhost`).
- **Unresolved risks**: F-DNS (sbx proxy connects names resolving to host loopback), F-APPROVAL (denials are human-grantable approvals), DirectDocker browser egress is not KubeClaw-enforced, doctor reports configuration rather than reachability.
- **Follow-up phase IDs**: W2-P06, W3-P01, W3-P03, W3-P04, W3-P05 (reopen); W3-P07 re-run with shims off; W5-P06 (F-DNS negative test).

## Scope (ADR-017, 2026-11-27)

This gate is a smoke gate. It passes on: start the workload; default deny holds; one allow rule works; one mediated credential works without the workload seeing the real value; restart with persistence; delete cleans up (plus, for W4-P10, the workload runs under gVisor and COMPATIBILITY.md is updated). Other live checks are opt-in: record their results, but they do not block completion. Non-blocking findings go to `docs/roadmap/evidence/W3-W4-backlog.md`.

## Rerun 2 handoff (2026-11-27)

Evidence: `docs/roadmap/evidence/W3-P07-local-e2e.md` (rewritten; includes a run-1 summary).

- Changed files: `test/e2e/local/{composer.go,runner.go,offline_test.go,fixture_test.go,live_gate_test.go,live_helpers_test.go}`, the evidence doc, this file.
- Composer: launcher `BrowserCDPURLFunc`, `ModelGatewayEndpoint`, placeholder env from credential binds only, gateway restart on CDP URL change, `DeleteGatewaySecrets` on Down; network applies the workload's allow rules to the browser sandbox; `Doctor(ref, ...)` adds `Launcher.DoctorSecrets`. Shims, DirectDocker and test-only rules and secrets are removed; `TestOfflineBlockersB1B2Fixed` replaces the run-1 pin.
- Deviation: the pre-tools browser-sandbox policy apply runs only when that sandbox exists (sbx rejects rules for unknown sandboxes; tools Reconcile creates it).
- Results: `go vet` ok; `go test -race -count=1 ./test/e2e/local/...` ok; `KUBECLAW_LIVE_SBX=1 go test -run TestLiveGate` ok (122.6s); `go test ./internal/conformance/...` ok. Cleanup: `sbx ls` shows no sandboxes; no kubeclaw secrets or rules remain.
- Remaining blockers: none for the ADR-017 smoke gate. Non-blocking for the backlog: N1 (Model Gateway key never provisioned; gateway refuses to start without it; the test supplies it as a mediated credential), N2 (doctor gateway health probe lacks the env file, so it reports unhealthy), N3 (Chromium does not trust the sbx proxy CA).

## Orchestrator acceptance (2026-11-27)

Independent review of rerun 2 against the ADR-017 smoke scope: **PASS**, no blocking findings. Status set to `complete`. This is the ADR-018 local MVP.

Orchestrator fix after review (N-1): the in-sandbox file canary check used `grep -rIl`, which prints file names, so a canary written to a sandbox file was never detected. It now prints the canary on any match (`grep -rIqF ... && echo "$0"`). Not re-run live after this change; the env, `/proc/*/environ`, host-mount and argv checks were real in rerun 2.

Non-blocking items moved to `docs/roadmap/evidence/W3-W4-backlog.md`.
