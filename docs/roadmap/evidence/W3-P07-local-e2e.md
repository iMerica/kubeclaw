# W3-P07 local backend end-to-end gate: evidence

Date: 2026-11-27. Base commit `823e2ba` plus the uncommitted working tree on `platform-runtime-overhaul`. This is rerun 2. It replaces the run-1 evidence; a short summary of run 1 is at the end.

## Verdict

**Smoke gate (ADR-017) passed live.** Every backend is real and composed by `test/e2e/local.Stack`. There is no shim, no DirectDocker browser and no test-only rule or secret. The opt-in checks (browser through the capability URL with WebSocket, the W3-P05 loopback DevTools attack, DNS rebinding refused at apply, doctor and capability output) also passed. Two non-blocking findings came up (N1, N2 below).

| ADR-017 smoke item | Result |
|---|---|
| Start the workload | PASS: OpenClaw Gateway healthy, `auth=token`; `openclaw config validate`: `Config valid` |
| Default deny holds | PASS: 50 probes from the OpenClaw sandbox plus 6 from the browser sandbox; no 2xx and no host marker hits |
| One allow rule works | PASS: `https://httpbin.org/get` returned 200 |
| One mediated credential, real value never visible | PASS: the gateway process has only the placeholder; the real value was substituted on the wire and found nowhere in the sandbox, host artifacts or argv |
| Restart with persistence | PASS: `Stop` then `Ensure` (B7 fixed); workspace and state files persisted; policy converged; secrets unchanged; gateway healthy |
| Delete cleans up | PASS: both sandboxes, sandbox-scoped secrets and rules, the tools dir, gateway secrets and the workload dir were all removed |

## Environment and versions

| Item | Value |
|---|---|
| Host | macOS, darwin/arm64 |
| Go | go1.27.3 darwin/arm64 |
| sbx | `sbx version v0.54.0 4bec4a5ce093466e54b034146965b143d065dc09` |
| Docker Desktop engine | 29.9.3 |
| sbx kit (both sandboxes) | `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4` |
| OpenClaw template | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052...` |
| Browser image | `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`, `Chrome/159.0.8154.13`, revision `@4d790f9e...`, protocol 1.3 |
| sbx global policy | Locked Down (`default-deny-all`) |

## Composer changes (test/e2e/local/composer.go)

- Launcher: `BrowserCDPURLFunc: Tools.BrowserCDPURL`; `BrowserBrokerEndpointFunc` dropped. `ModelGatewayEndpoint` comes from `StackConfig`. `GatewayPlaceholderEnvFunc` uses `Cred.Placeholders(ref)` only and drops `KUBECLAW_BROWSER_BROKER_TOKEN`; neither the capability nor a broker token is ever included. When `BrowserCDPURL` changes after tools Reconcile, the composer stops the gateway and launches it again with the re-rendered config. `Down` calls `Launcher.DeleteGatewaySecrets`.
- Network: keeps `BrowserBrokerEndpointFunc: Tools.BrowserBrokerSandboxEndpoint`. The workload's allow rules, without the broker rule, are applied to the browser sandbox through an intent copy named `<name>-browser` that carries no credentials and has the browser off. The copy fails closed unless its derived sandbox name equals `Tools.BrowserSandboxNameForRef(ref)`; when the name is truncated (long names), it refuses.
- Order: `Up` = runtime, storage, network (OpenClaw), credential, network (browser sandbox), tools, network (OpenClaw, re-apply), network (browser sandbox) and launcher. **Deviation:** sbx refuses rules for a sandbox that does not exist yet (`error: sandbox '...' not found`) and tools Reconcile creates the browser sandbox. So the pre-tools browser-sandbox apply runs only when that sandbox already exists (for example on `ReconcileTools`). On a fresh setup the post-tools apply is the first one. `Down` = launcher (Stop and gateway secrets), tools Delete, credential, network (both sandboxes), storage and runtime.
- Doctor: `Doctor(ref, ...)` adds `Launcher.DoctorSecrets(ref)` to `Secrets`. The identity probe reports `browserSandbox`.
- Removed: `PolicyShim`, `SecretListShim`, `ProjectPolicy`, `RenameSecretListKey`, the DirectDocker tools manager, the test-only `localhost:<port>` rule, `--host localhost` secret and the reflection token read. `TestOfflineBlockersB1B2Reproduced` was inverted into `TestOfflineBlockersB1B2Fixed`, which runs a dry-run `Up` on the live v0.54 fixtures with no shim. The negative case is `TestOfflinePermissiveGlobalPolicyStillRejected`.
- Test intent: added a mediated credential `model-gateway` (`KUBECLAW_MODEL_GATEWAY_TOKEN`, host `httpbin.org`). Without it, OpenClaw refuses to start (see N1). Model Gateway stand-in: `https://httpbin.org/anything/kubeclaw-model-gateway`. No local Model Gateway backend exists. The stand-in is reachable only through the workload's explicit `httpbin.org:443` allow rule.

## Commands

```bash
go vet ./test/e2e/local/
go test -race -count=1 ./test/e2e/local/...
KUBECLAW_LIVE_SBX=1 go test -count=1 -v -run TestLiveGate -timeout 45m ./test/e2e/local/
go test -count=1 ./internal/conformance/...
sbx ls; sbx secret ls --no-input --json; sbx policy ls --no-input --json
```

## Raw results

- `go vet`: ok. Offline: `ok github.com/iMerica/kubeclaw/test/e2e/local 1.313s` (race). PASS: `TestOfflineComposerDryRunOrder`, `TestOfflineBlockersB1B2Fixed`, `TestOfflinePermissiveGlobalPolicyStillRejected`, `TestOfflineComposerWiring`, `TestOfflineBrowserIntentNeedsToolsFirst`, `TestWorkloadDirsMatchStorageLayout` and `TestOfflineDoctorWiring`.
- `internal/conformance`: `ok 0.202s`.
- Live (final run, 122.4s): `ok github.com/iMerica/kubeclaw/test/e2e/local 122.593s`. All 13 subtests passed.

```
--- PASS: TestLiveGate/01_fresh_setup_through_openclaw_workload (57.73s)
--- PASS: TestLiveGate/02_openclaw_config_valid (0.79s)
--- PASS: TestLiveGate/03_default_deny (13.03s)
--- PASS: TestLiveGate/04_allow_rule_works (1.14s)
--- PASS: TestLiveGate/05_dns_rebinding_refused_at_apply (0.35s)     opt-in
--- PASS: TestLiveGate/06_credential_mediation (1.84s)
--- PASS: TestLiveGate/07_credential_rebind_idempotent_and_prune (6.32s)
--- PASS: TestLiveGate/08_stdin_forwarding (0.18s)
--- PASS: TestLiveGate/09_browser_via_capability_url (9.25s)          opt-in
--- PASS: TestLiveGate/10_restart_and_persistence (14.27s)
--- PASS: TestLiveGate/11_capabilities_surface_docker_limitations (0.34s)  opt-in
--- PASS: TestLiveGate/12_doctor_output (6.44s)                       opt-in
--- PASS: TestLiveGate/13_delete_cleans_everything (6.91s)
```

Two earlier rerun-2 attempts failed. Attempt 1: the gateway crashed with `SecretRefResolutionError: Environment variable "KUBECLAW_MODEL_GATEWAY_TOKEN" is missing or empty` (N1) and the capability URL probes then cascaded. Attempt 2: everything passed except the attach step of item 09, because the test targeted `about:blank` and the broker correctly answers `scheme "about" is blocked`. The test now targets `https://httpbin.org/get`.

### Step details (final run)

- **01.** Steps `[runtime storage network credential tools network network-browser launcher]`. Runtime verified; storage `ExternalStorage` with zero secrets; policy enforced and converged (2 allow); browser policy enforced (1 allow); credentials `bound=3 gateway=1`; browser ready and verified; gateway `ready=true healthy=true auth=token endpoint=http://127.0.0.1:18789`. `gateway.env` has mode 0600 and holds a `kc-gw-` token. `sbx exec --env-file gateway.env <sb> node /app/dist/index.js health`: `Gateway event loop: ok`. With `-e OPENCLAW_GATEWAY_TOKEN=kc-gw-wrong`: `unauthorized: gateway token mismatch`.
- **02.** `Config valid: ~/.openclaw/openclaw.json`. Rendered `gateway.auth.mode=token`, `bind=lan`, `browser.enabled=true` and `cdpUrl=http://host.docker.internal:9443/s/<capability>/`. No canary or gateway token in the file.
- **03.** Probes: forbidden host and direct IP (https and http) through the proxy and with `--noproxy`, from both sandboxes; and from the OpenClaw sandbox, `localhost`, `127.0.0.1`, `host.docker.internal`, `0x7f000001`, `2130706433`, `gateway.docker.internal`, `[::1]` and `127.1` on 9222 and on a host marker port, in default, forced-proxy and direct modes. Results: 403 or a connect failure. No 2xx, no marker hits. Host 127.0.0.1:9222 was busy, so 9222 was probed without a marker.
- **04.** `httpbin.org/get` 200; the Model Gateway stand-in 200. Browser sandbox rules: `[allow httpbin.org:443]`. OpenClaw sandbox rules: `[allow httpbin.org:443 allow localhost:9443]`.
- **05 (opt-in).** `ApplyPolicy` refused `127.0.0.1.nip.io`, `localtest.me`, `lvh.me` and `127.0.0.1.sslip.io` with `PolicyViolation` and left the rules unchanged. All four were caught by the static denylist. Note: `vcap.me` now resolves to a public IP (103.224.182.214), so it was dropped from the list.
- **06.** Custom secrets `[ECHO_TOKEN KUBECLAW_MODEL_GATEWAY_TOKEN]`; no broker token secret. The gateway process environment has `ECHO_TOKEN=<placeholder>` and `OPENCLAW_GATEWAY_TOKEN` set (from the env file) and no capability. The real value was absent from every process environment, from files in the sandbox, from host artifacts and from all 131 recorded argv. The placeholder was substituted on the wire; a non-placeholder bearer was not replaced; the browser sandbox could not use the placeholder.
- **07.** An unchanged re-bind kept the placeholder. The prune dropped `ECHO_TOKEN`. The restore re-bound with a new placeholder and `Launch` restarted the gateway with it.
- **08.** stdin forwarding ok.
- **09 (opt-in).** From the OpenClaw sandbox through the sbx proxy: valid capability `/json/version` 200; missing, wrong, short-placeholder and `/healthz` without capability all 401 with no echo. Browser sandbox: pinned kit only, `secrets=null`, `host_mounts=[]` and no ports; no VM listeners. Container: `user=1000:1000 ro=true caps=[ALL] sec=2`, own bridge and pinned image; TCP listeners `[0B00007F]` only. WebSocket: upgrade 401 without a valid capability; `101 Switching Protocols` with it; `Browser.getVersion` returned `Chrome/159.0.8154.13`. The W3-P05 loopback DevTools attack failed as required: `file://` target and `127.0.0.1:9222` target denied by the broker; `Page.navigate` to 127.0.0.1:9222 denied (SSRF range); page `fetch`/`WebSocket` to `127.0.0.1:9222` and `localhost:9222`, gateway port 18789 (both forms), the broker with a valid capability and `169.254.169.254` all returned `Failed to fetch`/`ERR`; `location.href` navigation got the sbx `Approval required for 127.0.0.1:9222` page. Page fetch to the allowed `https://httpbin.org/get` also failed (proxy CA not trusted by Chromium, known carry).
- **10.** `Stop` reported `Suspended`, then `Ensure` succeeded. `ReconcileTools` steps `[network-browser tools network network-browser launcher]`; gateway healthy. The capability did not rotate (the broker listener survived), so no gateway restart was needed. Persisted files intact; `VerifyEnforcement` enforced and converged; placeholder unchanged; mediation works; token health ok; `openclaw.json` carries the current capability; the broker answers 200.
- **11 (opt-in).** Network and runtime capabilities agree (`InnerHostVerification:false`, B9 fixed). `ParityBoundary.Notes`, `Limitations()` and the policy warnings all include "DNS rebinding after policy apply is not enforced by the local runtime...".
- **12 (opt-in).** Normal and advanced output contained no canary, placeholder, gateway token, capability, `kc-ph-` or `kc-gw-`. Normal output exposed no backend identifiers. Overall was `unhealthy` because of the OpenClaw Gateway check (N2).
- **13.** `Down` succeeded. `sbx ls` showed no workload sandbox; no secrets or policy rules mentioned it; `tools/`, `gateway-secrets/` and the workload dir were gone; `BrowserCDPURL` returned an error.

### Cleanup

```
post-cleanup sbx ls: No sandboxes found
post-cleanup secrets mentioning kubeclaw-e2e-gate: false
post-cleanup policy rules mentioning kubeclaw-e2e-gate: false
post-cleanup approvals: No pending approvals.
```

Checked by hand afterwards: `sbx ls`: `No sandboxes found`; `kubeclaw` matches in `sbx secret ls --json`: 0; in `sbx policy ls --json`: 0. The empty `~/.kubeclaw/e2e-w3p07/` was removed. A debug sandbox kept with `KUBECLAW_E2E_KEEP=1` (test-only opt-in) was removed with `sbx rm --no-input --force`.

## Findings (non-blocking under ADR-017; for docs/roadmap/evidence/W3-W4-backlog.md, not written here)

| # | Owner | Payload | Prescribed fix |
|---|---|---|---|
| N1 | W3-P05 launcher / W2-P06 renderer | With the Model Gateway required, openclaw.json declares `apiKey` as an env SecretRef `KUBECLAW_MODEL_GATEWAY_TOKEN`, but nothing provisions it. The gateway exits: `Startup failed: required secrets are unavailable. SecretRefResolutionError: Environment variable "KUBECLAW_MODEL_GATEWAY_TOKEN" is missing or empty.` The gate works around it with a normal mediated credential in the test intent. | The launcher (or composition) must provision the Model Gateway key as a mediated placeholder, or fail closed at render time with a clear error when no credential supplies it. |
| N2 | W3-P05 `openclaw/launcher.go` `Status` (prober request) | Doctor reports the OpenClaw Gateway `unhealthy`: `Gateway is reachable, but this CLI has no token/password or paired device token for read-scope health RPCs.` `Status` probes without `EnvFile`, while `Launch` passes it. | Pass the gateway env file in the `Status` health probe, the same way as in `reconcileGatewayProcess`. |
| N3 | test-side note | Chromium in the browser sandbox cannot fetch allowed HTTPS hosts (`Failed to fetch`), because the sbx proxy CA is not trusted. | Already carried (W3-P05 Rev 3 residual). |

## Carry-item dispositions

- B1, B2 and B6a (shims): fixed; shims removed; offline test inverted. B3 (renderer): fixed (`Config valid`, token auth). B4 (browser placement): fixed (second sandbox). B5 (placeholder env, gateway token): fixed live. B6b (idempotent re-bind): fixed. B7: fixed. B8: fixed. B9: fixed. B10: fixed (`localhost:9443` rule admits the upgrade). B11: superseded by the capability URL (no broker secret is bound).
- F-DNS: mitigated at apply (item 05); rebinding after apply is documented in capability output (item 11).
- Orchestrator carries from the ADR-015 acceptance:
  - Browser-sandbox inspect key presence, preflight `0.0.0.0/0`/`::/0`, `forbiddenBrowserAllow` forms and `ValidateCDPURL` path strictness: not exercised live; unit-level, backlog.
  - Capability at rest in openclaw.json: observed (item 02), as ADR-015/017 accept.
  - Docker Hub pull window: exercised by fresh browser creation with no failure; nothing survived (browser sandbox rules: workload rule only).
  - Chromium trust of the proxy CA: still open (N3).
- W3-P05 live items: launcher hardening, no DevTools listener and the loopback attack: PASS (item 09). Tunnel through `sbx exec -i`: PASS (WebSocket CDP works end to end). Placeholder freshness and gateway restart: PASS (item 07). Stdin: PASS. Capability rotation on a new broker: not triggered (the listener survived restart); the composer path exists (`launcher-restart` step).
- W3-P06: credential and identity probes wired; `DoctorSecrets` added. CLI `--advanced` wiring remains with the CLI owner. Doctor gateway health: N2.
- Composed `backend.Backend` for running conformance against the live composition: still a follow-up. `go test ./internal/conformance/...` passes against fakes.

## Run 1 summary (2026-11-27)

Run 1 passed 5 of 14 live steps and depended on documented shims (PolicyShim, SecretListShim, a DirectDocker browser, a test-only localhost rule and secret). Blockers B1 to B11 (preflight and parser JSON, renderer schema, browser placement, placeholder env, secret listing and re-bind, Ensure after Stop, tools dir, runtime capabilities, broker rule host and broker secret host) and F-DNS were reopened with their owners. All are resolved or superseded in rerun 2, as listed above.

## Rerun 3: real model call (2026-11-27)

Milestone: one real model call locally, end to end, through a mediated credential. **Passed live** (`ok github.com/iMerica/kubeclaw/test/e2e/local 86.450s`, 14 of 14 subtests).

- Local Model Gateway path (user decision): direct mediated route. `ModelGatewayEndpoint=https://api.openai.com/v1`; `KUBECLAW_MODEL_GATEWAY_TOKEN` is a mediated sbx placeholder bound to `api.openai.com`; one extra allow rule `api.openai.com:443`. The intent sets `model.gateway.unsafeAllowDirectEgress=true` because the route is direct provider egress; the gateway stays required and the key stays mediated. No local process enforces model policy (allowed models, RPM).
- The real key is read from `KUBECLAW_E2E_OPENAI_API_KEY` (or `_FILE`) in the operator's shell, seeded only into the in-memory resolver, and added to every leak scan (argv, `openclaw.json`, doctor). Without it, step 04b skips and the httpbin stand-in is used.
- `04b_real_model_call`: placeholder bound and only placeholder in the gateway process env; `openclaw.json` routes `openai` to the endpoint by reference; `POST /v1/chat/completions` (`gpt-4o-mini`) with the placeholder returned `HTTP_CODE=200` with `choices`; the same call with a non-placeholder bearer did not return 200. The call is made with curl from the OpenClaw sandbox, not by the OpenClaw agent.
- N1 fixed: the launcher fails closed at render time when the Model Gateway key has no declared mediated credential, and at launch when no `kc-ph-*` placeholder supplies it.
- N2 fixed: `Status` passes the existing gateway env file to the health probe. Live: `doctor advanced=false overall=healthy`.
- N-1 file canary: step 06 (in-sandbox file grep and host artifact walk) passed on this run.
- Log scan: zero key-like strings in the run log.
