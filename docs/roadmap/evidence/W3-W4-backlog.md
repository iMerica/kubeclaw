# Waves 3-4 non-blocking backlog (ADR-017)

Non-blocking review findings and deferred items. Not required for W3/W4 completion.

## Deferred by ADR-017
- ADR-016 item 4 config delivery endpoint and in-image fetch agent; `/dev/shm` content enters MEMORY snapshots (needs a pre-suspend wipe hook or upstream tmpfs volume).
- Production browser capability URL at rest in snapshotted openclaw.json until config delivery lands.

## Local (W3)
- Browser-sandbox inspect decode should require `secrets`/`host_mounts` keys present.
- Preflight wildcard check misses `0.0.0.0/0` and `::/0`.
- `forbiddenBrowserAllow` misses bracketed IPv4-mapped and numeric loopback forms.
- `ValidateCDPURL` should require the `/s/kc-ph-<64hex>/` path when the browser is enabled.
- Docker Hub pull window for the browser sandbox; Chromium trust of the sbx proxy CA for HTTPS.
- DNS rebinding after apply and wildcard subdomains are not checked (ADR-015 gap).

## Production (W4)
- Key-tampering residual in model gateway ConfigMap (RBAC + reconcile on drift).
- `ManifestOptions.EgressPodLabels` accepts any label map.
- 40-bit atespace hash (`sum[:5]`) in substrate/network/credential; widen together.
- Namespace-policy reload convergence; 10s `atenet-egress` cache TTL delays revocation.
- Custom `WorkerNamespacePrefix` not covered by protected-namespace check.
- ateapi SecurityContext cannot carry runAsUser/readOnlyRootFilesystem (upstream).
- Conformance `StatusRollup` should be target-aware (W2-P07); currently skipped on Kubernetes.
- Vertex provider needs `projectId` wiring.

## From W3-P07 smoke rerun (2026-11-27)
- N1 (W3-P05 launcher / W2-P06 renderer): nothing provisions `KUBECLAW_MODEL_GATEWAY_TOKEN` referenced by openclaw.json; the gate supplies it as a test-intent mediated credential. Provision it as a mediated placeholder or fail closed at render time.
- N2 (W3-P05 `docker/openclaw/launcher.go` `Status`): health probe omits `EnvFile`, so doctor reports the gateway unhealthy. Pass the env file as `reconcileGatewayProcess` does.
- N3: Chromium in the browser sandbox does not trust the sbx proxy CA (HTTPS page fetches fail).
- No local Model Gateway backend: the gate uses `https://httpbin.org/anything/kubeclaw-model-gateway` as a stand-in.
- No composed local `backend.Backend`, so conformance does not run against the live stack.
- W3-P07 review N-2: httpbin echoes request headers, so the substituted real value returns to the workload in step 06's response body (stand-in artefact, not a product leak).
- W3-P07 review N-3: the Model Gateway stand-in POST in step 04 is logged, not asserted.
- W3-P07 review N-4: the browser sandbox inherits all workload allow rules; decide whether it needs a separate allowlist.
- W3-P07 N-1 file canary fix landed after the live run; re-run live when convenient.

## From the real-model-call rerun (2026-11-27)
- N1 and N2: fixed (see W3-P07 evidence, rerun 3).
- W3-P07 review N-3 (stand-in POST not asserted): superseded by step 04b when a real key is supplied.
- Local direct mediated Model Gateway route enforces no model policy (allowed models, RPM, fallbacks); it requires `unsafeAllowDirectEgress=true`. A local agentgateway (W4 renderer) would restore parity.
- Step 04b calls the provider with curl from the sandbox; an OpenClaw agent turn through the gateway is not yet exercised.
- Review (PASS, non-blocking): `existingGatewayEnvFile` Lstat-then-ensure race could mint a token from `Status` if the file is deleted in between; 04b negative control is only meaningful with the positive assertion; an empty `KUBECLAW_E2E_OPENAI_API_KEY_FILE` silently skips 04b instead of failing. (`requireModelGatewayPlaceholder` prefix-only check is covered: `placeholderEnvArgs` already rejects non-`kc-ph-*` values.)

## W4-P01 review (2026-11-27, PASS)
- `kube_probe.go:506`/`parseDNSFamilyLine` match only `dns_lookup_family`; also match camelCase `dnsLookupFamily` (availability, not security).
- `ReconcileEnvironment` has no caller yet; W4-P10 must call it (dry run, then `AllowPrivilegedInstall` + `KindDockerSysctlSetter`). No non-kind `NodeSysctlSetter`.
- Runtime `proxy_arp` is lost on node restart; rerun reconcile after restarts.

## W4-P02 review (2026-11-27, PASS)
- Fixed inline: `ModelGatewayEndpointFunc` returning "" now fails closed (`model_endpoint_func_test.go`).
- Func errors are wrapped with `%v` into a user-facing message; keep func errors free of secrets.
- Open (phase doc): ateapi `SecurityContext` lacks `runAsUser`/read-only rootfs; tmpfs pages land in MEMORY snapshots; side table lost on restart (ObservedGeneration 0 until next UpdateActor); 40-bit atespace hash.
- Live template Create + `proto.Equal` immutability check never run against a real server; server-filled defaults could read as `ErrConflict` (fails closed, may block gate).

## W4-P04 review (2026-11-27, PASS)
- Stale NONE hints/comments: `storage/compiler.go:169`, `:1064-1065`, `:1088`; dead golden+NONE branch `:1093-1104`; unused `goldenSnapshots` param `types.go:205`; unreachable fake `case NONE` `client.go:745`.
- zstd skippable-frame rejection verified safe against upstream v1.0.1 writer (ATESPRSE + plain klauspost frames); no live check needed beyond W4-P10 live check 3.
- Live storage for W4-P10: object store must be HTTPS (ADR-016.5 rustfs TLS), then wire `NewGRPCStorageClient` + `S3ObjectStoreClient` + `LiveCapabilityProbe`. Records are in-process: "restart" must be an Actor restart.
- Carried: Bearer capture stops at `+/=`; intermediate layers not counted in `MaxTotalDecompressedBytes`; zstd at non-zero offset not unwrapped; `Checkpoint` not rejected when snapshots disabled; conformance `StatusRollup` expects `expose: env` on Kubernetes.

## W4-P07 review (2026-11-27, PASS)
- EgressPolicy single writer verified on every path (credential publishes/withdraws via registry; `LiveClient` Egress* methods refuse).
- `LiveClientConfig` lacks `WorkerNamespacePrefix`; custom worker prefixes (e.g. `kc-e2e-wk`) are not protected. Add to forbidden set.
- Live write path (RBAC, namespace-policy ConfigMap) only exercised on fake clientset; W4-P10 smoke covers it.
- W4-P10: swap `credential.NewFakeClient()` for `credential.NewLiveClient` in `live_gate_test.go` (stale "B4" comment), seed canary Secrets via clientset.
- Carried: 40-bit atespace hash; placeholder rotation; namespace-policy reload convergence + 10s atenet-egress TTL delays revocation.

## W4-P08 review (2026-11-27, PASS)
- Fixed inline: `deploy/model-gateway/networkpolicy.yaml` selector now `app: atenet-egress`. Static configmap still uses the old wire shape.
- No unit test asserts `Endpoint(ref)` equals the Service DNS name.
- Endpoint is `http://`; client key crosses the pod network in cleartext, guarded only by NetworkPolicy.
- W4-P10: provider Secret `anthropic-api-key/api-key` must exist in `kubeclaw-model-gateway`; drop the hand-planted legacy `ClientAPIKeySecretName` (`live_gate_test.go:187`); OTLP off unless composer sets `model.Options.OTLPEndpoint`.
- Carried: `EgressPodLabels` accepts any map; ate-system pod creators can impersonate egress; ConfigMap tamper relies on RBAC + drift reconcile; Vertex `projectId` not plumbed; model key delivery to OpenClaw unowned (N1).

## W4-P10 live gate (2026-11-28, smoke PASS)
- Snapshot scan: 1 `provider-secret:bearer-token` match in probe-Actor memory pages; classify (likely the probe's own `Bearer workload-supplied` header) and exclude test-authored values.
- Gateway token and model gateway key delivery (N1 + ADR-016.4): ADR-020 per-boot random tokens are a stopgap; operators cannot connect and model calls are refused.
- Live storage client: needs HTTPS rustfs (ADR-016.5) before swapping out `NewFakeStorageClient`.
- In-sandbox checks against the OpenClaw Actor itself need an exec/probe path (kubectl-ate has none).
- Two stuck `DELETING` Actors on kind-substrate from pre-fix runs; investigate upstream delete without a worker pool.
- `StartsUnderGVisor` WorkerPool listing jsonpath prints nothing (cosmetic).
- W4-P10 review (PASS) non-blocking: OpenClaw `RestartWithPersistence` checks health only (data persistence shown on the probe Actor); `reachedTarget` 400 branch could also require `egress denied`; classify the bearer-token snapshot finding by offset before W4 closes.

## W6 carry-item triage (2026-11-28)

- W6-P02: `dev --timeout` unvalidated (0 gives unclear error); `--model-endpoint` host not checked against network.allow up front; lock PID may read 0 for a concurrent loser; verbose debug format strings outside copy.go.
- W5/W6-P02: `policy.CheckDirectProviderEgressAudited` drops Emit errors; consider failing closed.
- W6-P03: generic node sysctl inspector (non-kind clusters exit 2); empty tenant worker namespace after `deploy --delete`; storage skipped until live HTTPS object store. Gateway access URL moved to W6-P05.
- W6-P04: audit "applied" before write with no "failed" follow-up; hatch turn-off not audited, may leave empty `gateway: {}`; `credential remove --dry-run` no preview; `configedit.Load` mode stat race; `allow`/`deny` still drop comments (could use configedit).
- W6-P06: `deploy.go` `load()` validates against `TargetKubernetes` before `promotion.Compare`, so local-only fields rejected by `configfile.Validate` exit 2 without rendering the `promotion.Format` gap report; no direct `!rep.Portable()` dry-run test in `deploy_test.go`.
- W6-P08: `TestLiveProductionUXFlow` covers live `deploy --dry-run` (full apply/teardown UX exercised via fake cluster + separate cluster e2e suites).

## W7 carry-items (2026-11-28)

- W7-P01: `VERSION` regex `^[A-Za-z0-9._-]+$` permits `.` / `..` in download URL path; when `INSTALL_DIR` does not exist and `sudo` is absent, `sudo mkdir -p` exits before reaching `~/.local/bin` fallback.
- W7-P02: `Checker.Run` (`internal/install/preflight/checker.go:34`) evaluates `c.opts.now()` before `if c == nil` guard.
- W7-P03: `validateDigestRef` accepts empty `parts[0]` (bare `@sha256:...`); `Components()` hardcodes `atecontroller`/`arm64` keys for top-level `Digest`; `Install()` allows empty `existing.ManagedBy` in ledger; partial apply failure does not flush earlier applied records.
- W7-P04: `verifyExisting` does not run `rejectForbiddenDefault` on pre-existing cluster Secret values; `upsertSecret` leaves copied `[]byte` in `sec.Data`/`updated.Data` un-cleared after `Create`/`Update`.
- W7-P05: `release/verify.sh` checks `--sbom` for non-empty presence rather than SPDX JSON structure; run `goreleaser check` in CI.
- W7-P06: `Orchestrator.Upgrade` skips `protector.Resume` if `store.Save`/`history.SaveCurrent` fails after apply; `ErrIncompatibleUpgrade` unused.
- W7-P07: Check `u.cleaner == nil` up front when `DeleteDurableData: true` and keep `DurableDataRetained: true` until deletion succeeds; add unit tests for `DryRun: true` and nil-dependency error paths.
- W7-P08: `kubeclaw version` is executed inside `web-install.sh` (not directly in `install_gate_test.go`); add positive confirmed `--delete-data` assertion in `install_gate_test.go`.

## W8 carry-items (2026-11-28)

- W8-P01: `ci-go.yaml` `conformance` matrix runs `./test/conformance/...` and `./test/security/...` twice (once per matrix target); deduplicate if runtime becomes a concern.
- W8-P02: wire `KUBECLAW_PERF_LIVE=1` driver selection in `TestSessionScaleProfiles_Reproducible` when the live reference-cluster driver lands (`W8-P08`); short-circuit `runBounded` on `ctx.Done()` while acquiring `sem`.
- W8-P03: execute suspend/resume lifecycle storm against live Agent Substrate + gVisor reference cluster when provisioned (`W8-P08`).
- W8-P04: execute live pod/node/egress/credential/model-gateway chaos fault injection against a provisioned reference cluster (`W8-P08`).
- W8-P05: execute live cluster upgrade-under-load against a provisioned Agent Substrate + gVisor reference cluster (`W8-P08`).
- W8-P06: pin informational `docker.io/kindest/kindnetd:v20260820-69b56db7` entry in `deploy/dependencies/compatibility-manifest.yaml` by `@sha256:` digest; wire live container-image CVE scanning (Trivy/Grype) in CI.

- **W9-P03 (non-blocking):** Tighten `docs/security/THREAT_MODEL.md` line 42 wording from "Every known gap from the independent security review (`W8-P07`) is listed below" to "Key accepted and tracked gaps" (Low items `SEC-08`, `SEC-11`, and `SEC-10`'s `verifyExisting` note live in `docs/roadmap/evidence/W8-P07-security-review.md`).
- **W9-P04 (non-blocking):** In `docs/policy/README.md` line 103, phrase `Agentgateway` generically as "the model gateway" to keep upstream runtime names exclusively in `docs/operators/ADVANCED.md`.
- **W9-P04 (non-blocking):** In `docs/operators/README.md` line 40, add `--manifest <path>` (or `--rollback`) to the `kubeclaw upgrade` snippet so it is directly runnable.
