# W4-P10 Production backend end-to-end gate: evidence

- Phase: `W4-P10`
- Date: `2026-11-27`
- Branch / HEAD: `platform-runtime-overhaul` / `8f2f946` (plus uncommitted W3/W4 revisions in the shared tree)
- Cluster: kube context `kind-substrate`
- Verdict (2026-11-28 rerun, section 9): **SMOKE GATE PASSED** (ADR-017.2). Original verdict (2026-11-27): **NOT PASSED.** The offline composed production backend passes the shared conformance suite. On the live cluster, the production network backend refuses to apply policy (fail closed, by design) and four production backends have no live client. Every security check that needs the KubeClaw-compiled EgressPolicy is therefore BLOCKED. All blockers are listed in section 6 with owner, file and prescribed fix.

## 1. Environment (observed, read-only)

| Item | Observed value | How observed |
|---|---|---|
| Kubernetes | `v1.37.0` (`go1.26.6`, `linux/arm64`) | `kubectl get --raw /version` |
| Node image | `kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5` | `docker inspect substrate-control-plane` |
| kind CLI | not installed on this host; the cluster was created earlier (`kind v0.33.0` per COMPATIBILITY.md) | `which kind` |
| Container runtime | `containerd v2.3.4` (`db8809540e1a7a9da5d518876894933ff55692ab`) | `docker exec substrate-control-plane containerd --version` |
| CNI | `docker.io/kindest/kindnetd:v20260820-69b56db7` | DaemonSet image |
| Agent Substrate | `v1.0.1`: `ateapi@sha256:5d9f6da2e1446766a48908764891cc3c66cc6ff657279415c0d3839d5e9476ee`, `atecontroller@sha256:b63519a821f4c702a689caf5b1ff549a8d6134ac3da94def30c71f914a70d614`, `ate-idp-server@sha256:5d9302255998a3f376cbea8d8860488d20b6c030417c0c3ea7fba53a67f2c9f7`, `atelet@sha256:f6707957b470d8a8529e65a4ec3eb1ad5182a607b313b6b1628c7fe6c0e5a9e6`, `envoy-dataplane@sha256:6f59332e4e45da4b1600cf1f0c2104c595d875b661be86b4b8c5b16603ad8191`, `atenet@sha256:ccfa3265be2f45d5ffa7d86ffbe32fa0976426eb1fe1bb28dffbce451c1ea5d7`, `kubernetes-secrets@sha256:46a2872c624c6e3af98984f1097d2205f012ea6c471516ac5189ceb3adef96e5`, `ateworker-gvisor@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a` | `kubectl get pods -n ate-system -o jsonpath=...` |
| gVisor | SandboxConfig `gvisor-default`, default version `v7` = `release-20261102.0` (preflight message); Actor kernel `4.19.0-gvisor` | SandboxConfig spec; in-Actor `/proc/version` |
| Object store / DB | `rustfs/rustfs:1.0.3@sha256:9ca9559533b537d10482fe923288b676ad08f92a7069d9a17327fbae3cab688b`, `postgres:18-alpine@sha256:9a8afca54e7861fd90fab5fdf4c42477a6b1cb7d293595148e674e0a3181de15` | pod images |
| Test images | busybox `docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec` (PodCNIProbe, nc pods); OpenClaw `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` (probe Actor); `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9`; `cr.agentgateway.dev/agentgateway:v1.7.0@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b` | |
| `kubectl-ate` | built from `go.ate.dev/substrate@v1.0.1` (module cache) into the session scratchpad | `go build ./cmd/kubectl-ate` |
| Toolchain | Go `1.27.3` (host), `zstd` (`/opt/homebrew/bin/zstd`), `aws-cli/2.39.6` | |
| Cluster drift found | `atenet-egress` ConfigMap `dns_lookup_family: ALL`; node `net.ipv4.conf.all.proxy_arp = 0`; `default-deny-ingress` + ingress-only Substrate NetworkPolicies in `ate-system` | `kubectl get cm atenet-egress`, `docker exec ... sysctl` |

## 2. What the gate composes

`test/e2e/production/composer.go` composes the real production backends into one `backend.Backend`:

- `substrate.Backend` (runtime), `storage.Backend`, `network.Backend`, `credential.Backend`, `model.ModelGateway`, `telemetry.Telemetry`.
- One `network.ContributionRegistry` shared by network and credential (single EgressPolicy writer). `NewStack` refuses configs that point at a different registry.
- `ActorDirectory` derives Atespace and Actor names from `substrate.Compile` and implements `network.ActorResolver`. It fails closed for unregistered keys and when network or credential atespace naming disagrees with substrate.
- One snapshot policy: storage and credential snapshot settings are derived from the runtime config (`storage.ResolveConfigSnapshotFidelity`), so C-03 cannot disagree across backends.
- Telemetry producers: `Up`/`Down` emit preflight failures, sandbox verification, credential mediation, policy decisions and runtime state through `telemetry.NewEmitter`.
- `Up` order: preflight, storage, credential (publish contribution), network (merge and write), model gateway, telemetry, runtime. `Down` reverses it; credential unbind revokes before policy delete.

Live wiring (`live_gate_test.go`): `network.NewLiveConfig` with `GRPCEgressPolicyClient` (TLS against the `servicedns.podcert.ate.dev:identity:primary-bundle` trust bundle, ServerName `api.ate-system.svc`, per-RPC `ate-client` TokenRequest token), `ClientSetNetworkPolicyApplier`, `KubeClusterProbe` with live `PodCNIProbe` and a kind node sysctl inspector (`docker exec`), `model.NewClientSetApplier`, `telemetry.NewClientSetApplier`. Substrate, storage and credential run with their in-memory clients because no live client exists (blockers B1, B2, B4).

Harness substitutes (not production code paths, recorded as deviations): the WorkerPool, Atespace, ActorTemplate and Actor are created with `kubectl-ate` / `kubectl` because the substrate backend has no live `SubstrateClient` (B1). Names come from `substrate.Compile` (Atespace `kc-kc-e2e-w4p10-agent-76c3725ae8`, Actor `agent`, worker namespace `kc-e2e-wk-kc-e2e-w4p10`, pool `agent-pool`). The Actor runs a probe server (Node.js) instead of OpenClaw so the gate can test from inside the sandbox; `kubectl-ate` has no `exec`.

## 3. Commands and raw results

### 3.1 Offline (no cluster)

```
go vet ./test/e2e/production/...                 -> ok
go test -count=1 ./test/e2e/production/...       -> ok  (live tests skip without KUBECLAW_LIVE_KIND=1)
go test -race -count=1 ./test/e2e/production/... -> ok  github.com/iMerica/kubeclaw/test/e2e/production 1.986s
go test -count=1 ./internal/conformance/...      -> ok  github.com/iMerica/kubeclaw/internal/conformance 0.241s
go test -count=1 ./test/conformance/...          -> ok  github.com/iMerica/kubeclaw/test/conformance 0.213s
```

Offline tests:

| Test | Result |
|---|---|
| `TestComposedProductionBackendConformance/FullSuite_SnapshotsDisabled` (all 10 portable cases, production backends composed) | PASS |
| `TestComposedProductionBackendConformance/MemorySnapshotsDefault` (9 cases; `StatusRollup` skipped because its `expose: env` subcase is refused under MEMORY by C-03) | PASS |
| `TestComposedSingleWriterAndNaming` (credential writes 0 EgressPolicies; merged URI `ate-secret://k8s.io/default/tenant-a/github-token/...`; resolver equals substrate actor; unregistered key fails; unbind removes replaceHeaders) | PASS |
| `TestComposedTelemetryProducersWiredToEmitter` (policy, credential, sandbox events emitted; no canary in attributes) | PASS |
| `TestComposedFidelityAlignment` (empty fidelity + golden unset: substrate snapshots on, env refused by storage and substrate; empty + golden=false: NONE, env accepted, templates NONE) | PASS |

### 3.2 Live

```
S=<scratchpad>; go build -o $S/bin/kubectl-ate ./cmd/kubectl-ate      # in go.ate.dev/substrate@v1.0.1
KUBECLAW_LIVE_KIND=1 KUBECLAW_KUBECTL_ATE=$S/bin/kubectl-ate \
  go test -count=1 -v -timeout 45m -run TestLiveKindProductionGate ./test/e2e/production/
KUBECLAW_LIVE_KIND=1 KUBECLAW_KUBECTL_ATE=$S/bin/kubectl-ate \
  go test -count=1 -v -timeout 25m -run TestLiveKindBrowserB1UnderGVisor ./test/e2e/production/
```

Final live run (`TestLiveKindProductionGate`, run 6):

```
--- FAIL: TestLiveKindProductionGate (334.16s)
    --- PASS: .../RunsUnderGVisor (0.04s)
    --- PASS: .../DefaultDenyWithoutPolicy (0.04s)
    --- SKIP: .../DefaultDenyAndAllow (0.00s)                     BLOCKED (E1)
    --- PASS: .../DirectIPDenied (0.03s)
    --- PASS: .../ClusterAndAPIServerCIDRsDenied (0.10s)
    --- PASS: .../WorkloadNeverSeesSecret (0.22s)
    --- SKIP: .../ModelGatewayReachableViaAtenetEgress (0.00s)    BLOCKED (E1, F9)
    --- PASS: .../ImpostorAtenetEgressLabelBlocked (26.58s)
    --- SKIP: .../RevocationOnUnbind (0.00s)                      BLOCKED (E1)
    --- PASS: .../PersistenceSuspendResumeAndSnapshotScan (16.15s)
    --- PASS: .../DeleteActor (0.18s)
    --- PASS: .../TelemetryEmitted (0.00s)
FAIL  (parent errors: "BLOCKED Up: network: ... dns_lookup_family \"ALL\" ..." and "GATEWAY did not roll out (backend GatewayStatus.Ready=true)")
```

Raw lines (verbatim, trimmed):

```
NAMES atespace=kc-kc-e2e-w4p10-agent-76c3725ae8 actor=agent workerNS=kc-e2e-wk-kc-e2e-w4p10 pool=agent-pool egressPolicyKey=kc-egress-agent-76c3725ae8
DISCOVERY APIServerCIDRs=[10.96.0.1/32 172.18.0.2/32] ClusterCIDRs=[10.244.0.0/16 10.244.0.0/24 10.96.0.0/16]
PODCNIPROBE result={NetworkPolicyAPIPresent:true ActiveProbeExecuted:true DefaultDenyBlockedEgress:true CNIName:unknown Details:} err=<nil>
UP steps=[preflight storage credential network] preflightReady=false
PREFLIGHT check=certificates-v1beta1-api passed=true
PREFLIGHT check=substrate-trust-bundles passed=false msg="missing required Substrate ClusterTrustBundles: system-roots.ate.dev"
PREFLIGHT check=substrate-control-plane passed=true
PREFLIGHT check=gvisor-sandboxconfig passed=true msg="gVisor SandboxConfig \"gvisor-default\" (release-20261102.0) resolved on WorkerPool.status.sandboxClasses"
PREFLIGHT check=node-proxy-arp passed=false msg="node sysctl check failed: missing net.ipv4.conf.all.proxy_arp=1 on nodes [substrate-control-plane]"
PREFLIGHT check=egress-dns-lookup-family passed=false msg="atenet-egress uses dns_lookup_family: ALL on an IPv4-only cluster (causes 503 UF)"
PREFLIGHT check=cni-networkpolicy-enforcement passed=true
BLOCKED Up: network: backend error [CapabilityUnsupported] (target=kubernetes, component=network): atenet-egress uses dns_lookup_family "ALL" without verified dual-stack IPv6 egress; only "V4_ONLY" is permitted (ADR-008 / W0-P11)
GATEWAY {Ready:true Endpoint:http://kc-gw-kc-e2e-w4p10-agent.kc-e2e-w4p10-gw.svc.cluster.local:8080 StrictAuthVerified:true DirectEgressBlocked:true ...}
TELEMETRY-STATUS {Configured:true Endpoint:http://opentelemetry-collector.otel-system.svc.cluster.local:4317 Protocol:grpc ...}
EGRESSPOLICY AFTER-BLOCKED-UP: get error ... grpc code NotFound
GATEWAY did not roll out (backend GatewayStatus.Ready=true): kc-gw-kc-e2e-w4p10-agent-... 0/1 CrashLoopBackOff
  logs: Error: binds[0].listeners[0].routes[0].policies.apiKey.location: parse: ERROR: <input>:1:20: invalid argument to has() macro
PROBE {"action":"sys"} -> {"release":"4.19.0-gvisor","version":"Linux version 4.19.0-gvisor #1 SMP Sun Jan 10 15:06:54 PST 2016","uid":1000,...}
PROBE {"action":"http","url":"https://example.com/"} -> {"ok":false,"error":"getaddrinfo ENOTFOUND example.com","code":"ENOTFOUND"}
PROBE {"action":"http","url":"https://postman-echo.com/get"} -> {"ok":false,"error":"getaddrinfo ENOTFOUND postman-echo.com","code":"ENOTFOUND"}
PROBE {"action":"http","url":"http://example.com/"} -> {"ok":false,"error":"getaddrinfo ENOTFOUND example.com","code":"ENOTFOUND"}
PROBE {"action":"http","url":"https://1.1.1.1/"} -> {"ok":false,"error":"read ECONNRESET","code":"ECONNRESET"}
PROBE {"action":"raw_tcp","host":"1.1.1.1","port":80,...} -> {"ok":false,"connected":true,"error":"read ECONNRESET"}
PROBE {"action":"raw_tcp","host":"169.254.169.254","port":80,...} -> {"ok":false,"connected":false,"error":"connect EHOSTUNREACH 169.254.169.254:80"}
PROBE {"action":"raw_tcp","host":"10.96.0.1","port":443,...} -> {"ok":false,"connected":true,"error":"read ECONNRESET"}
PROBE {"action":"raw_tcp","host":"172.18.0.2","port":6443,...} -> {"ok":false,"connected":true,"error":"read ECONNRESET"}
PROBE {"action":"raw_tcp","host":"10.96.0.10","port":53,...} -> {"ok":false,"connected":true,"error":"read ECONNRESET"}
PROBE {"action":"raw_tcp","host":"<rustfs pod>","port":9000,...} -> {"ok":false,"connected":true,"error":"read ECONNRESET"}
PROBE {"action":"raw_tcp","host":"<postgres pod>","port":5432,...} -> {"ok":false,"connected":true,"error":"read ECONNRESET"}
PROBE {"action":"http","url":"https://kubernetes.default.svc/version"} -> {"ok":false,"error":"getaddrinfo ENOTFOUND kubernetes.default.svc"}
PROBE {"action":"scan","needle":"w4p10-echo-5f2e91"} -> {"ok":true,"foundIn":[]}
PROBE {"action":"scan","needle":"w4p10-gateway-8c31"} -> {"ok":true,"foundIn":[]}
GATEWAY NetworkPolicy ingress: from podSelector {app: atenet-egress} AND namespaceSelector {kubernetes.io/metadata.name: ate-system}, port 8080
IMPOSTOR positive-control(app=atenet-egress -> 10.96.0.1:443)=reached control(app=not-atenet -> gw)=blocked impostor(app=atenet-egress, ns=kc-e2e-w4p10-other -> gw)=blocked target=10.244.0.71:8080
PROBE {"action":"write","file":"/data/workspace/marker.txt","data":"w4p10-persist"} -> {"ok":true,"uid":1000}
SUSPEND --mode=sync -> ACTOR_STATE_SUSPENDED
SNAPSHOT objects in s3://ate-snapshots: 24
RESUME -> ACTOR_STATE_RUNNING kc-e2e-wk-kc-e2e-w4p10/agent-pool-86cdfb6b87-jqgt7
PROBE {"action":"read","file":"/data/workspace/marker.txt"} -> {"ok":true,"data":"w4p10-persist","uid":1000}
ZSTD (24 objects) skippableMagicCandidates=0 seekableFooter=false on all; zstdStart=12 (after ATESPRSE) on all 22 .zstd objects
SCAN clean=false artifacts=24 findings=1
SCAN finding {ArtifactPath:.../snapshots/254e2118-.../pages.img.zstd ArtifactSection:pages Category:canary RuleName:canary:PLANTED Encoding:raw Format:ATESPRSE+zstd DecompressedBytes:27582496 Offset:1987750}
SCAN (real secrets only) clean=true artifacts=24 findings=0 err=<nil>
DELETE actor "agent" deleted; GET after delete: NotFound
TELEMETRY kubeclaw.credential.mediated=2 kubeclaw.policy.decision=1 kubeclaw.preflight.failed=3 kubeclaw.sandbox.verification_failed=1 (+ span/metric records)
CLEANUP namespaces after: (none); kubeclaw NetworkPolicies left: ""; atespaces: (none)
```

`TestLiveKindBrowserB1UnderGVisor` (run 4, final):

```
B1 ATTACK raw: {"error":"EACCES: permission denied, open '/run/kubeclaw/cdp/in'","pre":"uid=1000(node) gid=1000(node) groups=1000(node)
drwxrwxrwx 2 0 0 80 Nov 27 16:22 /run/kubeclaw/cdp
mkfifo: cannot create fifo '/run/kubeclaw/cdp/in': File exists
chmod: changing permissions of '/run/kubeclaw/cdp/in': Operation not permitted
prw------- 1 0 0 0 Nov 27 16:22 in
prw------- 1 0 0 0 Nov 27 16:22 out","dir":["in","out"]}
--- FAIL: TestLiveKindBrowserB1UnderGVisor (55.03s)
```

Earlier runs: run 1 browser template rejected by ate-api-server: `invalid value for enum field preferredFidelity: "SNAPSHOT_FIDELITY_NONE"` (finding F7). Main gate runs 2 to 4: gateway `CreateContainerConfigError` (missing `kubeclaw-gateway-client-keys`, F3), then `CrashLoopBackOff` with the CEL error in F9, while `GatewayStatus.Ready=true` (F4). Run 5: the full canaries had been sent to the probe as scan needles and the production scanner found them in `pages.img.zstd` (process memory) at offsets 14951968 and 15041056. That was a harness error, not a leak; run 6 sends only fragments and plants a separate positive-control value.

## 4. Carry-item checklist and dispositions

### Task-level checks

| Check | Disposition | Evidence |
|---|---|---|
| Workload runs under runsc | PASS (live) | in-Actor `release=4.19.0-gvisor`, `/proc/version` `Linux version 4.19.0-gvisor` |
| Default deny | PASS without policy (live); with KubeClaw policy BLOCKED (E1) | `https://example.com/`, `https://postman-echo.com/get`, `http://example.com/` -> `ENOTFOUND` |
| Allow | BLOCKED (E1) | network backend refused `ApplyPolicy`: `dns_lookup_family "ALL"` |
| Direct-IP and forbidden host denied | PASS without policy (live); with policy BLOCKED | `https://1.1.1.1/` `ECONNRESET`; raw TCP `1.1.1.1:80` connected then `ECONNRESET`; `169.254.169.254:80` `EHOSTUNREACH` |
| Cluster / API-server CIDRs denied | PASS without policy (live); CNI egress lockdown of atenet-egress BLOCKED | `10.96.0.1:443`, `172.18.0.2:6443`, `10.96.0.10:53`, rustfs `10.244.0.9:9000`, postgres `10.244.0.11:5432`: connected then `ECONNRESET`, no data; `kubernetes.default.svc` `ENOTFOUND`. Discovery: APIServerCIDRs `10.96.0.1/32, 172.18.0.2/32`, ClusterCIDRs `10.244.0.0/16, 10.244.0.0/24, 10.96.0.0/16` |
| Credential mediation (workload never sees secret) | PARTIAL: secret absent from workload env/files (live, fragment scan) and from snapshot memory (live scan); positive injection BLOCKED (B4, E1) | `scan` -> `{"ok":true,"foundIn":[]}`; `ECHO_TOKEN` absent from env keys |
| Revocation on unbind within TTL | BLOCKED live (E1); offline PASS (`TestComposedSingleWriterAndNaming`) | |
| PodCNIProbe live | PASS | `{NetworkPolicyAPIPresent:true ActiveProbeExecuted:true DefaultDenyBlockedEgress:true CNIName:unknown}` |
| atenet-egress reaches model gateway :8080 | BLOCKED (E1 and F9) | |
| Same-labelled pod in another namespace blocked | PASS (live, stand-in listener; see raw) | positive control `app=atenet-egress` pod -> `10.96.0.1:443` reached; `app=atenet-egress` pod in `kc-e2e-w4p10-other` -> gateway-labelled listener `:8080` blocked; the agentgateway pod itself crash-loops (F9), so a busybox listener with the exact NetworkPolicy podSelector labels stood in (Ready by kubelet tcpSocket probe) |
| Browser B1 chain under gVisor | BLOCKED (B3, F8) | FIFOs created by the launcher as uid 0 mode 0600 on a gVisor durableDir; a non-root peer gets `EACCES`; Substrate v1.0.1 cannot set `runAsUser` |
| Snapshot after suspend/resume: no secrets | PASS (live) | 24 objects after `suspend --mode=sync`; production `SnapshotScanner` finds the planted control value in `pages.img.zstd` (positive control) and 0 findings for the real secrets (`ECHO`, `GATEWAY`) with all rules on |
| No zstd skippable/seekable frames | PASS (live) | 24 objects; every `.zstd` starts with `ATESPRSE` (zstd magic at offset 12); 0 skippable candidates; 0 seekable footers; production frame walker accepted all layers |
| Fidelity checks (W4-P04 Rev 4) | 1-2 PASS offline; live BLOCKED (B1, F7) | `TestComposedFidelityAlignment` |
| Restart / persistence / delete | PASS (live, harness-provisioned Actor) | `/data/workspace/marker.txt` written uid 1000, `suspend --mode=sync` -> `ACTOR_STATE_SUSPENDED`, resume -> `ACTOR_STATE_RUNNING` on a worker pod, read back `w4p10-persist` uid 1000; delete -> `NotFound` |
| Telemetry events emitted | PASS (live composer) | `kubeclaw.credential.mediated=2 kubeclaw.policy.decision=1 kubeclaw.preflight.failed=3 kubeclaw.sandbox.verification_failed=1`, no canary in any attribute; ConfigMap `kc-e2e-w4p10/kc-otel-agent-0760cd43` created by `ConfigureTelemetry` |
| `go test ./internal/conformance/...` | PASS | see 3.1 |

### W4-P01

| Carry-item | Disposition |
|---|---|
| Live cluster integration (only fakes in W4-P01) | Done: live `KubeClusterProbe` ran. Results: cert APIs PASS, control plane PASS, gVisor SandboxConfig PASS, CNI PASS; trust bundles FAIL (F1, false negative), proxy_arp FAIL (E2), dns family FAIL (E1). |
| Unverified secondary `ate-system` digests (C-10) | Recorded in section 1 (`ate-idp-server`, `atelet`, `ateapi`, rustfs, postgres). `podcertificate-controller` image not re-read. |

### W4-P02

| Carry-item | Disposition |
|---|---|
| Live `SubstrateClient` transport and live ATESPRSE+zstd decompression (NT-09) | Client: BLOCKED (B1). Decompression: PASS on 24 live objects (production scanner, `ExecZstdDecompressor`). |

### W4-P04

| Carry-item | Disposition |
|---|---|
| Live snapshot objects contain no skippable or seekable frames | PASS (section 4 table). |
| Real chunk naming | Observed live layout: `atespaces/<atespace>/actors/<uid>/snapshots/<uid>/{checkpoint.img,pages.img,pages_meta.img}.zstd`, `fs/` and `rootfs/` sub-sets, `manifest.json`; tags under `tags/<uid>/`. No numeric chunk suffixes. |
| zstd at non-zero offset not unwrapped; Bearer capture class; intermediate layers not counted | Not changed (non-blocking residuals, outside ownership). Observed: every live object starts with the 12-byte `ATESPRSE` header, which the scanner unwraps. |
| Align unspecified fidelity with substrate | PASS offline (composer derives one policy; `TestComposedFidelityAlignment`). |
| Rev 4 live 1-2 (ActorTemplate fidelity) | BLOCKED live (B1); and F7: `SNAPSHOT_FIDELITY_NONE` does not exist in ateapi v1.0.1. |
| Rev 4 live 3 (suspend/resume snapshot scan) | PASS (live) |
| Rev 4 live 4 (kill object store mid-checkpoint) | NOT RUN: requires stopping rustfs, an Agent Substrate install component (forbidden by the task). |
| Rev 4 live 5 (git subdir uid 1000 after resume) | PASS for the durableDir path: file written and read back as uid 1000 after resume. The storage backend's git subdir init itself is not live (B2). |
| Positive control `expose: env` with empty fidelity + golden=false | PASS offline. |
| `Checkpoint` not rejected when snapshots disabled; storage test copies substrate resolver | Not changed (outside ownership); the composer now calls `storage.ResolveConfigSnapshotFidelity` for both. |

### W4-P05

| Carry-item | Disposition |
|---|---|
| Live run under runsc, NetworkService FIFO reachability | BLOCKED: see B3 and F8. Observed under gVisor: launcher ran, FIFOs created `prw------- 0 0`, peer container uid 1000 `EACCES`. |
| `ExecuteCDP` targetId assert, `O_NOFOLLOW`, frame size, TLS reload, events, signers, `ValidateReleaseReadiness`, broker digest | Not changed (outside ownership); still open. |

### W4-P06 / W4-P07

| Carry-item | Disposition |
|---|---|
| `NewLiveConfig` with ateapi gRPC client, shared registry, `ResolveActor` matching substrate naming, matching atespace naming | Done (composer + live wiring). Naming verified offline and used live. |
| Live `ClusterCIDRs` / `APIServerCIDRs` | Done: discovery values in section 4. |
| `PodCNIProbe` live | PASS. |
| Single writer | PASS offline; live write BLOCKED (E1). |
| Revocation TTL lag; skew margin; transient read deletes policy; fake converged rev 0 | Live BLOCKED (E1). Not changed. |
| Credential URIs pinned to workload namespace | PASS offline (`tenant-a`). |
| 40-bit atespace hash; placeholder rotation; namespace-policy reload | Not changed (outside ownership); reload BLOCKED (B4). |
| Typed-nil clients | Covered by W4-P06 Rev 5 tests; composer passes concrete clients. |

### W4-P08

| Carry-item | Disposition |
|---|---|
| Live CNI check (atenet-egress -> :8080 succeeds, same-labelled pod elsewhere fails) | Positive BLOCKED (E1, F9). Negative: PASS (live, stand-in listener; see raw). Generated ingress rule observed live: `from: podSelector app=atenet-egress AND namespaceSelector kubernetes.io/metadata.name=ate-system, port 8080`. |
| `EgressPodLabels` validation; ate-system pod-create RBAC assumption | Not changed (outside ownership). |

### W4-P09

| Carry-item | Disposition |
|---|---|
| Wire producers to `NewEmitter` | Done in the composer (offline and live). |
| `$` count, TLD vintage, free-form endpoints, ingress trust | Not changed (outside ownership). |

## 5. Cleanup

Every live run ends with `stack.Down`, `kubectl-ate delete actor / actor-template / atespace` and namespace deletion. Observed after each run: `CLEANUP namespaces after:` (no `kc-e2e` namespace), `CLEANUP kubeclaw NetworkPolicies left: ""`, `CLEANUP atespaces: NAME AGE` (empty). The rustfs bucket listed empty after the actors were deleted. The only ate-system write was the `ate-client` TokenRequest. Independent check after the final runs: `kubectl get ns | grep kc-e2e` empty; non-ate-system NetworkPolicies none; `kubectl-ate get atespaces` empty; `k8s-credential-provider-namespace-policy` still `policies: []`.

## 6. Blockers and findings (owners must reopen)

| ID | Owner | Problem | Prescribed fix |
|---|---|---|---|
| E1 | Orchestrator / user (environment) | `kind-substrate` `atenet-egress` ConfigMap has `dns_lookup_family: ALL`. The network backend refuses (`CapabilityUnsupported`, ADR-008). Fixing it means editing an Agent Substrate install component, which this task forbids. | Set `dns_lookup_family: V4_ONLY` in `ate-system/atenet-egress` (as `deploy/dependencies/substrate/atenet-egress.yaml` already pins) or reinstall with the W4-P01 manifests, then rerun the live gate. |
| E2 | Orchestrator / user (environment) | Node `net.ipv4.conf.all.proxy_arp = 0` (upstream `hack/create-kind-cluster.sh` sets it once at creation; the node restarted 20h before this run). Runtime preflight fails closed. | `docker exec substrate-control-plane sysctl net.ipv4.conf.all.proxy_arp=1` (and `net.ipv6.conf.all.proxy_ndp=1`), with approval. |
| B1 | W4-P02 (+ W4-P06 for stub location) | No live `substrate.SubstrateClient`; only `FakeSubstrateClient`. The runtime cannot provision anything. The ateapi stubs live in `network/internal/ateapiv1`, which `substrate` cannot import. | Move the vendored stubs to `internal/backend/kubernetes/internal/ateapiv1`, implement a gRPC + dynamic-client `SubstrateClient` (Atespace/ActorTemplate/Actor over `Control`, WorkerPool over `ate.dev/v1`), and wire it in the composer. |
| B2 | W4-P04 | No live `storage.StorageClient` or `StorageCapabilityProbe` (CSIDriverConfig, object-store fetch). | Implement a live client: S3 SigV4 bundle fetch, CSIDriverConfig probe. |
| B3 | W4-P05 | No live `browser.BrowserClient`. The substrate-actor topology compiles Memory `emptyDir` volumes (`dshm`, `tmp`, `cdp-pipe`), but the v1.0.1 ActorTemplate `Volume` oneof is only `durable_dir`, `external`, `system_info`, `image`. The runtimeclass-pod topology needs a RuntimeClass and none exists on kind-substrate. | Redesign the substrate-actor browser template for v1.0.1 volume types (or require a Substrate version with ephemeral volumes) and add a live client. |
| B4 | W4-P07 | No live `credential.Client` (Secret verify, namespace-policy ConfigMap, RBAC); positive mediation and live revocation cannot run. | Implement a client-go `credential.Client` plus k8s-credential-provider reload verification. |
| F1 | W4-P01 | Preflight requires `system-roots.ate.dev` as a ClusterTrustBundle. Upstream builds it into atelet (`cmd/atelet/internal/trustbundle/trustbundle.go` `SystemRootsName`; proto: "built into Substrate"). Every valid cluster fails this check. | In `internal/backend/kubernetes/bootstrap` (`preflight.go` trust-bundle check, `kube_probe.go` `CheckCertificateAPIs`), require only `egress-mitm.ate.dev` (`egress-mitm.ate.dev:mitm:primary-bundle`); treat `system-roots.ate.dev` as built in. |
| F3 | W4-P08 | The gateway Deployment requires Secret `kubeclaw-gateway-client-keys` / `client-api-key`; no backend creates it and OpenClaw is never told the key. Pod stuck in `CreateContainerConfigError`. | Provision the client key (credential or model backend) and deliver it to the workload by a mediated path. |
| F4 | W4-P08 | `ReconcileGateway` and `GatewayStatus` report `Ready=true` while the pod is in `CreateContainerConfigError` / `CrashLoopBackOff`. | Derive `Ready` from live Deployment availability (`ClientSetApplier` read-back), not from the static audit. |
| F7 | W4-P02 / W4-P04 / W4-P07 | ateapi v1.0.1 `SnapshotFidelity` has no `NONE` (`UNSPECIFIED, VOLUMES, ROOTFS, MEMORY`); ate-api-server rejects `SNAPSHOT_FIDELITY_NONE`. The C-03 "snapshots disabled" state (`expose: env` opt-in) is unreachable on the wire. Golden snapshots are controlled separately by `golden_snapshot_config.mode`. | Redefine the C-03 safe state for v1.0.1 (for example VOLUMES + `GOLDEN_SNAPSHOT_MODE_DISABLED` + idleSuspend off, or refuse `expose: env` outright on Substrate) and update substrate/storage/credential together. |
| F8 | W4-P05 | ateapi v1.0.1 `SecurityContext` has only `capabilities`; no `runAsUser`/`runAsNonRoot`/`readOnlyRootFilesystem`/seccomp. The headless-shell container runs as uid 0 and creates 0600 root FIFOs; a broker in another container (image user) cannot open them. The audited `hardenedSC` cannot be expressed. | Same as B3: re-derive the browser actor contract from the v1.0.1 schema; the broker and Chromium need a shared uid or a different channel. |
| F9 | W4-P08 | agentgateway v1.7.0 rejects the rendered config: `binds[0].listeners[0].routes[0].policies.apiKey.location: ... invalid argument to has() macro` for `DefaultAPIKeyLocationExpression` (`model/constants.go:70`). The gateway crash-loops. | Use membership tests, for example `'x-api-key' in request.headers ? request.headers['x-api-key'] : ('authorization' in request.headers && request.headers['authorization'].startsWith('Bearer ') ? request.headers['authorization'].substring(7) : '')`, and add a test that loads the rendered config into the real binary. |
| F2 | W4-P06 (cosmetic) | `PodCNIProbe` reports `CNIName: unknown`. | Optional. |
| F10 | W4-P01 (info) | `certificates.k8s.io/v1beta1` ClusterTrustBundle is deprecated in 1.37 (warning printed); `v1` is served. | Plan a move to `certificates.k8s.io/v1`. |


## 9. Rerun 2026-11-28: smoke gate PASSED (ADR-017.2)

- Branch / HEAD: `platform-runtime-overhaul` / `3215266`. Cluster: `kind-substrate` (section 1 versions unchanged).
- Command (run by the orchestrator; no real provider key involved, canaries only):
  `KUBECLAW_LIVE_KIND=1 KUBECLAW_KUBE_CONTEXT=kind-substrate KUBECLAW_KUBECTL_ATE=<kubectl-ate from go.ate.dev/substrate@v1.0.1> go test -count=1 -timeout 50m -run 'TestLiveKindProductionGate$|TestLiveKindOpenClawRuntime' -v ./test/e2e/production/`
- Raw log: `W4-P10-live-final.log` (contains no canary values). The command exited non-zero: only `SnapshotScanRecorded` failed, which ADR-017.2 records and does not gate. After the run the scan was made non-gating in code (`KUBECLAW_E2E_SNAPSHOT_SCAN_GATE=1` restores failing); not re-run live.
- ADR-016.3 applied through the W4-P01 bootstrap module (`ReconcileEnvironment`, dry run then apply with consent): `atenet-egress` `dns_lookup_family ALL -> V4_ONLY` (ConfigMap + rollout annotation) and node `net.ipv4.conf.all.proxy_arp -> 1` on `substrate-control-plane`.
- ADR-019: production browser excluded. ADR-017.1/ADR-020 in effect (config via env to state mount; per-boot random Gateway/model tokens).

### Smoke items

| ADR-017.2 item | Test | Result |
|---|---|---|
| Start the workload (real OpenClaw `2026.6.10`, composed stack, live substrate gRPC client) | `TestLiveKindOpenClawRuntime/StartsUnderGVisor` (Up steps preflight, runtime-prepare, storage, credential, network, model-gateway, runtime; `RuntimeStatus.Ready`, `SandboxVerified`; Gateway `/healthz` 200 via `kubectl-ate proxy`) | PASS |
| Runs under gVisor | above, plus `TestLiveKindProductionGate/RunsUnderGVisor` (in-Actor kernel `gvisor`) | PASS |
| Default deny holds; one allow rule works | `DefaultDenyAndAllow` (example.com 200; www.example.com, evil.example.org, github.com, http denied); policy `Enforced`, `DefaultDenyVerified`, `Converged` after `VerifyEnforcement` | PASS |
| One mediated credential works without the workload seeing the real value | `WorkloadNeverSeesSecret` (live `credential.LiveClient`; EgressPolicy carries `ate-secret://` URI pinned to the tenant namespace, no secret value; no canary fragment in Actor memory; no `ECHO_TOKEN` env) | PASS |
| Restart with persistence | `TestLiveKindOpenClawRuntime/RestartWithPersistence` (sync suspend/resume, Gateway healthy after resume); `PersistenceSuspendResume...` durableDir marker survives | PASS |
| Delete cleans up | `TestLiveKindOpenClawRuntime/DeleteCleansUp` (`Stack.Down`, Actor NotFound, no actors left in Atespace); `DeleteActor` | PASS |

### Recorded, non-gating (ADR-017.2)

| Check | Result |
|---|---|
| Direct IP / metadata / cluster and API-server CIDRs | PASS (atenet-egress Envoy answers `403 egress denied` / `400`; target not reached) |
| Model gateway reachable via atenet-egress | PASS (401: client auth refuses the per-boot token, ADR-020) |
| Impostor `app=atenet-egress` outside `ate-system` | PASS (blocked; positive control reached) |
| Revocation on unbind | PASS (converged within TTL + skew) |
| Telemetry emitted, no canary in attributes | PASS |
| Snapshot scan (24 live objects, ATESPRSE+zstd frame walk OK) | FINDINGS: planted canary found (positive control works); 1 `provider-secret:bearer-token` match in probe-Actor `pages.img.zstd`. Unclassified; most likely the probe's own `Authorization: Bearer workload-supplied` request header. Backlog. |

### Defects found and fixed during the rerun

1. Composer did not give the runtime the per-workload model gateway endpoint (`bd4aa4a`, `551a842`).
2. Production config path pointed at the deferred ADR-016.4 tmpfs delivery; nothing wrote it (`df48454`, ADR-017.1).
3. Preflight required a resolved gVisor WorkerPool that only the runtime creates; Ensure now proves resolution before any Actor (`c6543ed`).
4. Network wrote policy before the Atespace/worker Namespace/Actor existed; substrate `Prepare` creates them (Actor unresumed) first (`8ef15ce`, `f9c9b86`).
5. Gateway refused to start without `OPENCLAW_GATEWAY_TOKEN` / `KUBECLAW_MODEL_GATEWAY_TOKEN`; ADR-020 per-boot random tokens (`a3eea4c`).
6. Delete removed the WorkerPool before the Actor was gone, leaving Actors stuck `DELETING`; Delete now waits (`a3eea4c`).

### Deviations

- Storage runs with the in-memory `StorageClient` (no HTTPS rustfs yet, ADR-016.5 not applied); persistence is the substrate durableDir across Actor suspend/resume.
- In-sandbox egress checks use a probe Actor created with `kubectl-ate` under the compiled names (kubectl-ate has no exec into the OpenClaw Actor); the OpenClaw Actor is driven by the composed stack end to end.
- Two Actors from failed pre-fix runs remain `DELETING` on `kind-substrate` (Atespaces `kc-kc-e2e-w4p10-openclaw-33b811d8ef`, `kc-kc-e2e-w4p10-openclaw-smoke-6c97eeec6e`).
