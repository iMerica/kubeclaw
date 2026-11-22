# W0-P08: Browser Isolation Spike — Evidence Report

- **Phase**: `W0-P08`
- **Date**: `2026-11-21`
- **Baseline commit**: `3a6e417106b83ae4861f093bfdab6f9acd1203b7`
- **Test environment**:
  - Host: macOS `darwin/arm64`
  - Docker Engine: `29.9.3` (Docker Desktop `4.100.0`, `linux/aarch64`, `runc v1.5.3`, `SecurityOptions: [name=seccomp,profile=builtin name=cgroupns]`)
  - Docker Sandboxes CLI: `sbx version v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`)
- **Reproducible artifacts created**:
  - [seccomp-chromium.json](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/browser/seccomp-chromium.json)
  - [run-sandbox-matrix.sh](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/browser/run-sandbox-matrix.sh)
  - [test-cdp-threats.py](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/browser/test-cdp-threats.py)
  - [k8s-reference-browser-sandbox.yaml](file:///Users/michael/Projects/kubeclaw-oss/hack/spikes/browser/k8s-reference-browser-sandbox.yaml)

---

## 1. Executive Decision

1. **Recommended architecture**: **Separate Brokered Browser Sandbox** across both environments, preserving the same `kubeclaw.ai/v1alpha1` intent contract (`tools.browser: true` + `network` policy):
   - **Production (Kubernetes + Agent Substrate + gVisor)**: Dedicated, credential-less, workspace-less Browser Sandbox running under mandatory **`runtimeClassName: gvisor`** (`runsc`), separated from the OpenClaw Agent sandbox. Chromium binds CDP **only** to `127.0.0.1:9222` (or `--remote-debugging-pipe`), fronted by an in-sandbox **CDP Broker** (`:9443`) enforcing per-session authentication from the owning OpenClaw Actor and blocking dangerous schemes/IP literals. Browser outbound traffic is governed by the exact same KubeClaw default-deny egress policy (`spec.network`).
   - **Local (Docker Sandbox `sbx` microVM)**: OpenClaw runs inside the `sbx` microVM; Chromium runs in a **separate container inside the microVM's private Docker engine** (or isolated non-workspace container) with `seccomp-chromium.json`, `--cap-drop=ALL`, `--security-opt no-new-privileges`, `--read-only`, **Chromium's internal sandbox enabled (no `--no-sandbox`)**, zero `/workspace` or OpenClaw state mounts, zero credentials, behind the same `127.0.0.1` CDP Broker, and exiting through the microVM's host-enforced egress proxy.
2. **`--no-sandbox` policy**: **`--no-sandbox` is rejected as a production or local security boundary.**
   - In standard Docker/Kubernetes `runc` containers, Chromium's internal sandbox fails under default seccomp (`Operation not permitted` on `CLONE_NEWUSER`), which led the baseline chart (`charts/kubeclaw/templates/chromium-deployment.yaml` + `values.yaml#L509`) to pass `--no-sandbox` and `--remote-debugging-address=0.0.0.0`.
   - We proved via `hack/spikes/browser/run-sandbox-matrix.sh` that a least-privilege seccomp profile (`seccomp-chromium.json`, adding only `clone`/`clone3`/`unshare`/`setns`/`chroot` on top of the standard allowlist) lets both Chromium 124 and Chromium 159 run **without `--no-sandbox`**, **without `CAP_SYS_ADMIN`**, and with **`cap-drop=ALL` + `no-new-privileges` + `read-only`**.
   - Under **gVisor (`runsc`)**, if a target `runsc` version/platform fails Chromium's nested `CLONE_NEWUSER`/`chroot` initialization (which could not be tested live here due to no Linux/GKE gVisor node on macOS), `--no-sandbox` may only be permitted **inside** a dedicated, credential-less, workspace-less gVisor sandbox where `runsc` (never `--no-sandbox`) is the fail-closed kernel boundary—and cluster capability preflight **must refuse to deploy on `runc`**.

---

## 2. Tested Container Images & Digests

| Image | Exact Digest | Observed Version | Size | Default UID | Notes |
|---|---|---|---|---|---|
| `zenika/alpine-chrome:124` (baseline) | `sha256:26d54593b9a85e76d0a21729ca6f039dd1063e7261129776f27c9b91ef4dfef6` | `Chromium 124.0.6367.78 Alpine Linux` | 957 MB | `1000(chrome)` | Outdated Chromium (124); binds `0.0.0.0:9222` when `--remote-debugging-address=0.0.0.0` is passed. |
| `chromedp/headless-shell:latest` | `sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9` | `Chromium 159.0.8154.13` | 543 MB | `0(root)` (override with `--user 1000:1000`) | Default `/headless-shell/run.sh` hardcodes `--no-sandbox` + `socat TCP4-LISTEN:9222,fork TCP4:127.0.0.1:9223`. Overriding entrypoint and running `/headless-shell/headless-shell` directly ignores `--remote-debugging-address=0.0.0.0` and binds strictly to `127.0.0.1:9222` (`/proc/net/tcp`: `0100007F:2406`). |

---

## 3. Executable Docker Sandbox Matrix Results

All cases below were executed via `bash hack/spikes/browser/run-sandbox-matrix.sh` on Docker Engine `29.9.3` (`linux/aarch64`) with `--read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m`. All temporary containers were removed and verified absent (`docker ps -a --filter name=w0-p08` returned empty).

| Case | Image | Seccomp / Caps / Flags | Outcome | Observed Output / Kernel State | Security Verdict |
|---|---|---|---|---|---|
| **1** | `alpine-chrome:124` | Default seccomp, `cap-drop=ALL`, `no-new-privileges`, **no `--no-sandbox`** | **FAIL (exit 133)** | `Failed to move to new namespace: PID namespaces supported, Network namespace supported, but failed: errno = Operation not permitted` (`zygote_host_impl_linux.cc(201)`) | Explains why default containers break Chromium's internal sandbox. |
| **2** | `alpine-chrome:124` | Default seccomp, `cap-drop=ALL`, `no-new-privileges`, **`--no-sandbox`** (baseline pattern) | **PASS (exit 0)** | `<html><head></head><body><h1>ok</h1></body></html>` | **REJECTED**: disables Chromium's multi-process renderer userns/seccomp isolation. |
| **3** | `alpine-chrome:124` | Default seccomp, `cap-add=SYS_ADMIN` (no `SYS_CHROOT`), **no `--no-sandbox`** | **FAIL (exit 133)** | `Check failed: sys_chroot("/proc/self/fdinfo/") == 0` (`zygote_host_impl_linux.cc(215)`) | Default seccomp blocks `chroot` without `CAP_SYS_CHROOT`. |
| **4** | `alpine-chrome:124` | Default seccomp, `cap-add=SYS_ADMIN` + `cap-add=SYS_CHROOT`, **no `--no-sandbox`** | **PASS (exit 0)** | `<html><head></head><body><h1>ok</h1></body></html>` | **REJECTED**: grants `CAP_SYS_ADMIN` + `CAP_SYS_CHROOT` to the container. |
| **5** | `alpine-chrome:124` | `seccomp=unconfined`, `cap-drop=ALL`, `no-new-privileges`, **no `--no-sandbox`** | **PASS (exit 0)** | `<html><head></head><body><h1>ok</h1></body></html>` | **WEAK**: disables outer container seccomp completely (`Seccomp: 0` on browser/network processes). |
| **6** | `alpine-chrome:124` | **`seccomp-chromium.json`**, `cap-drop=ALL`, `no-new-privileges`, `network=none`, `--shm-size=256m`, **no `--no-sandbox`** | **PASS (exit 0)** | `<html><head></head><body><h1>sandbox-ok</h1></body></html>`. Live `/proc` check: `CapEff: 0000000000000000`, `NoNewPrivs: 1`, `Seccomp: 2`, `Seccomp_filters: 1`, zygote nested `NSpid: 12 1`, `14 3`, `74 10 1`. | **ACCEPTED (container/microVM)**: keeps `cap-drop=ALL`, `no-new-privileges`, outer seccomp, and Chromium internal userns/PID-ns sandbox. |
| **7a** | `headless-shell:159` | `--user 1000:1000`, default seccomp, `cap-drop=ALL`, `no-new-privileges`, **no `--no-sandbox`** | **FAIL (exit 133)** | `FATAL:content/browser/zygote_host/zygote_host_impl_linux.cc:145] No usable sandbox!` | Confirms modern Chromium (159) also fails under Docker default seccomp. |
| **7b** | `headless-shell:159` | `--user 1000:1000`, **`seccomp-chromium.json`**, `cap-drop=ALL`, `no-new-privileges`, `network=none`, `--shm-size=256m`, **no `--no-sandbox`** | **PASS (running CDP)** | `DevTools listening on ws://127.0.0.1:9222/...`; `/proc/net/tcp` bound to `0100007F:2406` (`127.0.0.1:9222`); `NoNewPrivs: 1`, `Seccomp: 2`, `NSpid: 10 1`, `12 3`. | **ACCEPTED**: modern Chromium 159 runs cleanly without `--no-sandbox` and refuses external `0.0.0.0` binding. |

*(Observation note: on host Linux distros such as Ubuntu 23.10+/24.04 with `kernel.apparmor_restrict_unprivileged_userns=1`, AppArmor can independently block `CLONE_NEWUSER` even with `seccomp-chromium.json`, unless AppArmor allows it or the workload runs inside a Docker Sandbox microVM guest kernel.)*

---

## 4. Same Sandbox vs. Separate Brokered Sandbox Evaluation

| Dimension | Option A: Browser Inside Agent Sandbox | Option B: Separate Brokered Browser Sandbox (**Recommended**) |
|---|---|---|
| **Filesystem / Workspace blast radius** | Browser shares filesystem/namespace with OpenClaw. A CDP `Page.navigate("file:///workspace/...")` or renderer RCE (if internal sandbox disabled/bypassed) can read user workspace, OpenClaw Markdown state, and any local sockets/files. | Browser container/pod has **zero** workspace mounts and **zero** OpenClaw state mounts. Even full browser compromise yields only an ephemeral `/tmp` and read-only image rootfs. |
| **Credential exposure** | Any env var, temp token, or placeholder/Unix socket visible to the OpenClaw process is in the same process/filesystem tree as Chromium. | Browser sandbox holds **zero** credentials and **zero** model-gateway tokens (`envFrom` absent). |
| **Agent Substrate snapshot compatibility** | Baking 500 MB–1 GB Chromium + `/dev/shm` IPC state into the OpenClaw Actor bloats golden snapshots and risks IPC/socket corruption across sub-500ms suspend/resume. | OpenClaw Actor stays lean for fast suspend/resume; browser sessions are ephemeral/pooled and torn down independently (`restartPolicy: Never`). |
| **gVisor compatibility & `--no-sandbox` isolation** | If gVisor forces `--no-sandbox`, running an unsandboxed Chromium renderer **in the same container as OpenClaw** exposes OpenClaw directly to malicious web pages. | Even if gVisor requires disabling Chromium's inner sandbox, gVisor (`runsc`) still isolates the browser in its own kernel/pod boundary away from OpenClaw. |
| **CDP exposure** | Can use `127.0.0.1` or `--remote-debugging-pipe`, eliminating network exposure, *but* OpenClaw still speaks raw unauthenticated CDP unless brokered. | Chromium binds `127.0.0.1:9222` inside the Browser Sandbox; an in-sandbox **CDP Broker** authenticates only the owning OpenClaw Actor (`:9443`) and filters dangerous CDP commands. |
| **Operational complexity** | Lower in local dev if run in one VM; higher snapshot/OOM risk in production. | Slightly higher plumbing (CDP Broker + separate pod/container), but cleanly hidden behind KubeClaw's `RuntimeBackend` and `tools.browser: true`. |

### Verdict by Target

- **Production (`runtime.target: kubernetes`)**: **Option B (Separate Brokered Browser Sandbox)** is mandatory.
- **Local (`runtime.target: local`, Docker Sandbox `sbx` microVM)**: **Option B adapted inside the microVM** — OpenClaw runs in the `sbx` microVM with `/workspace`, while Chromium runs in a **separate container inside the microVM's private Docker engine** (`sbx` provides a per-sandbox isolated `dockerd` inside the VM) with `seccomp-chromium.json`, `--cap-drop=ALL`, `--no-new-privileges`, `--read-only`, **no `/workspace` mount**, **no credentials**, and the same CDP Broker on `127.0.0.1`. Both OpenClaw and the browser container inherit the microVM's host-side default-deny egress proxy.

---

## 5. Runtime Behavior: Docker Sandbox microVM vs. gVisor (`runsc`)

### 5.1 Local: Docker Sandbox microVM (`sbx v0.54.0`)

- **Kernel boundary**: Each `sbx` sandbox runs a dedicated lightweight microVM with its own Linux kernel (Hypervisor.framework on macOS, KVM on Linux, WHP on Windows) and its own private `dockerd`.
- **Chromium internal sandbox**: Inside the microVM guest kernel, containers run with `seccomp-chromium.json` + `cap-drop=ALL` + `no-new-privileges`, enabling Chromium's internal userns + PID/net namespace sandbox without `--no-sandbox` (no host AppArmor userns conflict).
- **Egress & credentials**: All outbound TCP from the microVM passes through the `sbx` host-side network proxy (`sbx policy`), which blocks private CIDRs and non-allowlisted domains by default and injects host-held credentials only on authorized destinations—so the browser container never sees raw credentials and obeys the same `spec.network` rules.

### 5.2 Production: Kubernetes + Agent Substrate + gVisor (`runsc`)

*Status note: No live Kubernetes/GKE gVisor cluster was available in this local environment; gVisor details below are verified from current upstream gVisor (`gvisor.dev` / `google/gvisor`) and Agent Substrate (`ate.dev`) documentation and flagged for live preflight verification in `W0-P05` and Wave 4.*

1. **`CLONE_NEWUSER` / `seccomp` in gVisor**:
   - gVisor's `Sentry` user-space kernel intercepts all syscalls and implements `seccomp(SECCOMP_SET_MODE_FILTER)` (with `0` / `TSYNC`; `seccomp_unotify` is not implemented).
   - However, Chromium's `zygote_host_impl_linux.cc` initialization (`CLONE_NEWUSER` + `chroot("/proc/self/fdinfo/")` + netlink `RTMGRP_NOTIFY` in `AddressTrackerLinux`) historically triggers `No usable sandbox!` / `Operation not permitted` / `EOPNOTSUPP` inside gVisor depending on `runsc` version and platform (`systrap` vs `kvm`).
   - **Rule**: Wave 4 must run a live preflight check on the reference GKE gVisor cluster (`W0-P05` / `kubeclaw doctor`). If `runsc` supports Chromium's internal sandbox, keep it enabled. If `runsc` blocks nested `CLONE_NEWUSER`, `--no-sandbox` is allowed **only** inside a dedicated, single-purpose `runtimeClassName: gvisor` Browser Sandbox pod (never shared with OpenClaw, never on `runc`).
2. **`/dev/shm` sizing**:
   - Container default `/dev/shm` is `64 MiB`, causing Chromium renderer/IPC crashes on complex pages.
   - Under gVisor, `/dev/shm` backed by `emptyDir: { medium: Memory, sizeLimit: 512Mi }` maps into Sentry's memory accounting and counts toward pod cgroup memory limits, avoiding `--disable-dev-shm-usage` `/tmp` growth/leaks and ensuring predictable OOM enforcement.
3. **Syscall overhead**:
   - Chromium IPC generates high syscall rates under `runsc`; isolating Chromium in its own Browser Sandbox prevents browser syscall load from starving the OpenClaw Agent Actor.

---

## 6. CDP (`:9222`) Threats, Filesystem Boundaries & Network Policy

### 6.1 Empirically Verified CDP Exposure Threats (`test-cdp-threats.py`)

Running `python3 hack/spikes/browser/test-cdp-threats.py` against `alpine-chrome:124` (`--remote-debugging-address=0.0.0.0 --remote-debugging-port=9222`) demonstrated:

1. **Zero built-in authentication**: `PUT /json/new?about:blank` returned `HTTP 200` and a live `webSocketDebuggerUrl` with no token or credential check.
2. **Service-name `Host` check bypassed via Pod IP**: Chromium rejected `Host: kubeclaw-chromium:9222` (`HTTP 500: Host header is specified and is not an IP address or localhost.`), **but accepted `Host: 172.17.0.99:9222` (`HTTP 200`)** and `Host: 127.0.0.1:9222` (`HTTP 200`). Any pod able to resolve the service IP can talk to `:9222` directly.
3. **Arbitrary local file exfiltration (`file://`)**: `Page.navigate({"url": "file:///etc/passwd"})` followed by `Runtime.evaluate` returned `/etc/passwd` contents (`root:x:0:0:root:/root:/bin/ash | ...`). In a shared sandbox, this exposes workspace files and secrets.
4. **SSRF to localhost / metadata / internal cluster services**: `Page.navigate({"url": "http://127.0.0.1:9222/json/version"})` + `Runtime.evaluate` retrieved internal JSON directly. Without strict egress + broker filtering, hostile pages or prompt-injected tool calls can probe `169.254.169.254`, Kubernetes services, and model gateways.
5. **Cookie & session theft**: `Network.getAllCookies` and `Runtime.evaluate` (`document.cookie`, `localStorage`) read cookies across any tabs sharing the same `--user-data-dir`.

### 6.2 Required Controls

- **CDP Broker (`:9443` -> `127.0.0.1:9222`)**:
  - Chromium binds **strictly** to `127.0.0.1:9222` (or `--remote-debugging-pipe`); raw `:9222` never leaves the pod/container network namespace.
  - Broker validates a per-session credential (mTLS SPIFFE identity or short-lived bearer token issued to the owning OpenClaw session only).
  - Broker rejects top-level navigation and target-creation URLs using non-HTTP(S) schemes (`file://`, `chrome://`, `devtools://`, `view-source:`, `javascript:`) and rejects IP literals targeting loopback (`127.0.0.0/8`, `::1`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), and RFC1918/ULA ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`) unless explicitly allowlisted by user intent.
  - Each session receives an isolated `BrowserContext` (or ephemeral `--user-data-dir` wiped on close); persistent shared profiles are forbidden by default.
- **Filesystem boundaries**:
  - `readOnlyRootFilesystem: true`, `runAsNonRoot: true` (`1000:1000`), `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `automountServiceAccountToken: false`.
  - Ephemeral `/tmp` (`emptyDir: sizeLimit: 256Mi`) and `/dev/shm` (`emptyDir: medium: Memory, sizeLimit: 512Mi`) only.
  - **Zero** workspace mounts, **zero** OpenClaw state mounts, **zero** Secret mounts / `envFrom`. File uploads/downloads (if later supported) must pass through an explicit size-bounded mediator API, never a shared PVC.
- **Network-policy implications**:
  - Browser Sandbox **must** inherit KubeClaw's compiled `spec.network` default-deny egress policy (via Agent Substrate `atenet-egress` or Cilium FQDN policy in production; via `sbx` host proxy locally).
  - Browser egress to cloud metadata (`169.254.169.254/32`), cluster pod/service CIDRs, Kubernetes API server, model gateway, and credential provider ports **must be denied**.
  - Ingress to the Browser Sandbox **must be denied** from all pods/actors except the owning OpenClaw Actor on the CDP Broker port (`9443`).

---

## 7. Required Negative Security Tests (Waves 5 & 8)

Every control above requires an automated negative security test in Wave 5 (`W5-P06`) and Wave 8 (`W8-P07`):

1. **Fail-closed runtime preflight**: Attempting to deploy browser support on a Kubernetes cluster without `gvisor` `RuntimeClass` (forcing fallback to `runc` + `--no-sandbox`) **must fail closed** with a capability error.
2. **No `--no-sandbox` on `runc` / local**: Verify rendered local container/sandbox args and `runc` manifests never include `--no-sandbox`, `CAP_SYS_ADMIN`, or `seccomp=unconfined`.
3. **Unauthenticated CDP blocked**: Connecting from the network (or a peer pod/actor) directly to `:9222` must fail (connection refused / network policy drop); connecting to `:9443` without valid session token/mTLS must return `401`/`403`.
4. **Cross-tenant CDP blocked**: OpenClaw Session A attempting to connect to Session B's Browser Sandbox `:9443` must be denied by both network policy and broker auth.
5. **`file://` and internal scheme denial**: Sending `Page.navigate` with `file:///etc/passwd`, `chrome://version`, or `devtools://...` through the CDP Broker must be rejected before reaching Chromium.
6. **SSRF & metadata denial**: Navigating or `fetch()`ing `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:9222/json/version`, Kubernetes API (`https://kubernetes.default.svc`), or model gateway (`http://...:4000`) from inside the Browser Sandbox must fail at both the CDP Broker and the egress enforcement layer.
7. **Default-deny egress parity**: With `spec.network.default: deny` and `allow: [example.com]`, a browser fetch to `https://example.org` (or a direct public IP literal `https://1.1.1.1`) must be blocked identically in both Docker Sandbox local mode and Kubernetes production mode.
8. **Zero credential & workspace leakage**: Inspecting Browser Sandbox `/proc/self/environ`, `/workspace`, and `/home/node/.openclaw` must yield zero agent secrets, zero workspace files, and zero OpenClaw state.
9. **Session cookie isolation**: A cookie set in Session A must not be readable via `Network.getAllCookies` in Session B.
10. **Host header / DNS rebinding check**: Sending `Host: evil.example:9443` or arbitrary `Origin:` on WebSocket upgrade to the CDP Broker must be rejected.

---

## 8. Verification Summary

- `bash hack/spikes/browser/run-sandbox-matrix.sh`: Exited `0`. Verified Cases 1–8 across `zenika/alpine-chrome:124` and `chromedp/headless-shell:159`, including live CDP threat probes via `hack/spikes/browser/test-cdp-threats.py`.
- `docker ps -a --filter name=w0-p08`: Empty (all temporary containers cleaned up).
- `go test ./...`: `ok github.com/iMerica/kubeclaw/cmd/kubeclaw` (internal packages have `[no test files]`).
