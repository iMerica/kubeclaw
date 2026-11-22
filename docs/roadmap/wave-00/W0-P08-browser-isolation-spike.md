---
id: "W0-P08"
wave: 0
title: "Browser isolation spike"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P01"
agent:
  tier: "economical"
  role: "browser-security-spike-agent"
parallel_group: "runtime-spikes"
ownership:
  read:
    - "hack/spikes/browser/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/browser/**"
    - "docs/roadmap/evidence/W0-P08-browser.md"
acceptance:
  - "A preferred browser isolation architecture is recommended."
  - "`--no-sandbox` is not accepted as a production security boundary."
  - "Threats and required negative tests are specified."
verification:
  - "go test ./..."
deliverables:
  - "hack/spikes/browser/**"
  - "docs/roadmap/evidence/W0-P08-browser.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P08 Browser isolation spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Browser isolation spike.

## Tasks

1. Replace assumptions from the current standalone Chromium `--no-sandbox` path with executable tests.
2. Evaluate browser inside the same sandbox versus a separate brokered sandbox.
3. Test local Docker Sandbox and production gVisor feasibility.
4. Document CDP exposure, filesystem access and network-policy implications.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] A preferred browser isolation architecture is recommended.
- [x] `--no-sandbox` is not accepted as a production security boundary.
- [x] Threats and required negative tests are specified.

## Verification

```bash
go test ./...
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

### Handoff Report (`W0-P08`)

- **Changed files**:
  - `hack/spikes/browser/seccomp-chromium.json` (least-privilege seccomp profile enabling Chromium internal sandbox with `cap-drop=ALL` and `no-new-privileges`)
  - `hack/spikes/browser/run-sandbox-matrix.sh` (executable 8-case Docker sandbox matrix for Chromium 124 and Chromium 159)
  - `hack/spikes/browser/test-cdp-threats.py` (stdlib Python CDP threat verification script)
  - `hack/spikes/browser/k8s-reference-browser-sandbox.yaml` (reference production gVisor + CDP Broker + NetworkPolicy pattern)
  - `docs/roadmap/evidence/W0-P08-browser.md` (complete evidence report)
  - `docs/roadmap/wave-00/W0-P08-browser-isolation-spike.md` (acceptance checklist, handoff, `status: "review"`)
- **Exact upstream versions/digests observed**:
  - `zenika/alpine-chrome:124@sha256:26d54593b9a85e76d0a21729ca6f039dd1063e7261129776f27c9b91ef4dfef6` (`Chromium 124.0.6367.78 Alpine Linux`, uid `1000`)
  - `chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9` (`Chromium 159.0.8154.13`, default uid `0` overridden to `1000`)
  - Docker Engine `29.9.3` (Docker Desktop `4.100.0`, `linux/aarch64`, `runc v1.5.3`, `SecurityOptions: [name=seccomp,profile=builtin name=cgroupns]`)
  - `sbx version v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`)
- **Commands run and results**:
  - `bash hack/spikes/browser/run-sandbox-matrix.sh`: exit `0`. Proved default Docker seccomp fails Chromium internal sandbox (`Operation not permitted` / `No usable sandbox!`), `--cap-add=SYS_ADMIN` without `SYS_CHROOT` fails `sys_chroot`, while `seccomp-chromium.json` + `--cap-drop=ALL` + `--security-opt no-new-privileges` + `--read-only` succeeds on both Chromium 124 and Chromium 159 with `NoNewPrivs: 1`, `Seccomp: 2`, and nested `NSpid`. Also proved Chromium 159 ignores `--remote-debugging-address=0.0.0.0` and binds `127.0.0.1:9222` (`0100007F:2406`).
  - `python3 hack/spikes/browser/test-cdp-threats.py`: exit `0` (invoked by `run-sandbox-matrix.sh` Case 8). Proved unauthenticated target creation, `Host: <pod-ip>:9222` bypass (`HTTP 200`), `file:///etc/passwd` local read, SSRF (`http://127.0.0.1:9222/json/version`), and `Network.getAllCookies` extraction.
  - `docker ps -a --filter name=w0-p08`: empty (all temporary containers cleaned up).
  - `go test ./...`: `ok github.com/iMerica/kubeclaw/cmd/kubeclaw` (all `internal/*` packages `[no test files]`).
- **Decisions made**:
  - **Recommended architecture**: Separate Brokered Browser Sandbox (separate `gvisor` pod/actor in production; separate container inside the `sbx` microVM's private Docker engine locally) with zero workspace mounts, zero OpenClaw state mounts, zero credentials, `127.0.0.1:9222` Chromium + authenticated scheme-filtering CDP Broker (`:9443`), and inherited KubeClaw default-deny egress policy.
  - **Seccomp & sandbox policy**: `--no-sandbox` is never accepted as a security boundary or fallback on `runc`. Local and `runc` containers must keep Chromium's internal sandbox enabled via `seccomp-chromium.json`. Production enforces `runtimeClassName: gvisor` fail-closed.
- **Unresolved risks**:
  - No live Kubernetes/GKE gVisor (`runsc`) cluster was available locally on macOS; whether the pinned target `runsc` version/platform supports Chromium's nested `CLONE_NEWUSER`/`chroot` zygote sandbox (versus relying solely on `runsc` around a dedicated single-purpose browser pod) must be verified in `W0-P05` / Wave 4 preflight.
  - Host Linux distributions with `kernel.apparmor_restrict_unprivileged_userns=1` (Ubuntu 23.10+) require AppArmor allowance if running Chromium in host `runc` rather than inside a Docker Sandbox microVM guest kernel.
  - CDP Broker (`kubeclaw-cdp-broker`) does not exist yet and must be implemented or sourced in Wave 3/4.
- **Follow-up phase IDs**: `W0-P05`, `W0-P10`, `W0-P12`, `W1-P01`, `W1-P04`, `W3-*` (Local Docker backend), `W4-*` (Production gVisor backend), `W5-P06` (Cross-backend negative security suite), `W8-P07` (Independent security review).
