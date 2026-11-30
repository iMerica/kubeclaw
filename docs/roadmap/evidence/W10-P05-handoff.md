# W10-P05 Handoff: Universal OCE Product Contract

Date: 2026-11-29
Phase: `W10-P05`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Universal Control-Plane Invariant

- **OpenClaw Enterprise (OCE)** is the default and **only** supported control-plane foundation for KubeClaw.
- There is **no** user-facing OCE-versus-vanilla OpenClaw mode, flag, or product fork.
- Every KubeClaw workload—local or production—is anchored in OCE `Namespace`, `Agent`, `AgentRevision`, `IAMDriver`, and `SecretDriver` semantics.

## 2. The Only Intentional Execution Fork

| Dimension | Local (`runtime.target: local`) | Production (`runtime.target: kubernetes`) |
|---|---|---|
| **Control Plane** | Minimal local OCE (single-developer topology, Wave 13) | Production OCE deployment (private cloud / Kubernetes) |
| **Execution Backend** | Docker Sandbox (`sbx v0.54.0`) microVM | Kubernetes + Agent Substrate (`v1.0.1`) + gVisor (`20261102.0`) |
| **Egress Enforcement** | `sbx` per-sandbox default-deny proxy | `atunnel` + `atenet-egress` (`EgressPolicy`) + CNI `NetworkPolicy` |
| **Credential Mediation** | `sbx secret set-custom` (host-held) | `k8s-credential-provider` (`ate-secret://`) + Agentgateway (`v1.7.0`) |
| **Persistence** | Host `virtiofs` (`<WS_DIR>`, `<STATE_DIR>`) | 4-tier storage (`ExternalVolumes` / `durableDir` + sync suspend) |
| **Browser** | Dedicated `sbx` browser sandbox + CDP broker (ADR-015) | Dedicated gVisor browser pod + CDP broker (ADR-016.2) |

Local mode is strictly for developer ergonomics, policy verification, and local-to-production promotion—never a separate standalone product with its own control plane.

## 3. Post-Fusion CLI Semantics

- **`kubeclaw dev`**:
  1. Ensures the minimal local OCE control-plane topology is running.
  2. Normalizes `openclaw.yaml` through `internal/policy` (fail-closed `ErrCapability`).
  3. Creates/updates the local OCE `Namespace` and `Agent`, admits an immutable `AgentRevision`, and binds execution to KubeClaw's Docker Sandbox (`sbx`) backend.
  4. Preserves local default-deny egress, mediated credentials, and host `virtiofs` persistence.
- **`kubeclaw deploy`**:
  1. Authenticates to the target production OCE control plane.
  2. Validates `openclaw.yaml` against production capabilities fail-closed (`ErrCapability` / exit 2).
  3. Submits the `Agent` + KubeClaw runtime policy intent to OCE, admitting an immutable `AgentRevision` reconciled by OCE's `ComputeDriver` -> KubeClaw Agent Substrate + gVisor backend.
  4. Supports `--dry-run` / semantic diff comparing local vs production OCE revision + KubeClaw policy compilation (`W13-P05`).
- **`kubeclaw status` / `doctor` / `logs` / `connect`**:
  - Read canonical revision/identity state from OCE combined with KubeClaw runtime health, policy convergence, and redacted diagnostics.
- **`kubeclaw policy` / `allow` / `deny` / `model` / `credential`**:
  - Edit and validate KubeClaw runtime policy intent locally before submitting a new immutable OCE revision.

## 4. Verification Commands & Results

- `git diff --check`: clean.

## 5. Follow-up Phase IDs

- `W10-P06` (OCE fusion architecture gate)
- `W11-P01..W11-P06` (Control-plane fusion)
- `W13-P01..W13-P06` (Local OCE developer experience)
