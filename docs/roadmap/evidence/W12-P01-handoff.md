# W12-P01 Handoff: OCE Production Integration Seam

Date: 2026-11-29
Phase: `W12-P01`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Decision (`ADR-023`)

- **Selected Seam**: Single custom OCE `ComputeDriver` (`kubeclaw-agent-substrate`) backed by `internal/oce` + `internal/backend/kubernetes/production` (Agent Substrate `v1.0.1` + gVisor `20261102.0`).
- **No Redundant `SandboxDriver`**: OpenShell and other redundant `SandboxDriver` layers are NOT stacked on top of Agent Substrate; unsupported driver combinations fail closed at admission.
- **Zero OCE Fork**: Uses OCE's stable `ComputeDriver` contract (`ensureNamespace`, `deleteNamespace`, `prepareRevision`, `retireRevision`, `admitRevision`, `snapshotRuntimeInputs`).

## 2. Verification Commands & Results

- `git diff --check`: clean.

## 3. Follow-up Phase IDs

- `W12-P02` (Implement OCE to Agent Substrate execution adapter)
