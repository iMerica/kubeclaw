# W15-P05 Handoff: Upstream Generic OCE Improvements and Minimize Fork Surface

Date: 2026-11-29
Phase: `W15-P05`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Fork Surface Inventory

- **Permanent OCE Fork Surface**: **ZERO (`0` patches)**. All KubeClaw integration uses OCE's stable `ComputeDriver` contract (`ADR-023`) and lives strictly in `internal/oce/**`.
- **KubeClaw-Specific Differentiation Kept Outside OCE Core**: Portable `internal/policy`, Agent Substrate + gVisor adapter, Docker Sandbox (`sbx`) adapter, Agentgateway model governance, and 4-tier persistence.

## 2. Generic Upstream OCE Improvement Candidates

1. **`SecretBindings` mediated-delivery mode**: Extend `normalizeSecretBindings` (`packages/contracts/src/secret-bindings.ts`) beyond `delivery: { type: "env" }` to recognize `delivery: { type: "mediated" }` so proxy-based `ComputeDriver`s do not have to translate mediated bindings out-of-band.
2. **Host-only `SandboxNetworkGrant` option**: Allow `SandboxNetworkGrant` (`packages/contracts/src/sandbox-policy.ts`) to omit `binary` when the `ComputeDriver` enforces L4/L7 FQDN egress at the sandbox network boundary (e.g., Envoy `atenet-egress` or `sbx` proxy).
3. **First-class `ComputeDriver` suspend/resume hooks**: Add optional `suspendRevision` / `resumeRevision` alongside `prepareRevision` / `retireRevision` for checkpoint/restore runtimes like Agent Substrate.

## 3. Verification Commands & Results

- `go test ./internal/oce/...`: **PASS**
- `git diff --check`: clean.

## 4. Follow-up Phase IDs

- `W15-P06` (OCE fusion release candidate gate)
