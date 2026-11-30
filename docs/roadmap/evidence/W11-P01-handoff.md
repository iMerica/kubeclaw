# W11-P01 Handoff: Pinned OCE Dependency and Installation Topology

Date: 2026-11-29
Phase: `W11-P01`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Changed Files

- `deploy/dependencies/compatibility-manifest.yaml`: Added `spec.openclawEnterprise` pinned to commit `139c81c2b30a4f5aa157afec986947cc7e58ec85` (MIT License, `contractVersion: v1`), defining both `localTopology` (`minimal-single-dev`, `kubeclaw-docker-sandbox`) and `productionTopology` (`kubernetes-substrate`, `kubeclaw-agent-substrate` + `kubeclaw-gvisor`).
- `internal/install/dependencies/manifest.go`: Added `OCESpec`, `OCETopologySpec`, `ErrVersionSkew`, `OCESpec.CheckVersionSkew`, strict 40-hex commit SHA + topology validation in `Manifest.Validate()`, and `"openclaw-enterprise"` component in `Manifest.Components()`.
- `internal/install/dependencies/installer.go`: Added `Installer.CheckInstalledOCESkew` (fail-closed skew detection before mutation) and `Installer.RemoveComponent` (safe OCE removal without touching other KubeClaw ledger entries or durable state).
- `internal/install/dependencies/dependencies_test.go`: Updated component counts to 6 and added `TestOCEPinnedManifestSkewAndSafeRemoval`.

## 2. Verification Commands & Results

- `go test ./internal/install/... ./test/e2e/install/...`: **PASS**
- `git diff --check`: clean.

## 3. Ownership & Contract Decisions

- OCE is installed as a first-class pinned dependency in `oce-system` with zero mutable tags; version or contract skew fails closed with `ErrVersionSkew` before any cluster mutation.
- No OCE fork created.

## 4. Follow-up Phase IDs

- `W11-P02` (Implement OCE identity and resource translation)
- `W11-P03` (Integrate OCE revision lifecycle with KubeClaw lifecycle)
