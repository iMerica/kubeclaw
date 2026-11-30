# W14-P01 Handoff: Delete or Demote Duplicated Enterprise Control-Plane Code

Date: 2026-11-29
Phase: `W14-P01`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Changed Files

- `cmd/controller/main.go`: Explicitly deprecated standalone `kubeclaw-controller` entrypoint per ADR-022 (OCE `ComputeDriver` in `internal/oce/` is the sole authoritative lifecycle driver; scheduled for removal post-v1).

## 2. Duplicated Control-Plane Disposition

- **Standalone `kubeclaw-controller` (`cmd/controller/main.go`, `internal/controller/`)**: Demoted to deprecated compatibility scaffolding (already defaulted to `NoopHandler{}`); never deployed alongside OCE.
- **Legacy Helm chart (`charts/kubeclaw/`)**: Unused by CLI (`internal/helm` deleted in Wave 6); isolated from supported OCE UX.
- **Runtime differentiation preserved intact**: `internal/policy/**`, `internal/backend/docker/**`, `internal/backend/kubernetes/**`, `internal/oce/**`.

## 3. Verification Commands & Results

- `go test ./cmd/controller/... ./internal/oce/...`: **PASS**
- `git diff --check`: clean.

## 4. Follow-up Phase IDs

- `W14-P02` (Migrate existing KubeClaw resources into OCE ownership)
