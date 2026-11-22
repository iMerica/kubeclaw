---
id: "W2-P01"
wave: 2
title: "Controller and package scaffolding"
status: "complete"
priority: "critical"
dependencies:
  - "W1-P10"
agent:
  tier: "economical"
  role: "controller-scaffold-agent"
parallel_group: "shared-core"
ownership:
  read:
    - "cmd/controller/**"
    - "internal/controller/**"
    - "config/rbac/**"
    - "config/manager/**"
  write:
    - "cmd/controller/**"
    - "internal/controller/**"
    - "config/rbac/**"
    - "config/manager/**"
acceptance:
  - "Controller starts and watches OpenClaw resources."
  - "No backend-specific resource is hard-coded in reconciliation core."
verification:
  - "go test ./internal/controller/..."
  - "go test ./cmd/controller/..."
deliverables:
  - "cmd/controller/**"
  - "internal/controller/**"
  - "config/rbac/**"
  - "config/manager/**"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W2-P01 Controller and package scaffolding

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Controller and package scaffolding.

## Tasks

1. Create controller process scaffolding and reconciliation skeleton.
2. Keep backend implementations out of controller package.
3. Generate least-privilege RBAC from actual needs.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Controller starts and watches OpenClaw resources.
- [x] No backend-specific resource is hard-coded in reconciliation core.

## Verification

```bash
go test ./internal/controller/...
```
```bash
go test ./cmd/controller/...
```

## Handoff

### Changed files
- `internal/controller/types.go` — `OpenClawGVR`, `FinalizerName` (`kubeclaw.ai/finalizer`), `Request`, `Result`, `ApplyResult`, pluggable `Handler`/`Applier` interface + `NoopHandler`, `Store`, `Watcher`, and `EventRecorder` interfaces.
- `internal/controller/reconciler.go` — Backend-neutral `Reconciler.Reconcile` loop normalizing via `internal/intent.Normalize`, failing closed on `ErrCapability`/`ErrValidation`, computing deterministic conditions/phase via `internal/status`, and handling finalizer attach/cleanup on `DeletionTimestamp`.
- `internal/controller/controller.go` — Workqueue-backed (`k8s.io/client-go/util/workqueue`) `Controller` watching `OpenClaw` create/update/delete events with configurable worker concurrency, cache-sync readiness reporting, and drain-aware shutdown.
- `internal/controller/dynamic_store.go` — `DynamicStore` implementing `Store` and `Watcher` for `kubeclaw.ai/v1alpha1` `openclaws` using `k8s.io/client-go/dynamic` (`Get`, `Update`, `UpdateStatus`, `List`+`Watch` with 410 relist/resync), plus `KubeEventRecorder`.
- `internal/controller/fake_store.go` — Thread-safe in-memory `FakeStore` (simulating API server finalizer deletion semantics) and `FakeEventRecorder` for fast deterministic unit tests.
- `internal/controller/reconciler_test.go` — Unit tests for not-found, finalizer attach, `NoopHandler` provisioning status, pluggable handler `Ready`/`Degraded` (`C-03`), fail-closed `ErrCapability`/`ErrValidation`, transient error requeue, deletion cleanup even on invalid specs, and `DynamicStore` HTTP round-trip.
- `internal/controller/controller_test.go` — Unit tests for controller startup, cache sync readiness, live create/update/delete watch reconciliation, transient error retry via workqueue, and graceful shutdown.
- `cmd/controller/main.go` — Controller binary entrypoint with `--kubeconfig`, `--namespace`, `--health-addr`, `--metrics-addr`, `--workers` flags, `/healthz` and `/readyz` probes, `/metrics` endpoint, signal-aware shutdown (`SIGINT`/`SIGTERM`), and testable `run(...)` helper.
- `cmd/controller/main_test.go` — Unit tests for flag parsing, `/healthz`/`/readyz`/`/metrics` handlers, and end-to-end `run(...)` reconciliation + graceful shutdown.
- `config/rbac/service_account.yaml` — `kubeclaw-controller-manager` `ServiceAccount` (`automountServiceAccountToken: false` by default).
- `config/rbac/role.yaml` — Least-privilege `ClusterRole` with explicit verbs on `kubeclaw.ai` (`openclaws`, `openclaws/status`, `openclaws/finalizers`) and core `events` (`create`, `patch`); zero wildcards or `cluster-admin`.
- `config/rbac/role_binding.yaml` — `ClusterRoleBinding` binding `kubeclaw-controller-manager-role` to `kubeclaw-controller-manager`.
- `config/manager/manager.yaml` — Hardened single-replica controller `Deployment` (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `seccompProfile.type: RuntimeDefault`, `/healthz` & `/readyz` probes, resource requests/limits, explicit versioned tag `ghcr.io/imerica/kubeclaw-controller:v0.1.0-dev` with Wave 7 digest-pinning note).
- `docs/roadmap/wave-02/W2-P01-controller-and-package-scaffolding.md` — Status set to `review` and handoff recorded.

### Exact upstream versions/commits used
- Repository `HEAD` (`platform-runtime-overhaul`): `45da008d0a9156ee2d07a50746c94654894e43eb` (roadmap baseline `3a6e417106b83ae4861f093bfdab6f9acd1203b7`; Wave 1 contract frozen per `W1-P10`).
- Go toolchain: `go 1.26.1` (`go.mod` unchanged).
- Kubernetes libraries (already pinned in `go.mod`): `k8s.io/api v0.35.3`, `k8s.io/apimachinery v0.35.3`, `k8s.io/client-go v0.35.3`.

### Commands run and results
- `go test -count=1 ./internal/controller/...` — **PASS** (10 tests: `reconciler_test.go` + `controller_test.go`).
- `go test -count=1 ./cmd/controller/...` — **PASS** (3 tests in `main_test.go`).
- `go test -count=1 ./...` — **PASS** (all repository Go packages green).
- Backend-term leak scan (`grep -rnEi` across `internal/controller/ cmd/controller/ config/rbac/ config/manager/`) — **PASS** (`ZERO_LEAKS`).
- `python3` YAML parse check on `config/rbac/*.yaml` and `config/manager/*.yaml` — **PASS** (`YAML_OK`).
- `git diff --check` — **PASS** (exit 0).

### Decisions made
- **Dynamic list/watch instead of `tools/cache` / `dynamicinformer`**: `k8s.io/client-go/tools/cache` and `dynamic/fake` transitively import `k8s.io/apimachinery/pkg/util/diff` -> `github.com/pmezard/go-difflib/difflib`, which is not in `go.mod` and cannot be fetched in an offline sandbox without mutating `go.mod`. Implemented `DynamicStore.Start` directly on `k8s.io/client-go/dynamic` `List` + `Watch` (with resourceVersion tracking, 410 Gone relist, and periodic resync) + `k8s.io/client-go/util/workqueue`.
- **Fail-closed terminal vs transient error handling**: Normalization/policy/capability errors (`intent.ErrCapability`, `intent.ErrValidation`) never invoke `Handler.Apply`, update status to `Failed` (`CapabilitiesSatisfied=False` or `PolicyEnforced=False`), emit a `Warning` event, and return `Result{}, nil` so the workqueue does not hot-loop until the resource spec changes. Transient errors return `err` for rate-limited workqueue retry.
- **Deletion resilience**: `reconcileDelete` performs best-effort `intent.Normalize` and passes an optional `*intent.OpenClawIntent` (nil if invalid) alongside `*v1alpha1.OpenClaw` to `Handler.Delete`, ensuring invalid specs never trap resources behind `kubeclaw.ai/finalizer`.

### Unresolved risks
- `DynamicStore.Start` list/watch reconnect loop is compiled and type-checked against `k8s.io/client-go/dynamic`, while unit tests exercise `DynamicStore` CRUD via an in-memory `http.RoundTripper` and full `Controller` watch lifecycle via `FakeStore`. Live cluster/envtest watch verification belongs in Wave 4 / Wave 8 integration tests.
- `kubectl apply --dry-run=client` could not run inside the sandbox because `~/.kube/config` is outside sandbox permissions; YAML syntax was verified via Python `yaml.safe_load`.

### Follow-up phase IDs
- `W2-P02`, `W2-P03`, `W2-P04`, `W2-P05` (wire backend `Handler`/`Applier` implementations into the controller).
- `W7-*` (digest-pin `ghcr.io/imerica/kubeclaw-controller` image reference in `config/manager/manager.yaml`).
