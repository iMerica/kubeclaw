---
id: "W0-P06"
wave: 0
title: "kagent BYO and A2A fit spike"
status: "complete"
priority: "high"
dependencies:
  - "W0-P01"
agent:
  tier: "economical"
  role: "integration-spike-agent"
parallel_group: "runtime-spikes"
ownership:
  read:
    - "hack/spikes/kagent/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/kagent/**"
    - "docs/roadmap/evidence/W0-P06-kagent.md"
acceptance:
  - "A real invocation crosses the A2A boundary or a blocker is proven."
  - "Recommendation separates architectural value from branding value."
  - "No permanent public API depends on kagent."
verification:
  - "kubectl get crd | grep -E 'kagent|agent' || true"
  - "go test ./..."
deliverables:
  - "hack/spikes/kagent/**"
  - "docs/roadmap/evidence/W0-P06-kagent.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P06 kagent BYO and A2A fit spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

kagent BYO and A2A fit spike.

## Tasks

1. Implement the smallest temporary OpenClaw-to-kagent BYO adapter required to test the current A2A gRPC contract.
2. Verify readiness and invocation behavior.
3. Determine whether kagent adds value beyond KubeClaw plus Agent Substrate.
4. Quantify adapter maintenance cost and feature loss for BYO agents.
5. Return ADOPT_DEFAULT, ADOPT_OPTIONAL or REJECT recommendation.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] A real invocation crosses the A2A boundary or a blocker is proven.
- [x] Recommendation separates architectural value from branding value.
- [x] No permanent public API depends on kagent.

## Verification

```bash
kubectl get crd | grep -E 'kagent|agent' || true
```
```bash
go test ./...
```

## Handoff

- **Changed files**:
  - `hack/spikes/kagent/go.mod`, `hack/spikes/kagent/go.sum`
  - `hack/spikes/kagent/adapter.go`, `hack/spikes/kagent/main.go`, `hack/spikes/kagent/adapter_test.go`
  - `hack/spikes/kagent/Dockerfile`, `hack/spikes/kagent/README.md`
  - `hack/spikes/kagent/manifests/kagent-byo-openclaw.yaml`, `hack/spikes/kagent/manifests/openclaw-byo-pod.yaml`
  - `docs/roadmap/evidence/W0-P06-kagent.md`
  - `docs/roadmap/wave-00/W0-P06-kagent-byo-and-a2a-fit-spike.md`
- **Exact upstream versions/commits used**:
  - `kagent-dev/kagent` tag `v1.0.1`, commit `558e3d761d8ed2b0d23bfef1867a9d1915210121`
  - `oci://ghcr.io/kagent-dev/kagent/helm/kagent:1.0.1` (`sha256:1c491dde742b91acd8056786177279d3ba8d61fc2c314f6dce66d00ea4bfe9c1`)
  - `oci://ghcr.io/kagent-dev/kagent/helm/kagent-crds:1.0.1` (`sha256:6fda1c3d10ebc67b7e38dc8361700aebbe5ee73fcc205c5fd2cc2de9e1b85eeb`)
  - `github.com/a2aproject/a2a-go/v2 v2.7.0`
  - `ghcr.io/openclaw/openclaw@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
- **Commands run and results**:
  - `helm upgrade --install kagent-crds oci://ghcr.io/kagent-dev/kagent/helm/kagent-crds --version 1.0.1 --namespace kagent-spike --create-namespace --kube-context kind-w0-p06-kagent --wait` -> exit 0 (`STATUS: deployed`)
  - `kubectl --context kind-w0-p06-kagent get crd | grep -E 'kagent|agent' || true` -> exit 0 (8 `api.kagent.dev` CRDs listed)
  - `kubectl --context kind-w0-p06-kagent apply -f hack/spikes/kagent/manifests/kagent-byo-openclaw.yaml` -> exit 0 (`Harness`, `AgentTemplate`, `Agent` created)
  - `kubectl --context kind-w0-p06-kagent apply --dry-run=server` (invalid BYO Harness) -> rejected tag-only image and missing `workload.command`
  - `cd hack/spikes/kagent && go test -v -race ./...` -> PASS (`5/5` tests in `1.270s`: readiness fail-closed `503`/`200`, `AgentCard` GRPC, unary `SendMessage` over gRPC, streaming `SendStreamingMessage` over gRPC, `CancelTask` -> `chat.abort`)
  - `go test ./...` -> PASS (`ok github.com/iMerica/kubeclaw/cmd/kubeclaw`)
- **Decisions made**:
  - **`REJECT`** `kagent` for KubeClaw's production runtime stack. KubeClaw's controller should target Agent Substrate directly rather than interposing `kagent` `v1alpha3` CRDs, PostgreSQL, and a lossy OpenClaw-to-A2A-gRPC BYO adapter.
- **Unresolved risks**:
  - Host Docker Desktop daemon's `/var/lib/desktop-containerd/daemon/io.containerd.metadata.v1.bolt/meta.db` became `read-only file system` mid-run, which blocked the live in-cluster `openclaw-byo-spike` pod probe and prevented `kind delete cluster --name w0-p06-kagent` (`docker rm -f -v w0-p06-kagent-control-plane` failed). Restart Docker Desktop and run `kind delete cluster --name w0-p06-kagent` to remove the leftover container.
- **Follow-up phase IDs**:
  - `W0-P12` (Architecture decision gate)
