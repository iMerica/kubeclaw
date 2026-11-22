# W0-P10 Production Egress Enforcement Spike

Reproducible executable spike verifying Agent Substrate `v1.0.1` (`ateapi/v1` `EgressPolicy`, `atenet-egress`, `k8s-credential-provider`, and `atunnel` / `nftables`) and Kubernetes CNI (`kindnetd` `NetworkPolicy`) behavior on `kind-substrate` inside an isolated `w0-p10-egress` namespace and atespace.

> [!NOTE]
> `WorkerPool`, `ActorTemplate`, and `EgressPolicy` are internal Agent Substrate resources and must never be exposed in KubeClaw's public `kubeclaw.ai/v1alpha1` API.

## Files

- `workerpool.yaml`: `w0-p10-egress` namespace and `w0p10-pool` `ate.dev/v1` `WorkerPool` (`replicas: 1`, `gvisor`, `3Gi` memory limit).
- `incluster-targets.yaml`: In-cluster `echo-targets` (`echo-svc` HTTP `:8080` + gRPC h2c `:5005`, `echo-other` HTTP `:8080`, `mock-model-gw` HTTP `:4000`) and standalone non-Substrate `cni-probe` pod.
- `actor-template.yaml`: `ateapi.ActorTemplate` (`egress-probe`) running an HTTP probe server inside gVisor with `egress-mitm.ate.dev` + `system-roots.ate.dev` trust bundle mounted at `/run/ate/egress-trust-bundle/trust-bundle.pem`.
- `spike.sh`: End-to-end executable test runner covering default-deny baseline, FQDN/wildcard/port/precedence rules, TLS MITM vs passthrough + inner `Host` enforcement, `k8s.io` credential injection + negative tests, model-provider bypass denial, non-HTTP protocols (WebSocket, gRPC, SSH, raw TCP/UDP), CNI `NetworkPolicy` comparison, and full teardown.

## Running

```bash
shellcheck -x hack/spikes/egress/*.sh
KUBECTL_ATE=/tmp/kubectl-ate KUBE_CONTEXT=kind-substrate ./hack/spikes/egress/spike.sh
```
