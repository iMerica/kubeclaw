# W0-P11 Cross-Backend Policy Parity Prototype

Compiles a single backend-neutral policy document (`policy.yaml`) into both Docker Sandbox (`sbx`) CLI rules/secrets and Agent Substrate (`ateapi/v1`) `EgressPolicy` manifests, failing closed on any unsupported capability (`unsupported-policies.yaml`), and runs identical live parity checks against both backends.

## Files

- `policy.yaml`: Canonical backend-neutral KubeClaw `EgressPolicyIntent` document (`default: deny`, `example.com:443`, `*.github.com:443`, `httpbin.org:443` with mediated header credential, `postman-echo.com:443`).
- `unsupported-policies.yaml`: Negative test fixture covering `**.domain`, explicit `deny`, HTTP method/path, IP/CIDR literals, UDP, WebSocket over MITM, query-param credential injection, `default: allow`, and unallowed credential hosts.
- `compiler.go`, `main.go`, `compiler_test.go`: Prototype policy compiler and Go unit tests (`go test -count=1 ./...`).
- `workerpool.yaml`, `actor-template.yaml`: Isolated `w0-p11-parity` gVisor `WorkerPool` and `parity-probe` `ActorTemplate`.
- `run-parity.sh`: End-to-end parity runner against `sbx` (`kubeclaw-w0p11-parity`) and `kind-substrate` (`w0-p11-parity`).

## Running

```bash
go test -count=1 ./...
shellcheck -x hack/spikes/policy-parity/*.sh
KUBE_CONTEXT=kind-substrate KUBECTL_ATE=/tmp/kubectl-ate ./hack/spikes/policy-parity/run-parity.sh
```
