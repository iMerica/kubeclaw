# Research sources

This roadmap was prepared against KubeClaw `master` at commit
`3a6e417106b83ae4861f093bfdab6f9acd1203b7`.

## KubeClaw baseline

- Repository tree: https://github.com/iMerica/kubeclaw/tree/3a6e417106b83ae4861f093bfdab6f9acd1203b7
- README: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/README.md
- Vision: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/VISION.md
- CLI main: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/cmd/kubeclaw/main.go
- CLI install: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/cmd/kubeclaw/install.go
- Web installer: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/scripts/web-install.sh
- Shell installer: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/scripts/install.sh
- Helm values: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/charts/kubeclaw/values.yaml
- NetworkPolicy: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/charts/kubeclaw/templates/networkpolicy.yaml
- Blocky config: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/charts/kubeclaw/templates/egress-filter-configmap.yaml
- Chromium deployment: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/charts/kubeclaw/templates/chromium-deployment.yaml
- Image bootstrap: https://github.com/iMerica/kubeclaw/blob/3a6e417106b83ae4861f093bfdab6f9acd1203b7/images/kubeclaw/scripts/bootstrap.sh

## Agent Substrate

- Overview: https://ate.dev/docs/get-started/overview/
- Architecture: https://ate.dev/docs/concepts/architecture/
- Quickstart: https://ate.dev/docs/get-started/quickstart/
- Network egress: https://ate.dev/docs/guides/network-egress/
- Egress traffic: https://ate.dev/docs/guides/egress-traffic/
- Credential injection: https://ate.dev/docs/guides/egress-credential-injection/
- Egress trust bundle: https://ate.dev/docs/guides/egress-trust-bundle/
- API guide: https://ate.dev/docs/reference/api-guide/
- API reference: https://ate.dev/docs/reference/api/

## kagent

- 1.0 release notes: https://www.kagent.dev/docs/kagent/latest/reference/release-notes/1.0/
- Harness: https://www.kagent.dev/docs/kagent/latest/agents/agent-harness/
- Bring your own agent: https://www.kagent.dev/docs/kagent/latest/agents/bring-your-own-agent/

## Docker Sandboxes

- Sandboxes: https://docs.docker.com/agentic-platform/sandboxes
- Isolation: https://docs.docker.com/ai/sandboxes/security/isolation
- Default security posture: https://docs.docker.com/ai/sandboxes/security/defaults/
- Local policy: https://docs.docker.com/ai/governance/local/
- Local network rules: https://docs.docker.com/ai/governance/local/network-rules/
- Credential management: https://docs.docker.com/ai/sandboxes/configuration/credentials/
- Kits: https://docs.docker.com/ai/sandboxes/customize/kits-v2/

## Kubernetes isolation and networking

- gVisor Kubernetes quickstart: https://gvisor.dev/docs/user_guide/quick_start/kubernetes/
- Cilium DNS/FQDN policy: https://docs.cilium.io/en/stable/security/dns/
- Cilium L3 DNS policy: https://docs.cilium.io/en/latest/security/policy/layer3/

## Gateway

- Envoy Gateway credential injection:
  https://gateway.envoyproxy.io/latest/tasks/security/credential-injection/
- Envoy Gateway security:
  https://gateway.envoyproxy.io/latest/tasks/security/
- Envoy Gateway threat model:
  https://gateway.envoyproxy.io/latest/tasks/security/threat-model/

## Research discipline

Upstream APIs are moving quickly. No version named in these planning documents is
automatically approved for implementation. Wave 0 must record exact tested versions,
digests, API versions and compatibility results before Wave 1 freezes the KubeClaw
contract.
