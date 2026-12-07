# Policy Cookbook

KubeClaw policies are declared in `kubeclaw.ai/v1alpha1` (`kind: KubeClawWorkload`) and managed with the `kubeclaw` CLI. The same manifest works for `target: local` and `target: kubernetes`.

## Same Config, Local to Production

Local ([`examples/kubeclaw.local.yaml`](../../examples/kubeclaw.local.yaml)):

```yaml
apiVersion: kubeclaw.ai/v1alpha1
kind: KubeClawWorkload
metadata:
  name: personal
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet
  isolation:
    level: sandboxed
  network:
    default: deny
    allow:
      - host: api.github.com
        port: 443
        protocol: https
      - host: '*.slack.com'
        port: 443
        protocol: https
  credentials:
    anthropic:
      source:
        secretRef:
          name: anthropic-api-key
          key: api-key
      expose: gateway
    github:
      source:
        secretRef:
          name: github-token
          key: token
      expose: mediated
      env: GITHUB_TOKEN
      hosts:
        - api.github.com
      inject:
        location: header
        header: Authorization
        prefix: 'Bearer '
```

Production ([`examples/kubeclaw.production.yaml`](../../examples/kubeclaw.production.yaml)) changes only placement:

```yaml
spec:
  runtime:
    target: kubernetes
```

## Allow and Deny Egress Hosts

Outbound egress is `default: deny`. Add or remove allowed hosts with the CLI:

```bash
# Allow an HTTPS host
kubeclaw allow api.github.com

# Remove a previously allowed host from intent
kubeclaw deny api.github.com

# Inspect current policy rules
kubeclaw policy list

# Check whether a host is permitted under the active policy
kubeclaw policy check api.github.com
```

`kubeclaw deny <host>` removes the matching allow entry from intent. Explicit deny rules are a local-only extension and fail closed with `ErrCapability` (exit code `2`) on `kubernetes` (ADR-013, ADR-021). CIDR egress rules fail closed with `ErrCapability` on both backends.

## Mediated Credentials

Use `expose: mediated` for third-party APIs so the raw token never enters the OpenClaw sandbox:

```bash
kubeclaw credential list
kubeclaw credential show github
kubeclaw credential set github
kubeclaw credential remove github
```

Credentials are bound to explicit `hosts`. If OpenClaw tries to send a mediated credential to an unlisted host, the proxy blocks the request. Never pass secret values on the command line.

## Model Governance

Use `expose: gateway` for model providers:

```bash
kubeclaw model
kubeclaw model set
```

- **Kubernetes:** Agentgateway routes model traffic and blocks direct provider egress from the workload. (Note: live Kubernetes model calls currently wait on token delivery per ADR-020.)
- **Local:** Because the local backend has no model gateway, `expose: gateway` fails closed. Direct provider calls locally require explicitly opting into the audited unsafe direct-egress escape hatch (ADR-021).
