# W0-P03 Docker Policy and Credential Mediation Spike

Reproducible spike scripts validating Docker Sandbox (`sbx`) default-deny network policies, rule/bypass semantics, and host-side credential mediation.

## Prerequisites

- Docker Sandboxes CLI (`sbx` v0.54.0+) installed, `sandboxd` running, and signed in (`sbx login`).
- Default Locked Down global policy (`default-deny-all` + `local-policy`).
- `python3` and `curl` on host.

## Usage

```bash
bash hack/spikes/docker-policy/spike.sh
```

Environment overrides:

- `OPENCLAW_IMAGE`: Pinned OpenClaw OCI image (defaults to `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`).
- `NET_SBX`: Temporary sandbox name for network policy tests (default `kubeclaw-w0p03-net`).
- `CRED_SBX`: Temporary sandbox name for credential mediation tests (default `kubeclaw-w0p03-cred`).

## What `spike.sh` verifies

1. Locked Down (`default-deny-all`) enforcement across `HTTPS_PROXY`, `--noproxy '*'`, raw IP, DNS (`getaddrinfo` / UDP 53 / TCP 53), DoH, and raw TCP (80/443/22).
2. Exact hostname allow/deny, same-scope conflict refusal, `*` vs `**` wildcards, explicit deny precedence, and bare-host vs `:port` restrictions.
3. HTTP `--method`, `--path`, and `--query` L7 rules (`forward` MITM proxy vs `transparent` rejection).
4. Direct IP rules, resolved-IP CIDR deny interaction, and disabled UDP egress behavior.
5. Bypass/semantic edge cases: non-decrypted TLS `Host` header passthrough vs MITM `<host header mismatch>`, cleartext HTTP keep-alive on `transparent`/`CONNECT` vs `HTTP_PROXY`, and unnamed-host direct IP after DNS resolution.
6. Host-side credential mediation (`sbx secret set-custom` + `sbx secret set`), confirming real secrets stay outside the microVM, inject on matching `--host` headers via forward proxy, and do not inject on non-matching hosts, transparent requests, query params, or request bodies.
7. `sbx policy log` capture and full cleanup restoring Locked Down global state.
