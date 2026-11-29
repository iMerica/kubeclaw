# Egress and Policy Security

All network, credential, and model policies are normalized and validated in `internal/policy` before any backend sees them.

## Default-Deny Egress

By default (`spec.network.default: deny`), OpenClaw has no outbound network access. Outbound connections succeed only for hosts explicitly listed in `spec.network.allow`.

Both backends block by default:

- raw IP destinations,
- DNS-over-HTTPS (DoH) bypasses,
- cloud metadata endpoints (`169.254.169.254`),
- raw TCP/22 egress,
- direct model-provider egress when `expose: gateway` is configured.

## Capability Parity and Limitations

| Capability | Local (`sbx v0.54.0`) | Production (Agent Substrate `v1.0.1`) | Notes |
|---|---|---|---|
| Default deny + host allowlist | Enforced (live) | Enforced (live) | Parity (`W5-P07`). |
| CIDR egress rules | Refused (`ErrCapability`) | Refused (`ErrCapability`) | Parity (fail closed). |
| Explicit `deny` rules | Local-only extension | Refused (`ErrCapability`, exit `2`) | `kubeclaw deny <host>` removes the matching allow rule from intent (ADR-021). |
| Inner-host (`Host` vs TLS SNI) on forward-bypass | Not available (C-09) | Enforced | Recorded capability gap (`SEC-02`). |
| DNS rebinding after apply | Not enforced (ADR-015.3) | Enforced at `atenet-egress` | Local checks pre-apply only (`SEC-01`). |
| UDP egress | Blocked (live) | Blocked by CNI `NetworkPolicy` | Production lacks a live UDP probe (`SEC-09`). |
| Policy revocation latency | Immediate on proxy update | Up to 10s (`atenet-egress` cache TTL) | Recorded in `SEC-09`. |
| Model gateway enforcement | Fail closed (no local gateway) | Enforced via Agentgateway `v1.7.0` | Live Kubernetes model calls wait on ADR-020 token delivery. |
| Browser egress | Enforced (live) | Not yet gated (ADR-019) | `W4-P05` excluded from live gates. |

## Audited Unsafe Escape Hatches

Because the local backend has no model gateway, `expose: gateway` fails closed on `target: local` just as it does on `target: kubernetes` (ADR-021).

If a developer explicitly opts into direct provider egress locally, KubeClaw requires the unsafe direct-egress escape hatch and emits a structured audit event via `internal/policy/audit.go`. There is no silent backend exemption.
