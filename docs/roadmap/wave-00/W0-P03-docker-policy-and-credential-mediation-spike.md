---
id: "W0-P03"
wave: 0
title: "Docker policy and credential mediation spike"
status: "complete"
priority: "critical"
dependencies:
  - "W0-P01"
agent:
  tier: "economical"
  role: "security-spike-agent"
parallel_group: "runtime-spikes"
ownership:
  read:
    - "hack/spikes/docker-policy/**"
    - "docs/roadmap/evidence/**"
  write:
    - "hack/spikes/docker-policy/**"
    - "docs/roadmap/evidence/W0-P03-docker-policy.md"
acceptance:
  - "Default deny is executable."
  - "Credential stays outside sandbox in the supported mediation path."
  - "Known bypass/semantic limitations are documented."
verification:
  - "sbx policy ls --wide"
  - "sbx policy check network api.github.com"
deliverables:
  - "hack/spikes/docker-policy/**"
  - "docs/roadmap/evidence/W0-P03-docker-policy.md"
rollback:
  - "Revert this phase commit(s) without reverting completed dependency phases."
  - "Delete experimental resources created only for this phase."
notes:
  - "Do not preserve backward compatibility unless this phase explicitly says otherwise."
  - "Do not expose backend-specific concepts through the stable KubeClaw contract."
---

# W0-P03 Docker policy and credential mediation spike

## Required first step

Read `docs/roadmap/OVERVIEW.md` in full before doing any work.
Then read `docs/roadmap/AGENTS.md`, this phase file and every dependency phase output.

Do not rely on this phase file alone for architectural context.

## Objective

Docker policy and credential mediation spike.

## Tasks

1. Set Docker Sandbox policy to locked-down/deny-all behavior.
2. Test hostname allow/deny, wildcard, ports, HTTP method/path if supported, direct IP and shared-IP edge cases.
3. Test Docker host-side credential proxy behavior with placeholder credentials.
4. Document every known hostname enforcement limitation from current Docker docs.
5. Capture policy logs for allowed and denied traffic.

## Repository grounding

This roadmap was created against `3a6e417106b83ae4861f093bfdab6f9acd1203b7`. Inspect the current working tree before editing.
If the repository has drifted, record the drift in the phase handoff and adapt only where it does not violate OVERVIEW.md.

## Non-goals

- Do not add compatibility shims for the old Helm-first public contract.
- Do not expose upstream implementation objects in the stable API.
- Do not silently weaken security or policy behavior.
- Do not add unrelated cleanup outside the owned write paths.

## Acceptance checklist

- [x] Default deny is executable.
- [x] Credential stays outside sandbox in the supported mediation path.
- [x] Known bypass/semantic limitations are documented.

## Verification

```bash
sbx policy ls --wide
```
```bash
sbx policy check network api.github.com
```

## Handoff

- **Changed files**:
  - `hack/spikes/docker-policy/spike.sh` (new, reproducible W0-P03 spike suite)
  - `hack/spikes/docker-policy/echo-server.py` (new, local HTTP echo server for credential mediation proof)
  - `hack/spikes/docker-policy/README.md` (new, usage and prerequisite guide)
  - `docs/roadmap/evidence/W0-P03-docker-policy.md` (new, executable evidence report)
  - `docs/roadmap/wave-00/W0-P03-docker-policy-and-credential-mediation-spike.md` (acceptance checklist checked, `## Handoff` appended, `status: "review"`)
- **Exact upstream versions/commits used**:
  - `sbx` CLI & `sandboxd`: `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`)
  - Built-in `shell` kit: `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4`
  - OpenClaw image: `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1`
- **Commands run and results**:
  - `shellcheck -x hack/spikes/docker-policy/spike.sh` -> exit `0`
  - `bash hack/spikes/docker-policy/spike.sh` -> exit `0` (verified Locked Down default-deny, exact/wildcard/port/L7 HTTP/IP/CIDR/UDP rules, SNI/Host/keep-alive/unnamed-IP bypasses, custom + built-in secret mediation, `sbx policy log`, and full cleanup)
  - `sbx policy ls --wide` -> `local-policy` (`filesystem:read/write **`) + `default-deny-all` (`network deny tcp,udp **`) intact
  - `sbx secret ls` -> `No secrets found`
  - `sbx ls` -> `No sandboxes found`
  - `sbx policy check network api.github.com` -> `Denied: api.github.com:443` (`no matching allow rule (default deny)`, exit `1`)
  - `go test ./...` -> verified after final edits
- **Decisions made**:
  - Bare hostnames in `sbx policy` permit all TCP ports; KubeClaw's local policy compiler must qualify ports explicitly (e.g. `:443`) unless broad port access is requested.
  - Distinguish `*` (single-label subdomain only) vs `**` (apex + multi-label subdomains) when compiling KubeClaw wildcard rules.
  - Use `sbx secret set-custom` (header-only substitution over `HTTP_PROXY`/`HTTPS_PROXY`) or a model gateway for `shell` + OpenClaw credentials, because `sbx secret set anthropic` did not populate `ANTHROPIC_API_KEY` in the `shell` kit microVM and custom secrets do not substitute in query params, request bodies, or `--noproxy '*'` transparent traffic.
  - Fail closed on unsupported `sbx` features (UDP egress while `feature.udp-egress` is disabled; L7 HTTP rules for transparent/non-proxy traffic; query/body credential injection).
- **Unresolved risks**:
  - Shared-IP / non-decrypted TLS inner `Host` passthrough and cleartext HTTP keep-alive (`transparent`/`CONNECT`) bypasses are inherent to `sbx v0.54.0` when HTTP L7 rules are absent.
  - `sbx secret set-custom` is marked `(Experimental)` by upstream `sbx` CLI (`v0.54.0`) and behaves differently under `--cloud` (no placeholder substitution, exact DNS only).
  - Locked Down `default-deny-all` queues pending approvals on unmatched hosts unless explicit `deny` rules are configured.
- **Follow-up phase IDs**:
  - `W0-P11` (Cross-backend policy parity prototype)
  - `W0-P12` (Architecture decision gate)
  - `W1-P04` (Portable network policy schema)
  - `W1-P05` (Credential intent schema)
  - `W3-*` (Local Docker backend implementation)
