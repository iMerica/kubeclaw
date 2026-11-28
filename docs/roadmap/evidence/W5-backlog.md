# Wave 5 backlog (non-blocking review findings)

## W5-P01 review (2026-11-28, PASS)
- `match.Rule` normalizes case and trailing dot on both sides; an un-normalized host reaching `HostCoveredByHTTPAllow` would now match. Schema normalizes upstream, so this is theoretical.
- Docker C-02 is stricter than before: gateway-credential providers are checked, unsafe+strict always rejected, an invalid `baseURL` always fails closed. Recorded as intended (parity with production).
- W5-P05: backend, controller and CLI audit sink wiring deferred (ADR-021.4).

## W5-P05 review (2026-11-28, PASS)
- `tokenRe`/`keyRe` accept 64-char mixed-case strings; an unprefixed raw secret (40-char hex, AWS secret without `/`/`+`) in `Model.Model` or `SecretKey` would pass. Consider shorter caps or an allowlist for `Model.Model`.
- Payload pointers are shared with the sink after validation; copy before handing to a future async sink.

## W5-P03/P04 implementation
- Reject two mediated credentials whose hosts overlap (ambiguous injection on one destination); not added to avoid breaking existing specs without review.
- Consider rejecting mediated credential hosts that cover a gateway-mediated model provider upstream (credential path as C-02 side door).
- `model.Authorize` could take per-provider model allowlists if the API ever gains them.
- Deduplicate `policy.GatewayMediated`/`ActiveUpstreams` with `model.NormalizedModel` helpers once internal/intent carries the normalized model.

## W5-P02 implementation

- Comment-preserving write-back for `allow`/`deny` (yaml.Node edit instead of `configfile.Encode`).
- Wire `internal/cli/policy.Sink` to a durable audit sink.
- Optional full plan capability negotiation in `allow --dry-run` once backend capability declarations are importable without backend deps.
- Config file discovery (env var or project default) instead of fixed `./openclaw.yaml`.

## W5-P02/P03/P04 review (2026-11-28, PASS)
- CLI audit sink is in-memory only; policy.change events are not persisted.
- CLI `commit()` uses os.WriteFile (not atomic); use temp file plus rename.
- `credential.AuthorizeAudited` emits no event for invalid-target and unknown-binding denials.
- `Deny` assumes normalized rules are index-aligned with spec rules; breaks silently if normalization reorders or dedupes.

## W5-P06 implementation

- Add a keep switch (`KUBECLAW_E2E_KEEP=1`) to `TestLiveKindProductionGate` that prints atespace/actor, so `TestLiveSecuritySuite` (production) can attach without manual provisioning.
- Add a UDP and an SNI/Host-split primitive to the production probe server (`probeJS`) to un-skip NT03-udp-53 and NT05 in production.
- Add an echo-upstream credential probe to the shared table (placeholder-only on non-matching allowed host, NT-08) once both fixtures share an echo host.
- Negotiate kubernetes cases against live probed NetworkCapabilities instead of the portable baseline.
- Local NT-05: run the live SNI spoof under `HTTPSInspectionL7MITM` once that mode is live-proven.

## W5-P06 review r1 (2026-11-28, FAIL -> fixed)
- Blocking (fixed): production HTTP probes counted any non-2xx/3xx as blocked; local curl counted any 403 as blocked. Now blocked only on the backend's own deny (atenet-egress 403 "egress denied"; sbx CONNECT refusal or 403 with sbx deny body) or a fixed set of no-connection error codes.
- Non-blocking: production positive-control URL must be allowed by the Actor's EgressPolicy (document as required); `Covers` positive control only uses well-formed resources.
- W5-P06 r2 (PASS) notes: ECONNRESET/ETIMEDOUT as blocked relies on the transparent atenet-egress proxy being in path; local 000/000 also covers a direct TLS handshake failure; fixed /tmp/kc-probe-* names unsafe for parallel probes.
