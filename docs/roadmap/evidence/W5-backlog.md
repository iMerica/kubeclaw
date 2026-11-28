# Wave 5 backlog (non-blocking review findings)

## W5-P01 review (2026-11-28, PASS)
- `match.Rule` normalizes case and trailing dot on both sides; an un-normalized host reaching `HostCoveredByHTTPAllow` would now match. Schema normalizes upstream, so this is theoretical.
- Docker C-02 is stricter than before: gateway-credential providers are checked, unsafe+strict always rejected, an invalid `baseURL` always fails closed. Recorded as intended (parity with production).
- W5-P05: backend, controller and CLI audit sink wiring deferred (ADR-021.4).
