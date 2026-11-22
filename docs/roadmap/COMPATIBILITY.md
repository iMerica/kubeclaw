# Compatibility matrix

Status: unproven until Wave 0 completes.

| Component | Role | Candidate | Exact tested version | Digest/commit | Status |
|---|---|---|---|---|---|
| OpenClaw | workload | required | TBD | TBD | pending |
| Docker Sandbox | local runtime | required direction | TBD | TBD | pending |
| Agent Substrate | production runtime | preferred | TBD | TBD | pending |
| gVisor | production sandbox | preferred | TBD | TBD | pending |
| kagent | orchestration | evaluate | TBD | TBD | pending |
| production egress | policy enforcement | evaluate | TBD | TBD | pending |
| model gateway | model governance | evaluate | TBD | TBD | pending |
| OpenTelemetry | telemetry contract | required direction | TBD | TBD | pending |

## Rules

- Never write `latest` into a released compatibility manifest.
- Record exact API versions used by generated resources.
- Record the cluster versions and operating systems used in tests.
- A combination becomes `supported` only after its conformance suite passes.
- Installer dependencies come from a released compatibility manifest.
