# Session Scale Benchmark (W8-P02)

Status: **Harness verified (in-process simulation); live production reference-cluster run pending.**

> **No fabricated production claims**: Per `docs/roadmap/OVERVIEW.md`, KubeClaw does not advertise production session capacity until measured on a real reference cluster. The numbers below distinguish between the deterministic in-process harness (run in CI) and the pending live reference-cluster run.

## Methodology

The benchmark harness in `test/perf/sessions/` models only KubeClaw session intent (`Start`, `Suspend`, `Resume`, `Delete`, `ResourceSnapshot`) and does not expose or tune upstream `WorkerPool` internals in the public API.

Each profile executes four sequential phases with bounded concurrency:
1. **Start** `N` sessions (recording per-session startup latency: `p50`, `p95`, `p99`, `max`).
2. **Active snapshot** (recording active/idle session counts, CPU millicores, memory MiB) -> **Suspend** all `N` sessions.
3. **Idle snapshot** -> **Resume** all `N` sessions (recording per-session resume latency: `p50`, `p95`, `p99`, `max`).
4. **Delete** all `N` sessions (verifying zero leaked sessions and zero lifecycle errors).

## Target Profiles

| Profile | Sessions | Concurrency | Purpose |
|---|---:|---:|---|
| `single` | 1 | 1 | Single-user baseline |
| `team-100` | 100 | 16 | Small team production tier |
| `target-1000` | 1,000 | 32 | Target high-density idle-suspension tier |

## Reference Versions & Cluster Shape

Exact component pins from `docs/roadmap/COMPATIBILITY.md`:

| Component | Exact Version / Digest |
|---|---|
| OpenClaw | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` |
| Agent Substrate | `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`) |
| gVisor (`runsc`) | `release-20261102.0` (`platform=systrap`) |
| Agentgateway | `v1.7.0` |
| Toolchain (this run) | Go `1.27.3`, `darwin/arm64` host (in-process harness) |
| Production Reference Cluster | **Pending** (target: GKE Standard/Autopilot with GKE Sandbox `gvisor` + Dataplane V2; node shape, count, and Kubernetes version to be recorded upon live execution) |

## Reproducing

Run the deterministic harness (in-process simulation, CI-safe):

```bash
go test -race -count=1 -v ./test/perf/...
```

Run the Go microbenchmark for the 100-session profile:

```bash
go test -bench=BenchmarkSessionScale100 -benchmem ./test/perf/sessions/...
```

Live cluster execution is opt-in and fails closed when prerequisites are absent:

```bash
KUBECLAW_PERF_LIVE=1 KUBECLAW_KUBE_CONTEXT=<ref-cluster-context> \
  go test -count=1 -v ./test/perf/...
```

## Observed Results

### 1. In-process harness (`mode=simulated-in-process`, 2026-11-28, `darwin/arm64`)

Verifies harness orchestration, concurrency bounding, percentile accounting, and zero-leak cleanup only. **Not a cluster performance claim.**

| Profile | Sessions | Startup p50 / p95 / p99 | Resume p50 / p95 / p99 | Total Elapsed | Errors |
|---|---:|---|---|---:|---:|
| `single` | 1 | `5.917µs` / `5.917µs` / `5.917µs` | `1.375µs` / `1.375µs` / `1.375µs` | `147.958µs` | 0 |
| `team-100` | 100 | `1.334µs` / `24.042µs` / `50.709µs` | `2.291µs` / `131.208µs` / `163.25µs` | `2.908ms` | 0 |
| `target-1000` | 1,000 | `7.042µs` / `262.666µs` / `326.541µs` | `2.333µs` / `270.917µs` / `373µs` | `20.051ms` | 0 |

### 2. Live production reference cluster (`mode=live`)

| Profile | Sessions | Cluster Shape | Startup p50 / p95 / p99 | Resume p50 / p95 / p99 | Peak Active / Idle CPU & Mem | Errors | Status |
|---|---:|---|---|---|---|---:|---|
| `single` | 1 | _pending GKE/reference cluster_ | — | — | — | — | `pending-infra` |
| `team-100` | 100 | _pending GKE/reference cluster_ | — | — | — | — | `pending-infra` |
| `target-1000` | 1,000 | _pending GKE/reference cluster_ | — | — | — | — | `pending-infra` |
