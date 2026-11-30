# W13-P01 Handoff: Define the Minimal Local OCE Topology

Date: 2026-11-29
Phase: `W13-P01`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Changed Files

- `internal/oce/local/topology.go`: `Topology` and `DefaultTopology` defining `minimal-single-dev` (`occ-api` on `127.0.0.1:18791`, `occ-worker`, `postgres-local`, `kubeclaw-docker-sandbox`), with fail-closed `Validate()` rejecting vanilla OpenClaw fallbacks and non-loopback binds.
- `internal/oce/local/topology_test.go`: Unit tests verifying default topology, vanilla-fallback rejection, and loopback-only binding.

## 2. Verification Commands & Results

- `go test -v ./internal/oce/local/...`: **PASS**
- `git diff --check`: clean.

## 3. Follow-up Phase IDs

- `W13-P02` (Bind OCE revisions to Docker Sandbox)
