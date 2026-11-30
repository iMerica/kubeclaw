# W12-P05 Handoff: Production Persistence, Snapshot and Revision Convergence

Date: 2026-11-29
Phase: `W12-P05`
Pinned OCE Commit: `139c81c2b30a4f5aa157afec986947cc7e58ec85`
Status: `complete`

## 1. Changed Files

- `internal/oce/production/persistence_convergence.go`: `SnapshotMetadata`, `ValidateSnapshotRestore` (`ErrSnapshotInvalidated` on stale revision, rotated credential generation, or upgraded image digest), and `PlanRevisionRollout` (preserves Tier 1/2 canonical volumes `workspace` and `openclaw-state` while invalidating old activation snapshots).
- `internal/oce/production/persistence_convergence_test.go`: Unit tests proving old snapshots cannot resurrect revoked identity/credentials and revision rollout preserves durable state deterministically.

## 2. Verification Commands & Results

- `go test -v ./internal/oce/production/...`: **PASS**
- `git diff --check`: clean.

## 3. Follow-up Phase IDs

- `W12-P06` (Production OCE plus Substrate security and lifecycle gate)
