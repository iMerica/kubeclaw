# Upgrade Guide

KubeClaw upgrades are driven by a pinned compatibility manifest (`deploy/dependencies/compatibility-manifest.yaml` by default). Floating `latest` versions are rejected.

## Validate and Preview an Upgrade

Run a dry-run first to validate the manifest digests and print the ordered component list without modifying cluster resources:

```bash
kubeclaw upgrade \
  --manifest deploy/dependencies/compatibility-manifest.yaml \
  --dry-run
```

## Apply an Upgrade

```bash
kubeclaw upgrade \
  --manifest deploy/dependencies/compatibility-manifest.yaml
```

The upgrade orchestrator (`internal/upgrade`) validates digest pins before applying changes, preserves active and suspended session state, and keeps egress and credential enforcement active throughout rollout (no fail-open window).

## Roll Back

To roll back to the previous compatible version recorded in the cluster history store:

```bash
kubeclaw upgrade --rollback
```

## Flags

| Flag | Default | Purpose |
|---|---|---|
| `--manifest <path>` | `deploy/dependencies/compatibility-manifest.yaml` | Path to the pinned compatibility manifest (required when not rolling back) |
| `--dry-run` | `false` | Validate the manifest and print planned components without applying |
| `--rollback` | `false` | Roll back to the previous compatible version |
