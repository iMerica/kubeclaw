# Uninstall Guide

`kubeclaw uninstall` removes KubeClaw-managed components according to ownership while **preserving durable workspace and OpenClaw state data by default**.

## Preview Uninstall (Dry-Run)

Preview what will be removed and confirm retention behavior without modifying resources:

```bash
kubeclaw uninstall --dry-run
```

## Standard Uninstall (Retains Durable Data)

```bash
kubeclaw uninstall
```

This removes KubeClaw-owned control-plane and workload resources while leaving durable user workspace and application state intact.

## Destructive Uninstall (Deletes Durable Data)

Deleting durable data requires both `--delete-data` and the explicit confirmation token `--confirm-delete-data=DELETE-DURABLE-DATA`. Omitting the confirmation token fails closed with an error.

```bash
# Preview destructive uninstall
kubeclaw uninstall --dry-run --delete-data --confirm-delete-data=DELETE-DURABLE-DATA

# Execute destructive uninstall
kubeclaw uninstall --delete-data --confirm-delete-data=DELETE-DURABLE-DATA
```

## Flags

| Flag | Default | Purpose |
|---|---|---|
| `--dry-run` | `false` | Preview uninstall actions without modifying resources |
| `--delete-data` | `false` | Also delete durable workspace and state data (destructive) |
| `--confirm-delete-data <token>` | `""` | Required with `--delete-data`; must equal `DELETE-DURABLE-DATA` |
