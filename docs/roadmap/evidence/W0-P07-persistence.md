# W0-P07: Persistence and Snapshot Semantics Spike Evidence

- **Phase**: `W0-P07`
- **Date**: 2026-11-21
- **Status**: Executable proofs complete on `sbx` (`v0.54.0`) and `kind-substrate` (`Agent Substrate v1.0.1`)
- **Reproducible spikes**:
  - [hack/spikes/persistence/sbx-persistence.sh](../../../hack/spikes/persistence/sbx-persistence.sh)
  - [hack/spikes/persistence/substrate-persistence.sh](../../../hack/spikes/persistence/substrate-persistence.sh)
  - [hack/spikes/persistence/actor-templates.yaml](../../../hack/spikes/persistence/actor-templates.yaml)
  - [hack/spikes/persistence/workerpool.yaml](../../../hack/spikes/persistence/workerpool.yaml)

---

## 1. Tested Versions & Artifacts

| Component | Exact Version / Digest | Notes |
|---|---|---|
| `sbx` CLI & `sandboxd` | `v0.54.0` (`4bec4a5ce093466e54b034146965b143d065dc09`) | Global policy `default-deny-all` + `local-policy` unchanged |
| `sbx` built-in `shell` kit | `docker.io/sbx/shell@sha256:6c00b0213d78a34f39413403ef6e066bb87f1348dcc2c22e4278ca4cef5c42c4` | Bind-mounts workspace + explicit `<STATE_DIR>:/home/node/.openclaw` over `virtiofs` |
| OpenClaw image | `ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1` | `uid=1000(node)`, `gid=1000(node)` |
| Agent Substrate | `v1.0.1` (`20778a6dbb01f13024642851bb592bf67c9fec05`) | Deployed on `kind-substrate` (`ate-system`); `ate-api-server` `--preview=` (no `ExternalVolumes` gate enabled) |
| `kubectl-ate` | `v1.0.1+dirty` (`20778a6dbb01f13024642851bb592bf67c9fec05-dirty`, `darwin/arm64`) | `/tmp/kubectl-ate` |
| `ateworker-gvisor` | `ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a` | `WorkerPool` `w0p07-pool` (`replicas: 2`, `limits: 2 CPU / 3Gi`) |
| gVisor (`runsc`) asset | `gs://gvisor/releases/release/20261102.0/aarch64/gvisor.tar.zstd` (`sha256:f702ae92ad7a0c4134be34ca23f52966dbb696db0c0f5b8ec439210ab2cd7c6a`) | Recorded in `rustfs` snapshot `manifest.json` |
| Snapshot store & tools | `rustfs` (`ate-system/rustfs`, bucket `ate-snapshots`), `zstd v1.5.7`, `Python 3.11.7` | Snapshot files stored as `ATESPRSE` v2 + `zstd` streams (`pkg/objectstorage/sparsezstd.go`) |

---

## 2. Authoritative 4-Tier Persistence Model

KubeClaw separates state into four strict tiers so neither local microVM destruction nor production snapshot eviction/upgrade can silently lose user data or leak secrets:

| Tier | Contents | Local Backend (`sbx` microVM) | Production Backend (Agent Substrate + K8s) | Survives Sandbox/Pod Replacement? | Rewound on `RevertActor`? | Allowed to Hold Durable Secrets? |
|---|---|---|---|---|---|---|
| **Tier 1: Durable User / Workspace** | User repos, files, generated artifacts | Host workspace dir bind-mounted via `virtiofs` (`rw`) | External durable storage (`external` CSI volume via `CSIDriverConfig` + `StorageClass`, or external repo/object sync) | **Yes** (outlives `sbx rm --force` and pod/actor crashes) | **No** (`external` CSI volumes are excluded from snapshots) | User workspace data only; no platform/provider secrets |
| **Tier 2: OpenClaw Durable App State** | `/home/node/.openclaw` (`openclaw.json`, `MEMORY.md`, `agents/*/sessions/sessions.json`, QMD indexes) | **Must** use explicit host mount `<STATE_DIR>:/home/node/.openclaw` (`virtiofs`). Never leave on rootfs overlay. | Mounted at `/home/node/.openclaw`: **`external` CSI volume** for crash-safe durability, or **`durableDir`** only when coupled with synchronous checkpointing + crash-loss acceptance | **Yes** on `<STATE_DIR>` (`sbx`) & `external` CSI; **Conditional** on `durableDir` (survives `suspend --mode=sync` & `UpdateActor` template upgrade, **loses** post-checkpoint writes on worker crash) | **No** for `external` CSI; **Yes** for `durableDir` (rewound to last sync snapshot) | **No** for provider/API keys when mediated; ephemeral/paired device auth only |
| **Tier 3: Ephemeral Process Memory & Scratch** | Process heap, `env`, `/tmp`, `/dev/shm`, `/var/tmp`, rootfs upperdir | `/run`, `/dev/shm` are `tmpfs` (wiped on `sbx stop`); `/tmp`, `/var/tmp`, `/home/node` are on rootfs `overlay` upperdir (survive `sbx stop`, wiped on `sbx rm --force`) | On gVisor: `/tmp` and `/dev/shm` are Sentry RAM `tmpfs`; `/` and `/run` are rootfs overlay. Wiped on `ROOTFS` restore, `RevertActor`, crash, or `UpdateActor` template upgrade | **No** | **Yes** (memory/tmpfs discarded or rewound) | **No** (`env`, heap, and `/tmp` leak into `MEMORY` snapshots!) |
| **Tier 4: Runtime Snapshots** | `rustfs` S3 objects (`checkpoint.img.zstd`, `pages.img.zstd`, `fs/*`, `rootfs/*`, `manifest.json`) | Not used (`sbx stop`/`start` preserves rootfs overlay, cold-boots processes) | Activation optimization **only** (`SNAPSHOT_FIDELITY_MEMORY` / `ROOTFS` / `VOLUMES`). Never the sole durable source of Tier 1 data | **N/A** (cache/checkpoint only; invalid across OpenClaw or `gvisor` version upgrades for `MEMORY`) | **N/A** (target of revert) | **NEVER** (see §4 Secret-Leakage Matrix) |

---

## 3. Local Docker Sandbox (`sbx`) Persistence & Atomic Write Evidence

Executed `./hack/spikes/persistence/sbx-persistence.sh` (exit code `0`) against `sbx v0.54.0` with global policy `default-deny-all` preserved:

1. **Mount verification (`<WS_DIR>` + `<STATE_DIR>:/home/node/.openclaw`)**:
   ```text
   host on /home/node/.openclaw type virtiofs (rw,nosuid,nodev,relatime)
   host on /var/folders/.../workspace type virtiofs (rw,nosuid,nodev,relatime)
   uid=1000(node) gid=1000(node) groups=1000(node)
   ```
2. **Abrupt process crash (`kill -9` OpenClaw Gateway) + `sbx stop` -> restart**:
   - Gateway started in background (`Gateway ready (pid=118) after 6s`), killed via `kill -9`, followed by `sbx stop kubeclaw-w0p07-sbx` and `sbx exec` restart.
   - Observed: `OK: Tier 1, Tier 2, and rootfs overlay survived kill -9 + sbx stop`.
3. **Concurrent atomic write safety on `virtiofs` (`/home/node/.openclaw/agents/main/sessions/sessions.json`)**:
   - MicroVM performed 100 consecutive `write` -> `fsyncSync` -> `closeSync` -> `renameSync` updates to `sessions.json` while the macOS host simultaneously executed 200 `json.load()` reads (`0.01s` interval).
   - Observed:
     ```text
     OK: 100 atomic fsync+rename writes completed inside microVM
     OK: 200 concurrent host JSON reads observed zero torn/partial writes
     {"seq":100,"ts":1795308421492,"status":"ok",...}
     ```
4. **Sandbox destruction (`sbx rm --force`) + fresh recreation with same durable mounts**:
   - Observed:
     ```text
     OK: Tier 1 + Tier 2 survived sbx rm --force; ephemeral rootfs/tmp/home wiped
     ```
   - `/home/node/.openclaw/MEMORY.md` and `sessions.json` (`"seq":100`) and `<WS_DIR>/project.txt` survived; `/tmp/ephemeral-tmp.txt`, `/home/node/ephemeral-home.txt`, and `/var/tmp/ephemeral-vartmp.txt` were wiped.

---

## 4. Agent Substrate Secret-Leakage Testing (`rustfs` S3 Inspection)

### Snapshot On-Disk Format Discovery (`ATESPRSE` + `zstd`)

Inspecting `/tmp/agent-substrate/pkg/objectstorage/sparsezstd.go` revealed that Agent Substrate wraps `.zstd` snapshot artifacts in an 8-byte `ATESPRSE` magic + 4-byte little-endian format version (`v2`) header before the Zstandard stream (`magic[8] | version:u32 | zstd(...)`). Raw `grep` against `rustfs` backing files misses secrets inside Zstd/sparse extents; `substrate-persistence.sh` therefore downloads the S3 objects via AWS SigV4 over `svc/rustfs:9000`, strips the 12-byte `ATESPRSE` header, decompresses with `zstd -dc`, and scans the full uncompressed payloads.

### Observed Secret-Leakage Matrix

All three templates mounted a `durableDir` at `/home/node/.openclaw` and were checkpointed via `kubectl ate suspend actor ... --mode=sync`:

| Template / Actor | `preferredFidelity` | `ENV` Canary (`KUBECLAW_CANARY_ENV_SECRET_9911`) | `HEAP` Canary (`KUBECLAW_CANARY_HEAP_SECRET_9911`) | `/tmp` Canary (`KUBECLAW_CANARY_TMP_SECRET_9911`) | `STATE` Canary (`/home/node/.openclaw/canary-state.txt`) | Placeholder (`kc-ph-0000`) |
|---|---|---|---|---|---|---|
| `canary-memory` (`canary-mem-actor`) | `SNAPSHOT_FIDELITY_MEMORY` | **LEAKED** in 2 files: `checkpoint.img.zstd` (`74,264B` decomp), `pages.img.zstd` (`9,998,368B` decomp) | **LEAKED** in 1 file: `pages.img.zstd` (`9,998,368B` decomp) | **LEAKED** in 1 file: `pages.img.zstd` (`9,998,368B` decomp) | **LEAKED** in 2 files: `fs/pages.img.zstd` (`4,128B` decomp), `pages.img.zstd` (`9,998,368B` decomp) | `0` |
| `canary-rootfs` (`canary-rootfs-actor`) | `SNAPSHOT_FIDELITY_ROOTFS` | `0` (no `checkpoint.img` / `pages.img` uploaded; note: `env` still lives in template DB) | `0` (RAM discarded) | `0` (gVisor `/tmp` is Sentry RAM `tmpfs`, omitted from `ROOTFS`) | **LEAKED** in 1 file: `fs/pages.img.zstd` (`4,128B` decomp) | `0` |
| `mediated-memory` (`mediated-mem-actor`) | `SNAPSHOT_FIDELITY_MEMORY` | `0` (no real secret) | `0` (no real secret) | `0` (no real secret) | `0` (no real secret) | Present in `checkpoint.img.zstd`, `fs/pages.img.zstd`, `pages.img.zstd` (`3` files) |

Observed `manifest.json` from `canary-mem-actor`:

```json
{
  "sandboxClass": "gvisor",
  "assets": {
    "gvisor": {
      "url": "gs://gvisor/releases/release/20261102.0/aarch64/gvisor.tar.zstd",
      "sha256": "f702ae92ad7a0c4134be34ca23f52966dbb696db0c0f5b8ec439210ab2cd7c6a"
    }
  },
  "atespace": "w0-p07-persistence",
  "actorName": "canary-mem-actor",
  "actorUid": "3de63043-bb67-4083-ba40-ea9ab56bb901",
  "actorTemplateAtespace": "w0-p07-persistence",
  "actorTemplateName": "canary-memory",
  "snapshotFiles": [
    "checkpoint.img","fs/fscheckpoint.pb","fs/multitar.img","fs/pages.img","fs/pages_meta.img",
    "pages.img","pages_meta.img",
    "rootfs/fscheckpoint.pb","rootfs/multitar.img","rootfs/pages.img","rootfs/pages_meta.img"
  ],
  "dataSnapshotFiles": ["fs/fscheckpoint.pb","fs/multitar.img","fs/pages.img","fs/pages_meta.img"],
  "fidelity": "memory"
}
```

**Security findings**:
1. Under `SNAPSHOT_FIDELITY_MEMORY`, **everything** in container `env`, V8/Node.js process heap, `/tmp` (`tmpfs`), and `durableDir` (`/home/node/.openclaw`) is serialized into `rustfs` objects (`checkpoint.img.zstd`, `pages.img.zstd`, `fs/pages.img.zstd`).
2. Even under `SNAPSHOT_FIDELITY_ROOTFS`, `durableDir` (`fs/pages.img.zstd`) and the container rootfs overlay (`rootfs/pages.img.zstd`) are still persisted in `rustfs`.
3. Therefore, durable provider credentials (`ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, etc.) **must never** be placed in `ActorTemplate.containers[].env`, `/tmp`, or `/home/node/.openclaw` on disk; they must stay mediated via `atenet-egress` + `k8s-credential-provider` / model gateway so snapshots contain only non-secret placeholders (`kc-ph-0000`).

---

## 5. Crash Recovery, Template Upgrade, and CSI / External Volume Findings

### 5.1 Worker Pod Crash & Restore (`crash-actor`)

1. Wrote `checkpoint-v1` -> `suspend actor crash-actor --mode=sync` -> `resume actor crash-actor`.
2. Wrote `uncheckpointed-post-sync-LOST` -> verified live `/read`:
   `{"templateVer":"v1","pid":2,"memCounter":2,"durable":"uncheckpointed-post-sync-LOST","tmp":"tmp-uncheckpointed-post-sync-LOST"}`.
3. Force-deleted assigned worker pod (`kubectl delete pod w0p07-pool-66d6864bd-gf4sb --grace-period=0 --force`).
4. Observed within `1s`:
   - `state: ACTOR_STATE_CRASHED`
   - `crash.message: worker pod went away while hosting the actor`
   - `durableSnapshot.state: SNAPSHOT_STORAGE_STATE_COMPLETED`
5. Executed `revert actor crash-actor` -> `resume actor crash-actor` (rescheduled onto `w0p07-pool-66d6864bd-bspjj`):
   ```json
   {"templateVer":"v1","pid":2,"memCounter":1,"durable":"checkpoint-v1","tmp":"tmp-checkpoint-v1"}
   ```
6. **Conclusion**: With `durableDir`, all writes since the last synchronous checkpoint (including writes to `/home/node/.openclaw`) are **lost** on worker/node crash because `durableDir` resides inside gVisor Sentry RAM/filesystems until `SuspendActor --mode=sync` completes. `RevertActor` rewinds both memory and `durableDir` to that last completed snapshot.

### 5.2 Template Upgrade While Suspended (`openclaw-v1` -> `openclaw-v2`)

1. Wrote `durable-across-template-upgrade` on `upgrade-actor` (`openclaw-v1`), suspended with `--mode=sync`.
2. Updated template while suspended: `kubectl ate update actor upgrade-actor -a w0-p07-persistence --template openclaw-v2`.
3. Resumed `upgrade-actor`:
   ```json
   {"templateVer":"v2","pid":2,"memCounter":0,"durable":"durable-across-template-upgrade","tmp":null}
   ```
4. **Conclusion**: `UpdateActor` requires `ACTOR_STATE_SUSPENDED` and identical `volumes`/`volumeMounts` (and matching `storageLocation` if set). On next resume, Substrate restores `durableDir` (`fs/`), drops memory (`memCounter: 0`) and `/tmp` (`tmp: null`), and cold-boots the new template (`v2`).

### 5.3 Upstream Inspection: `durableDir` vs `external` CSI (`CSIDriverConfig`)

Inspecting `/tmp/agent-substrate/docs/guides/csi-volumes.md`, `docs/reference/api-guide.md`, `api/infra/k8s/ate/v1/csidriverconfig_types.go`, and `internal/e2e/suites/combinedvolumes/combinedvolumes_test.go`:

| Dimension | `durableDir` | `external` CSI Volume (`CSIDriverConfig`) |
|---|---|---|
| **Upstream status (`v1.0.1`)** | GA / default | **Preview** (`--preview=ExternalVolumes` disabled by default in `ate-system`; `ate-api-server` runs `--preview=`) |
| **Kubernetes objects** | None (managed inside `atelet` / `runsc` `fs/` bundles) | Cluster-scoped `CSIDriverConfig` (`ate.dev/v1`) + `StorageClass`. **No Kubernetes `PV`/`PVC` objects are created**; `ateapi` calls CSI Controller gRPC directly over `tcp://` or `dns:///` (TLS requires `usePodIdentity: true` SPIFFE certs) |
| **Node integration** | No node CSI daemon required | `atelet` connects directly to CSI Node Unix socket (`/var/lib/kubelet/plugins/<driverName>/csi.sock` or `nodeSocketOverride`) |
| **Crash durability** | Lost since last sync `SuspendActor` | **Crash-safe** on external storage backend (CSI volume persists across worker pod crash, attached/detached per actor lifecycle) |
| **Behavior on `RevertActor`** | Rewound to last completed snapshot | **Not reverted** (`combinedvolumes_test.go`: `ExternalVolumeNotReverted` — volume keeps writes made after snapshot) |
| **S3 Snapshot inclusion** | Included in `fs/` (`fs/pages.img.zstd`, etc.) | **Excluded** from S3 snapshots (re-attached on resume) |

---

## 6. Concrete Recommendations for Wave 1 & Wave 4

### For Wave 1 (`W1-P07` Persistence & Tools Schema)

1. **Keep `spec.persistence` outcome-oriented (`enabled`, `size`, optional `retention`/`mode`)** — never expose `durableDir`, `CSIDriverConfig`, `StorageClass`, `SnapshotFidelity`, or `PVC` fields in `api/v1alpha1/storage_types.go`.
2. **Model Tier 1 + Tier 2 as distinct durable logical surfaces** in the normalized internal storage model (`internal/storage/`):
   - User workspace (Tier 1): persistent across process/sandbox replacement, never rewound by runtime snapshot revert.
   - OpenClaw state `/home/node/.openclaw` (Tier 2): persistent across sandbox replacement and OpenClaw image upgrades; never mapped to container rootfs overlay.
3. **Treat `tmp` / scratch / memory (Tier 3) as explicitly ephemeral**: document and enforce that neither backend guarantees durability for `/tmp` or process memory.

### For Wave 4 (`W4-P04` Production Storage & Snapshot Integration)

1. **Never rely on snapshots alone for Tier 1/Tier 2 durability**:
   - In production, prefer `external` CSI volumes once `ExternalVolumes` preview is validated on the target cluster (e.g., GKE CSI with `CSIDriverConfig` + SPIFFE mTLS), or explicitly declare a capability/durability boundary if falling back to `durableDir`.
   - If `durableDir` is used before `ExternalVolumes` is enabled in production: enforce `DURABILITY_MODE_SYNCHRONOUS` (`--mode=sync`) on suspend and eviction (`SIGTERM` handler within Substrate's 30m worker shutdown budget), and perform periodic checkpoint or Tier 1/2 external sync so crash windows are bounded.
2. **Enforce invariant `volumes`/`volumeMounts` stability across OpenClaw upgrades**: `UpdateActor` rejects template changes if `volumes` or `volumeMounts` names/paths differ; `W4-P04` must keep canonical volume names (`workspace`, `openclaw-state`) constant across `OpenClaw` versions and always suspend before upgrading.
3. **Zero-secret snapshot enforcement**:
   - Keep provider API keys out of `ActorTemplate.containers[].env`, `/tmp`, and `/home/node/.openclaw` (mediated via `atenet-egress` + `k8s-credential-provider` / model gateway).
   - Add an automated Wave 4 / Wave 5 negative security test that takes a synchronous `MEMORY` snapshot, decompresses `ATESPRSE+zstd` artifacts from object storage, and fails if any canary credential appears in `checkpoint.img`, `pages.img`, `fs/*`, or `rootfs/*`.

---

## 7. Verification Outputs (Post-Edit)

- `shellcheck -x hack/spikes/persistence/*.sh`: exit `0`
- `./hack/spikes/persistence/sbx-persistence.sh`: exit `0`
- `./hack/spikes/persistence/substrate-persistence.sh`: exit `0`
- `kubectl --context kind-substrate get ns` & `/tmp/kubectl-ate --context kind-substrate get atespaces`: `w0-p07-persistence` cleanly deleted
- `sbx ls`: `No sandboxes found`
- `sbx policy ls`: `default-deny-all` + `local-policy` unchanged
- `go test ./...`: verified passing after all edits
