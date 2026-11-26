package storage

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// StorageClient abstracts production Kubernetes + Agent Substrate storage operations
// (external CSI volume lifecycle, durableDir synchronous checkpoints, snapshot bundles,
// and object-store garbage collection).
type StorageClient interface {
	GetStorage(ctx context.Context, ref backend.WorkloadRef) (StorageRecord, error)
	EnsureStorage(ctx context.Context, spec *CompiledStorageSpec) (StorageRecord, error)
	DeleteStorage(ctx context.Context, ref backend.WorkloadRef, retain bool) error
	SyncCheckpoint(ctx context.Context, ref backend.WorkloadRef, mode substrate.DurabilityMode) (CheckpointResult, error)
	RevertToCheckpoint(ctx context.Context, ref backend.WorkloadRef) (StorageRecord, error)
	GetSnapshotBundle(ctx context.Context, ref backend.WorkloadRef) (SnapshotBundle, error)
	PurgeSnapshots(ctx context.Context, ref backend.WorkloadRef) (int, error)
}

// ClientCall records a single operation invoked against FakeStorageClient.
type ClientCall struct {
	Operation      string
	WorkloadKey    string
	Retain         bool
	DurabilityMode substrate.DurabilityMode
}

// FakeClientFaults injects deterministic errors into FakeStorageClient for tests.
type FakeClientFaults struct {
	GetStorageErr         error
	EnsureStorageErr      error
	DeleteStorageErr      error
	SyncCheckpointErr     error
	RevertToCheckpointErr error
	GetSnapshotBundleErr  error
	PurgeSnapshotsErr     error
}

type workloadRuntimeSim struct {
	// externalVolumes models crash-safe Tier 1/2 CSI volumes decoupled from workers/nodes
	// and excluded from snapshots/reverts (W0-P07 §5.3: ExternalVolumeNotReverted).
	externalVolumes map[string]map[string]string

	// workerDurableDir models in-worker Sentry durableDir buffers that are lost on
	// worker/node crash unless flushed via DURABILITY_MODE_SYNCHRONOUS checkpoint.
	workerDurableDir map[string]map[string]string

	// checkpointedDurableDir holds the last synchronously checkpointed durableDir contents.
	checkpointedDurableDir map[string]map[string]string

	// ephemeralTmp models Tier 3 /tmp + rootfs overlay scratch (always wiped on crash/upgrade).
	ephemeralTmp map[string]string

	// rootfsOverlay models Tier 3 rootfs upperdir files.
	rootfsOverlay map[string]string

	// processEnv and processHeap model live container memory state serialized into MEMORY snapshots.
	processEnv  map[string]string
	processHeap string

	// gitSubdirInitialized tracks whether the uid-1000 git subdir was prepared.
	gitSubdirInitialized bool
	gitSubdirPath        string
	gitSubdirUID         int64
	gitSubdirGID         int64

	// latestSnapshot holds the latest ATESPRSE+zstd snapshot bundle in object storage.
	latestSnapshot *SnapshotBundle
	snapshotCount  int
	suspended      bool
}

func newWorkloadRuntimeSim() *workloadRuntimeSim {
	return &workloadRuntimeSim{
		externalVolumes: map[string]map[string]string{
			CanonicalWorkspaceVolumeName: {},
			CanonicalStateVolumeName:     {},
		},
		workerDurableDir: map[string]map[string]string{
			CanonicalWorkspaceVolumeName: {},
			CanonicalStateVolumeName:     {},
		},
		checkpointedDurableDir: map[string]map[string]string{
			CanonicalWorkspaceVolumeName: {},
			CanonicalStateVolumeName:     {},
		},
		ephemeralTmp:  make(map[string]string),
		rootfsOverlay: make(map[string]string),
		processEnv:    make(map[string]string),
	}
}

// FakeStorageClient is a thread-safe in-memory StorageClient modeling real Agent Substrate
// v1.0.1 persistence semantics (ADR-011 / W0-P07):
//   - ExternalStorage (CSI ExternalVolumes): survives actor/worker/node loss and is never rewound on revert.
//   - SyncCheckpoint (durableDir): survives DURABILITY_MODE_SYNCHRONOUS suspend & suspended upgrades,
//     but loses post-checkpoint writes on worker/node crash and rewinds on RevertActor.
//   - Generates authentic ATESPRSE v2 + zstd snapshot bundles for C-04 / NT-09 scanning.
type FakeStorageClient struct {
	mu       sync.RWMutex
	records  map[string]StorageRecord
	sims     map[string]*workloadRuntimeSim
	calls    []ClientCall
	faults   FakeClientFaults
	now      func() time.Time
	compress func(ctx context.Context, plain []byte) ([]byte, error)
}

var _ StorageClient = (*FakeStorageClient)(nil)

// NewFakeStorageClient constructs an initialized in-memory FakeStorageClient.
func NewFakeStorageClient() *FakeStorageClient {
	return &FakeStorageClient{
		records:  make(map[string]StorageRecord),
		sims:     make(map[string]*workloadRuntimeSim),
		now:      time.Now,
		compress: CompressZstd,
	}
}

// SetFaults configures deterministic error injection on the fake client.
func (f *FakeStorageClient) SetFaults(faults FakeClientFaults) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = faults
}

// SetNow overrides the clock used by FakeStorageClient.
func (f *FakeStorageClient) SetNow(now func() time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if now != nil {
		f.now = now
	}
}

// Calls returns a snapshot of recorded client operations.
func (f *FakeStorageClient) Calls() []ClientCall {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return slices.Clone(f.calls)
}

// ResetCalls clears recorded client call history.
func (f *FakeStorageClient) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = nil
}

// GetStorage implements StorageClient.
func (f *FakeStorageClient) GetStorage(ctx context.Context, ref backend.WorkloadRef) (StorageRecord, error) {
	if err := ctx.Err(); err != nil {
		return StorageRecord{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "GetStorage", WorkloadKey: key})
	if f.faults.GetStorageErr != nil {
		return StorageRecord{}, f.faults.GetStorageErr
	}
	rec, ok := f.records[key]
	if !ok {
		return StorageRecord{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("storage for workload %q not found", key),
			"provision storage with EnsureStorage first",
			nil,
		)
	}
	return rec.Clone(), nil
}

// EnsureStorage implements StorageClient, enforcing immutable canonical volumes across revisions.
func (f *FakeStorageClient) EnsureStorage(ctx context.Context, spec *CompiledStorageSpec) (StorageRecord, error) {
	if err := ctx.Err(); err != nil {
		return StorageRecord{}, err
	}
	if spec == nil {
		return StorageRecord{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"compiled storage spec must not be nil",
			"compile storage intent before calling EnsureStorage",
			intent.ErrValidation,
		)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	key := spec.Ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "EnsureStorage", WorkloadKey: key})
	if f.faults.EnsureStorageErr != nil {
		return StorageRecord{}, f.faults.EnsureStorageErr
	}

	if existing, ok := f.records[key]; ok {
		if err := ValidateVolumeCompatibility(existing.Volumes, spec.Volumes); err != nil {
			return StorageRecord{}, err
		}
	}

	sim, ok := f.sims[key]
	if !ok {
		sim = newWorkloadRuntimeSim()
		f.sims[key] = sim
	}
	if spec.GitWorkspaceInit.Enabled {
		sim.gitSubdirInitialized = true
		sim.gitSubdirPath = spec.GitWorkspaceInit.SubdirPath
		sim.gitSubdirUID = spec.GitWorkspaceInit.OwnerUID
		sim.gitSubdirGID = spec.GitWorkspaceInit.OwnerGID
	}

	prev := f.records[key]
	rec := StorageRecord{
		Ref:                 spec.Ref,
		WorkloadKey:         key,
		Generation:          spec.Ref.Generation,
		PersistenceEnabled:  spec.PersistenceEnabled,
		Retention:           spec.Retention,
		SizeBytes:           spec.SizeBytes,
		DurabilityTier:      spec.DurabilityTier,
		DegradedDurability:  spec.DegradedDurability,
		ZeroSecretsVerified: spec.ZeroSecretsVerified,
		Volumes:             slices.Clone(spec.Volumes),
		GitWorkspaceInit:    spec.GitWorkspaceInit,
		CheckpointPolicy:    spec.CheckpointPolicy,
		SnapshotPolicy:      spec.SnapshotPolicy,
		OwnershipLabels:     maps.Clone(spec.OwnershipLabels),
		LastCheckpointAt:    prev.LastCheckpointAt,
		CheckpointCount:     prev.CheckpointCount,
		RetainedOnDelete:    false,
		Warnings:            slices.Clone(spec.Warnings),
		UpdatedAt:           f.now().UTC(),
	}
	f.records[key] = rec
	return rec.Clone(), nil
}

// DeleteStorage implements StorageClient with fail-safe retention and idempotent deletion.
func (f *FakeStorageClient) DeleteStorage(ctx context.Context, ref backend.WorkloadRef, retain bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "DeleteStorage", WorkloadKey: key, Retain: retain})
	if f.faults.DeleteStorageErr != nil {
		return f.faults.DeleteStorageErr
	}
	rec, ok := f.records[key]
	if !ok {
		return nil
	}
	if retain {
		rec.RetainedOnDelete = true
		rec.UpdatedAt = f.now().UTC()
		f.records[key] = rec
		return nil
	}
	delete(f.records, key)
	delete(f.sims, key)
	return nil
}

// SyncCheckpoint executes an explicit DURABILITY_MODE_SYNCHRONOUS checkpoint and writes
// authentic ATESPRSE v2 + zstd snapshot artifacts into the simulated object store.
func (f *FakeStorageClient) SyncCheckpoint(ctx context.Context, ref backend.WorkloadRef, mode substrate.DurabilityMode) (CheckpointResult, error) {
	if err := ctx.Err(); err != nil {
		return CheckpointResult{}, err
	}
	if mode != substrate.DurabilityModeSynchronous {
		return CheckpointResult{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("ADR-011 violation: SyncCheckpoint requires %s, got %q", substrate.DurabilityModeSynchronous, mode),
			"always use DURABILITY_MODE_SYNCHRONOUS for suspend and eviction checkpoints",
			intent.ErrValidation,
		)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	f.calls = append(f.calls, ClientCall{
		Operation:      "SyncCheckpoint",
		WorkloadKey:    key,
		DurabilityMode: mode,
	})
	if f.faults.SyncCheckpointErr != nil {
		return CheckpointResult{}, f.faults.SyncCheckpointErr
	}
	rec, ok := f.records[key]
	if !ok {
		return CheckpointResult{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("storage for workload %q not found", key),
			"provision storage before checkpointing",
			nil,
		)
	}
	sim := f.sims[key]

	// Flush durableDir volumes to checkpointed state (ExternalStorage volumes are excluded from snapshots).
	if rec.DurabilityTier == v1alpha1.DurabilityTierSyncCheckpoint {
		sim.checkpointedDurableDir = deepCopyNestedMap(sim.workerDurableDir)
	}

	sim.snapshotCount++
	snapID := fmt.Sprintf("snap-%s-%04d", sanitizeSnapshotIDPart(ref.Name), sim.snapshotCount)

	bundle, err := f.buildSnapshotBundleLocked(ctx, rec, sim, snapID)
	if err != nil {
		return CheckpointResult{}, err
	}
	sim.latestSnapshot = &bundle
	sim.suspended = true

	now := f.now().UTC()
	rec.LastCheckpointAt = now
	rec.CheckpointCount = sim.snapshotCount
	rec.UpdatedAt = now
	f.records[key] = rec

	return CheckpointResult{
		Ref:            ref,
		DurabilityMode: mode,
		Fidelity:       rec.SnapshotPolicy.PreferredFidelity,
		SnapshotID:     snapID,
		ArtifactCount:  len(bundle.Artifacts),
		CompletedAt:    now,
	}, nil
}

// RevertToCheckpoint simulates Agent Substrate RevertActor:
// - ExternalStorage volumes are NEVER rewound (W0-P07 §5.3: ExternalVolumeNotReverted).
// - durableDir volumes ARE rewound to the last DURABILITY_MODE_SYNCHRONOUS checkpoint.
// - Tier 3 ephemeral memory and /tmp are wiped.
func (f *FakeStorageClient) RevertToCheckpoint(ctx context.Context, ref backend.WorkloadRef) (StorageRecord, error) {
	if err := ctx.Err(); err != nil {
		return StorageRecord{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "RevertToCheckpoint", WorkloadKey: key})
	if f.faults.RevertToCheckpointErr != nil {
		return StorageRecord{}, f.faults.RevertToCheckpointErr
	}
	rec, ok := f.records[key]
	if !ok {
		return StorageRecord{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("storage for workload %q not found", key),
			"provision storage first",
			nil,
		)
	}
	sim := f.sims[key]

	// Tier 3 ephemeral state is always discarded on revert.
	sim.ephemeralTmp = make(map[string]string)
	sim.rootfsOverlay = make(map[string]string)
	sim.processEnv = make(map[string]string)
	sim.processHeap = ""

	if rec.DurabilityTier == v1alpha1.DurabilityTierSyncCheckpoint {
		// Rewind durableDir to last completed synchronous checkpoint.
		sim.workerDurableDir = deepCopyNestedMap(sim.checkpointedDurableDir)
	}
	// ExternalStorage volumes are intentionally untouched (ExternalVolumeNotReverted).
	sim.suspended = false
	return rec.Clone(), nil
}

// GetSnapshotBundle returns the latest ATESPRSE+zstd snapshot bundle for ref.
func (f *FakeStorageClient) GetSnapshotBundle(ctx context.Context, ref backend.WorkloadRef) (SnapshotBundle, error) {
	if err := ctx.Err(); err != nil {
		return SnapshotBundle{}, err
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	key := ref.Key()
	if f.faults.GetSnapshotBundleErr != nil {
		return SnapshotBundle{}, f.faults.GetSnapshotBundleErr
	}
	sim, ok := f.sims[key]
	if !ok || sim.latestSnapshot == nil {
		return SnapshotBundle{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("no snapshot bundle available for workload %q", key),
			"run SyncCheckpoint before inspecting snapshots",
			nil,
		)
	}
	return cloneSnapshotBundle(*sim.latestSnapshot), nil
}

// PurgeSnapshots simulates object-store deletion garbage collection for ref.
func (f *FakeStorageClient) PurgeSnapshots(ctx context.Context, ref backend.WorkloadRef) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "PurgeSnapshots", WorkloadKey: key})
	if f.faults.PurgeSnapshotsErr != nil {
		return 0, f.faults.PurgeSnapshotsErr
	}
	sim, ok := f.sims[key]
	if !ok || sim.latestSnapshot == nil {
		return 0, nil
	}
	purged := len(sim.latestSnapshot.Artifacts)
	sim.latestSnapshot = nil
	return purged, nil
}

// WriteTierFile writes simulated data into Tier 1 (workspace), Tier 2 (openclaw-state),
// or Tier 3 (ephemeral /tmp or rootfs) for restore-after-loss and canary testing.
func (f *FakeStorageClient) WriteTierFile(ref backend.WorkloadRef, tier int, filePath, content string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	rec, ok := f.records[key]
	if !ok {
		return backend.ErrNotFound
	}
	sim := f.sims[key]
	sim.suspended = false

	switch tier {
	case 1:
		if rec.DurabilityTier == v1alpha1.DurabilityTierExternalStorage {
			sim.externalVolumes[CanonicalWorkspaceVolumeName][filePath] = content
		} else {
			sim.workerDurableDir[CanonicalWorkspaceVolumeName][filePath] = content
		}
	case 2:
		if rec.DurabilityTier == v1alpha1.DurabilityTierExternalStorage {
			sim.externalVolumes[CanonicalStateVolumeName][filePath] = content
		} else {
			sim.workerDurableDir[CanonicalStateVolumeName][filePath] = content
		}
	case 3:
		if strings.HasPrefix(filePath, "/rootfs/") {
			sim.rootfsOverlay[filePath] = content
		} else {
			sim.ephemeralTmp[filePath] = content
		}
	default:
		return fmt.Errorf("unsupported persistence tier %d (must be 1, 2, or 3)", tier)
	}
	return nil
}

// ReadTierFile reads simulated data from Tier 1, Tier 2, or Tier 3.
func (f *FakeStorageClient) ReadTierFile(ref backend.WorkloadRef, tier int, filePath string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	key := ref.Key()
	rec, ok := f.records[key]
	if !ok {
		return "", false
	}
	sim := f.sims[key]
	switch tier {
	case 1:
		if rec.DurabilityTier == v1alpha1.DurabilityTierExternalStorage {
			v, exists := sim.externalVolumes[CanonicalWorkspaceVolumeName][filePath]
			return v, exists
		}
		v, exists := sim.workerDurableDir[CanonicalWorkspaceVolumeName][filePath]
		return v, exists
	case 2:
		if rec.DurabilityTier == v1alpha1.DurabilityTierExternalStorage {
			v, exists := sim.externalVolumes[CanonicalStateVolumeName][filePath]
			return v, exists
		}
		v, exists := sim.workerDurableDir[CanonicalStateVolumeName][filePath]
		return v, exists
	case 3:
		if strings.HasPrefix(filePath, "/rootfs/") {
			v, exists := sim.rootfsOverlay[filePath]
			return v, exists
		}
		v, exists := sim.ephemeralTmp[filePath]
		return v, exists
	default:
		return "", false
	}
}

// SetProcessRuntimeState populates simulated container env and heap memory used during
// MEMORY snapshot serialization tests.
func (f *FakeStorageClient) SetProcessRuntimeState(ref backend.WorkloadRef, env map[string]string, heap string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	sim, ok := f.sims[ref.Key()]
	if !ok {
		return backend.ErrNotFound
	}
	sim.processEnv = maps.Clone(env)
	sim.processHeap = heap
	return nil
}

// GitWorkspaceStatus inspects the initialized uid-1000 git workspace metadata in the fake.
func (f *FakeStorageClient) GitWorkspaceStatus(ref backend.WorkloadRef) (initialized bool, subdir string, uid, gid int64) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	sim, ok := f.sims[ref.Key()]
	if !ok {
		return false, "", 0, 0
	}
	return sim.gitSubdirInitialized, sim.gitSubdirPath, sim.gitSubdirUID, sim.gitSubdirGID
}

// SimulateLossAndRestore models actor crash, worker pod force-deletion, or full node loss
// followed by workload recovery, enforcing ADR-011 / W0-P07 documented durability guarantees:
//   - ExternalStorage: Tier 1 & Tier 2 survive all loss classes (including post-checkpoint writes);
//     external volumes are never rewound; Tier 3 ephemeral scratch/memory is wiped.
//   - SyncCheckpoint: pre-checkpoint writes survive via last DURABILITY_MODE_SYNCHRONOUS snapshot;
//     post-checkpoint writes are lost on crash/revert; DegradedDurability=true; Tier 3 is wiped.
//   - Ephemeral: all tiers are lost on replacement.
func (f *FakeStorageClient) SimulateLossAndRestore(ctx context.Context, ref backend.WorkloadRef, kind LossKind) (RestoreResult, error) {
	if err := ctx.Err(); err != nil {
		return RestoreResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "SimulateLoss:" + string(kind), WorkloadKey: key})

	rec, ok := f.records[key]
	if !ok {
		return RestoreResult{}, backend.ErrNotFound
	}
	sim := f.sims[key]

	// Tier 3 ephemeral memory, /tmp, and rootfs overlay are always wiped on any loss event.
	sim.ephemeralTmp = make(map[string]string)
	sim.rootfsOverlay = make(map[string]string)
	sim.processEnv = make(map[string]string)
	sim.processHeap = ""
	sim.suspended = false

	res := RestoreResult{
		Ref:                ref,
		LossKind:           kind,
		DurabilityTier:     rec.DurabilityTier,
		DegradedDurability: rec.DegradedDurability,
		EphemeralWiped:     true,
	}

	switch rec.DurabilityTier {
	case v1alpha1.DurabilityTierExternalStorage:
		// External CSI volumes survive actor, worker, and node loss intact without rewind.
		res.Tier1Survived = len(sim.externalVolumes[CanonicalWorkspaceVolumeName]) > 0
		res.Tier2Survived = len(sim.externalVolumes[CanonicalStateVolumeName]) > 0
		res.PostCheckpointWritesLost = false
		res.ExternalVolumesNotRewound = true
		res.Message = fmt.Sprintf("recovered from %s loss: external CSI volumes re-attached intact without snapshot rewind; ephemeral scratch wiped", kind)

	case v1alpha1.DurabilityTierSyncCheckpoint:
		// Worker-local uncheckpointed durableDir writes are lost; restore from last sync snapshot.
		hadUncheckpointed := !nestedMapsEqual(sim.workerDurableDir, sim.checkpointedDurableDir)
		sim.workerDurableDir = deepCopyNestedMap(sim.checkpointedDurableDir)
		if sim.latestSnapshot != nil {
			res.RevertedToSnapshotID = sim.latestSnapshot.SnapshotID
		}
		res.Tier1Survived = len(sim.workerDurableDir[CanonicalWorkspaceVolumeName]) > 0
		res.Tier2Survived = len(sim.workerDurableDir[CanonicalStateVolumeName]) > 0
		res.PostCheckpointWritesLost = hadUncheckpointed
		res.ExternalVolumesNotRewound = false
		res.Message = fmt.Sprintf("recovered from %s loss on degraded SyncCheckpoint tier: restored last synchronous checkpoint (post-checkpoint writes lost=%t); ephemeral scratch wiped",
			kind, hadUncheckpointed)

	default:
		// Ephemeral tier: all state is lost.
		sim.workerDurableDir = map[string]map[string]string{
			CanonicalWorkspaceVolumeName: {},
			CanonicalStateVolumeName:     {},
		}
		res.Tier1Survived = false
		res.Tier2Survived = false
		res.PostCheckpointWritesLost = true
		res.Message = fmt.Sprintf("recovered from %s loss on Ephemeral tier: all state wiped as configured", kind)
	}

	return res, nil
}

// UpgradeTemplateSuspended models Agent Substrate UpdateActor (W0-P07 §5.2):
// requires prior DURABILITY_MODE_SYNCHRONOUS suspend, enforces immutable canonical
// volume names/paths/kinds, discards Tier 3 memory/tmp, and preserves Tier 1 & Tier 2.
func (f *FakeStorageClient) UpgradeTemplateSuspended(ctx context.Context, ref backend.WorkloadRef, nextVolumes []VolumeSpec) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ref.Key()
	rec, ok := f.records[key]
	if !ok {
		return backend.ErrNotFound
	}
	sim := f.sims[key]
	if !sim.suspended {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeConflict,
			"UpdateActor requires workload to be synchronously suspended (DURABILITY_MODE_SYNCHRONOUS) before template upgrade",
			"run SyncCheckpoint with DURABILITY_MODE_SYNCHRONOUS before upgrading",
			nil,
		)
	}
	if err := ValidateVolumeCompatibility(rec.Volumes, nextVolumes); err != nil {
		return err
	}

	// On template upgrade resume, Tier 3 memory/tmp are dropped while Tier 1 & Tier 2 persist.
	sim.ephemeralTmp = make(map[string]string)
	sim.rootfsOverlay = make(map[string]string)
	sim.processEnv = make(map[string]string)
	sim.processHeap = ""
	if rec.DurabilityTier == v1alpha1.DurabilityTierSyncCheckpoint {
		sim.workerDurableDir = deepCopyNestedMap(sim.checkpointedDurableDir)
	}
	sim.suspended = false
	rec.Volumes = slices.Clone(nextVolumes)
	rec.UpdatedAt = f.now().UTC()
	f.records[key] = rec
	return nil
}

func (f *FakeStorageClient) buildSnapshotBundleLocked(
	ctx context.Context,
	rec StorageRecord,
	sim *workloadRuntimeSim,
	snapID string,
) (SnapshotBundle, error) {
	fid := rec.SnapshotPolicy.PreferredFidelity
	if fid == "" {
		fid = substrate.SnapshotFidelityMemory
	}

	var (
		artifacts     []SnapshotArtifact
		snapshotFiles []string
		dataFiles     []string
	)

	addATESPRSE := func(relPath string, plain []byte, isData bool) error {
		zstdBytes, err := f.compress(ctx, plain)
		if err != nil {
			return err
		}
		framed, err := EncodeATESPRSE(ATESPRSEVersion2, zstdBytes)
		if err != nil {
			return err
		}
		artifacts = append(artifacts, SnapshotArtifact{
			Path: relPath + ".zstd",
			Data: framed,
		})
		snapshotFiles = append(snapshotFiles, relPath)
		if isData {
			dataFiles = append(dataFiles, relPath)
		}
		return nil
	}

	// Build durableDir payload ONLY when durableDir is active (ExternalStorage CSI volumes are excluded!).
	fsPayload := map[string]any{}
	if rec.DurabilityTier == v1alpha1.DurabilityTierSyncCheckpoint {
		fsPayload["volumes"] = sim.checkpointedDurableDir
	} else {
		fsPayload["externalVolumesExcluded"] = true
	}
	fsBytes, _ := json.Marshal(fsPayload)

	rootfsBytes, _ := json.Marshal(map[string]any{
		"overlay": sim.rootfsOverlay,
	})

	switch fid {
	case substrate.SnapshotFidelityMemory:
		checkpointBytes, _ := json.Marshal(map[string]any{
			"env": sim.processEnv,
		})
		pagesBytes, _ := json.Marshal(map[string]any{
			"env":  sim.processEnv,
			"heap": sim.processHeap,
			"tmp":  sim.ephemeralTmp,
			"fs":   fsPayload,
		})
		if err := addATESPRSE("checkpoint.img", checkpointBytes, false); err != nil {
			return SnapshotBundle{}, err
		}
		if err := addATESPRSE("pages.img", pagesBytes, false); err != nil {
			return SnapshotBundle{}, err
		}
		if err := addATESPRSE("fs/pages.img", fsBytes, true); err != nil {
			return SnapshotBundle{}, err
		}
		if err := addATESPRSE("rootfs/pages.img", rootfsBytes, false); err != nil {
			return SnapshotBundle{}, err
		}
	case substrate.SnapshotFidelityRootFS:
		if err := addATESPRSE("fs/pages.img", fsBytes, true); err != nil {
			return SnapshotBundle{}, err
		}
		if err := addATESPRSE("rootfs/pages.img", rootfsBytes, false); err != nil {
			return SnapshotBundle{}, err
		}
	case substrate.SnapshotFidelityVolumes:
		if err := addATESPRSE("fs/pages.img", fsBytes, true); err != nil {
			return SnapshotBundle{}, err
		}
	case substrate.SnapshotFidelityNone:
		// No runtime snapshot artifacts written.
	}

	manifest := &SnapshotManifest{
		SandboxClass:      substrate.GVisorSandboxClass,
		Atespace:          rec.Ref.Namespace,
		ActorName:         rec.Ref.Name,
		ActorUID:          "uid-" + rec.Ref.Name,
		ActorTemplateName: rec.Ref.Name + "-template",
		SnapshotFiles:     snapshotFiles,
		DataSnapshotFiles: dataFiles,
		Fidelity:          strings.ToLower(strings.TrimPrefix(string(fid), "SNAPSHOT_FIDELITY_")),
	}
	manifestBytes, _ := json.MarshalIndent(manifest, "", "  ")
	artifacts = append(artifacts, SnapshotArtifact{
		Path: "manifest.json",
		Data: manifestBytes,
	})

	return SnapshotBundle{
		SnapshotID:       snapID,
		Fidelity:         fid,
		IsGoldenSnapshot: rec.SnapshotPolicy.GoldenSnapshot,
		Manifest:         manifest,
		Artifacts:        artifacts,
	}, nil
}

func deepCopyNestedMap(src map[string]map[string]string) map[string]map[string]string {
	dst := make(map[string]map[string]string, len(src))
	for k, inner := range src {
		dst[k] = maps.Clone(inner)
		if dst[k] == nil {
			dst[k] = make(map[string]string)
		}
	}
	return dst
}

func nestedMapsEqual(a, b map[string]map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, innerA := range a {
		innerB, ok := b[k]
		if !ok || !maps.Equal(innerA, innerB) {
			return false
		}
	}
	return true
}

func cloneSnapshotBundle(in SnapshotBundle) SnapshotBundle {
	out := in
	if in.Manifest != nil {
		m := *in.Manifest
		m.SnapshotFiles = slices.Clone(in.Manifest.SnapshotFiles)
		m.DataSnapshotFiles = slices.Clone(in.Manifest.DataSnapshotFiles)
		out.Manifest = &m
	}
	if len(in.Artifacts) > 0 {
		out.Artifacts = make([]SnapshotArtifact, len(in.Artifacts))
		for i, a := range in.Artifacts {
			out.Artifacts[i] = SnapshotArtifact{
				Path: a.Path,
				Data: slices.Clone(a.Data),
			}
		}
	}
	return out
}

func sanitizeSnapshotIDPart(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "openclaw"
	}
	return b.String()
}
