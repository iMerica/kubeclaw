package storage

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Config configures the production Kubernetes + Agent Substrate StorageBackend (ADR-011).
type Config struct {
	// Client performs storage volume, synchronous checkpoint, and snapshot GC operations.
	Client StorageClient

	// CapabilityProbe probes live cluster support for preview-gated ExternalVolumes
	// (CSIDriverConfig + StorageClass + SPIFFE mTLS + atelet node CSI socket).
	CapabilityProbe StorageCapabilityProbe

	// Scanner inspects ATESPRSE+zstd snapshot bundles for secret leakage (C-04 / NT-09).
	// Defaults to NewSnapshotScanner(nil).
	Scanner *SnapshotScanner

	// ObjectStore defines mandatory C-04 S3/object-store security controls
	// (HTTPS + TLS + SSE-KMS/SSE-S3 encryption + least-privilege IAM + deletion GC).
	// Required fail-closed whenever ExternalStorage, SyncCheckpoint, or snapshots are used.
	ObjectStore *ObjectStoreConfig

	// ExternalStorage overrides discovered ExternalVolumes CSI settings when
	// ExternalStorageConfigured is true.
	ExternalStorage           ExternalStorageConfig
	ExternalStorageConfigured bool

	// RequireExternalStorage fails closed with ErrCapabilityUnsupported when the cluster
	// capability probe reports ExternalVolumes unavailable instead of falling back to
	// degraded SyncCheckpoint (durableDir).
	RequireExternalStorage bool

	// PreferredSnapshotFidelity configures Tier 4 activation snapshot fidelity.
	// Defaults to substrate.SnapshotFidelityMemory.
	PreferredSnapshotFidelity substrate.SnapshotFidelity

	// GoldenSnapshots toggles golden ActorTemplate snapshots. Defaults to true unless
	// PreferredSnapshotFidelity is explicitly SNAPSHOT_FIDELITY_NONE.
	GoldenSnapshots *bool

	// CheckpointDurabilityMode sets the suspend/eviction durability mode.
	// Defaults to DURABILITY_MODE_SYNCHRONOUS; any non-synchronous value fails closed.
	CheckpointDurabilityMode substrate.DurabilityMode

	// CheckpointInterval bounds the crash-loss window under SyncCheckpoint fallback.
	// Defaults to DefaultCheckpointInterval (5m); must be > 0 and <= MaxCheckpointInterval.
	CheckpointInterval time.Duration

	// MaxCheckpointInterval sets the upper bound for CheckpointInterval (defaults to 30m).
	MaxCheckpointInterval time.Duration

	// SuspendOnEviction enforces DURABILITY_MODE_SYNCHRONOUS flush on worker SIGTERM (defaults to true).
	SuspendOnEviction *bool

	// EvictionShutdownBudget matches Substrate's worker shutdown window (defaults to 30m).
	EvictionShutdownBudget time.Duration

	// GitWorkspaceSubdir configures the uid-1000-owned subdirectory beneath /workspace
	// for git repositories (defaults to /workspace/repo, W0-P05).
	GitWorkspaceSubdir string

	// WorkspaceOwnerUID overrides the git workspace owner UID (must remain 1000).
	WorkspaceOwnerUID int64

	// WorkspaceOwnerGID overrides the git workspace owner GID (must remain 1000).
	WorkspaceOwnerGID int64

	// WorkspaceFSGroup overrides the volume fsGroup (must remain 1000).
	WorkspaceFSGroup int64
}

// Backend implements backend.StorageBackend for production Kubernetes + Agent Substrate
// following ADR-011's authoritative 4-tier persistence model and C-03/C-04/NT-09 controls.
type Backend struct {
	cfg     Config
	client  StorageClient
	probe   StorageCapabilityProbe
	scanner *SnapshotScanner
}

var _ backend.StorageBackend = (*Backend)(nil)

// New constructs and validates a production Kubernetes StorageBackend fail-closed.
func New(cfg Config) (*Backend, error) {
	if cfg.Client == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeBackendUnavailable,
			"kubernetes storage backend requires a non-nil StorageClient",
			"provide a StorageClient implementation in storage.Config",
			nil,
		)
	}
	if cfg.CapabilityProbe == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeBackendUnavailable,
			"kubernetes storage backend requires a non-nil StorageCapabilityProbe",
			"provide a StorageCapabilityProbe implementation in storage.Config",
			nil,
		)
	}
	if _, err := resolveSnapshotPolicy(cfg); err != nil {
		return nil, err
	}
	if err := ValidateCheckpointPolicy(resolveCheckpointPolicy(cfg)); err != nil {
		return nil, err
	}
	if cfg.ObjectStore != nil {
		if err := ValidateObjectStoreConfig(*cfg.ObjectStore); err != nil {
			return nil, err
		}
	}

	scanner := cfg.Scanner
	if scanner == nil {
		scanner = NewSnapshotScanner(nil)
	}

	return &Backend{
		cfg:     cfg,
		client:  cfg.Client,
		probe:   cfg.CapabilityProbe,
		scanner: scanner,
	}, nil
}

// Capabilities probes the cluster and returns the live StorageCapabilities matrix.
func (b *Backend) Capabilities(ctx context.Context) (backend.StorageCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return backend.StorageCapabilities{}, err
	}
	probeCaps, err := b.probe.ProbeStorageCapabilities(ctx)
	if err != nil {
		return backend.StorageCapabilities{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeBackendUnavailable,
			"failed to probe cluster storage capabilities",
			"verify cluster API and Agent Substrate storage control plane connectivity",
			err,
		)
	}
	snapPolicy, err := resolveSnapshotPolicy(b.cfg)
	if err != nil {
		return backend.StorageCapabilities{}, err
	}

	// Both durable tiers (ExternalStorage and SyncCheckpoint) and runtime snapshots
	// require a configured, reachable object store (C-04). Report only what Compile
	// would actually accept so capabilities never over-promise.
	objectStoreUsable := probeCaps.ObjectStoreAvailable && b.cfg.ObjectStore != nil
	supportsPersistence := objectStoreUsable
	tier := v1alpha1.DurabilityTierSyncCheckpoint
	switch {
	case probeCaps.ExternalStorageReady():
		tier = v1alpha1.DurabilityTierExternalStorage
	case b.cfg.RequireExternalStorage:
		// Compile fails closed without ExternalVolumes; SyncCheckpoint is not offered.
		supportsPersistence = false
	}
	if !supportsPersistence {
		tier = v1alpha1.DurabilityTierEphemeral
	}

	return backend.StorageCapabilities{
		SupportsPersistence: supportsPersistence,
		SupportedRetentionPolicies: []intent.RetentionPolicy{
			intent.RetentionRetain,
			intent.RetentionDelete,
		},
		DurabilityTier:         tier,
		SupportsSnapshots:      snapPolicy.Enabled() && objectStoreUsable,
		ZeroSecretsInSnapshots: true,
	}, nil
}

// CompiledSpec compiles and validates the internal storage plan without mutating cluster state.
func (b *Backend) CompiledSpec(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (*CompiledStorageSpec, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	probeCaps, err := b.probe.ProbeStorageCapabilities(ctx)
	if err != nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentStorage,
			backend.ErrorCodeBackendUnavailable,
			"failed to probe cluster storage capabilities",
			"verify cluster storage capability probe connectivity",
			err,
		)
	}
	return Compile(desired, probeCaps, b.cfg, opts)
}

// EnsureStorage provisions and attaches durable production storage according to ADR-011's
// 4-tier persistence model and C-03/C-04 security invariants.
func (b *Backend) EnsureStorage(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.StorageStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.StorageStatus{}, err
	}

	spec, err := b.CompiledSpec(ctx, desired, opts)
	if err != nil {
		return backend.StorageStatus{}, err
	}

	// Enforce immutable canonical volumes against any existing provisioned storage even on dry-run.
	if existing, getErr := b.client.GetStorage(ctx, spec.Ref); getErr == nil {
		if err := ValidateVolumeCompatibility(existing.Volumes, spec.Volumes); err != nil {
			return backend.StorageStatus{}, err
		}
	} else if !errors.Is(getErr, backend.ErrNotFound) {
		return backend.StorageStatus{}, getErr
	}

	if opts.DryRun {
		return backend.StorageStatus{
			Ref:                 spec.Ref,
			Ready:               true,
			DurabilityTier:      spec.DurabilityTier,
			DegradedDurability:  spec.DegradedDurability,
			ZeroSecretsVerified: spec.ZeroSecretsVerified,
			Retention:           spec.Retention,
			SizeBytes:           spec.SizeBytes,
			ObservedGeneration:  spec.Ref.Generation,
			Message:             formatBackendNeutralStatusMessage(spec.DurabilityTier, spec.Retention, true),
			Warnings:            slices.Clone(spec.Warnings),
		}, nil
	}

	rec, err := b.client.EnsureStorage(ctx, spec)
	if err != nil {
		return backend.StorageStatus{}, err
	}

	return backend.StorageStatus{
		Ref:                 rec.Ref,
		Ready:               true,
		DurabilityTier:      rec.DurabilityTier,
		DegradedDurability:  rec.DegradedDurability,
		ZeroSecretsVerified: rec.ZeroSecretsVerified,
		Retention:           rec.Retention,
		SizeBytes:           rec.SizeBytes,
		ObservedGeneration:  rec.Generation,
		Message:             formatBackendNeutralStatusMessage(rec.DurabilityTier, rec.Retention, false),
		Warnings:            slices.Clone(rec.Warnings),
	}, nil
}

// DeleteStorage deletes or retains workload storage according to the stored retention policy
// and DeleteOptions.RetainStorage override. Unspecified retention fails safe to retain.
// Re-deleting missing storage is idempotent.
func (b *Backend) DeleteStorage(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ref.Validate(); err != nil {
		return err
	}

	rec, err := b.client.GetStorage(ctx, ref)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return nil
		}
		return err
	}

	// Fail-safe to retain unless explicitly RetentionDelete, overridden by opts.RetainStorage.
	retain := true
	if rec.Retention == intent.RetentionDelete {
		retain = false
	}
	if opts.RetainStorage != nil {
		retain = *opts.RetainStorage
	}

	if !retain {
		if _, err := b.client.PurgeSnapshots(ctx, ref); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return err
		}
	}

	return b.client.DeleteStorage(ctx, ref, retain)
}

// DurabilityTier reports the active backend-neutral durability tier for ref, returning
// backend.ErrNotFound after storage has been deleted or if never provisioned.
func (b *Backend) DurabilityTier(ctx context.Context, ref backend.WorkloadRef) (v1alpha1.DurabilityTier, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}

	rec, err := b.client.GetStorage(ctx, ref)
	if err != nil {
		return "", err
	}
	return rec.DurabilityTier, nil
}

// Checkpoint flushes workload state via mandatory DURABILITY_MODE_SYNCHRONOUS checkpointing.
func (b *Backend) Checkpoint(ctx context.Context, ref backend.WorkloadRef) (CheckpointResult, error) {
	if err := ctx.Err(); err != nil {
		return CheckpointResult{}, err
	}
	if err := ref.Validate(); err != nil {
		return CheckpointResult{}, err
	}
	return b.client.SyncCheckpoint(ctx, ref, substrate.DurabilityModeSynchronous)
}

// ScanLatestSnapshot downloads the workload's latest ATESPRSE+zstd snapshot bundle and
// runs the C-04 / NT-09 secret scanner fail-closed.
func (b *Backend) ScanLatestSnapshot(ctx context.Context, ref backend.WorkloadRef, opts ScanOptions) (SnapshotScanReport, error) {
	if err := ctx.Err(); err != nil {
		return SnapshotScanReport{}, err
	}
	if err := ref.Validate(); err != nil {
		return SnapshotScanReport{}, err
	}
	bundle, err := b.client.GetSnapshotBundle(ctx, ref)
	if err != nil {
		return SnapshotScanReport{}, err
	}
	return b.scanner.ScanBundle(ctx, bundle, opts)
}

// formatBackendNeutralStatusMessage returns a concise, backend-neutral status summary
// that never leaks Agent Substrate internal types or claims zero-RPO guarantees.
func formatBackendNeutralStatusMessage(tier v1alpha1.DurabilityTier, retention intent.RetentionPolicy, dryRun bool) string {
	prefix := "Durable storage ready"
	if dryRun {
		prefix = "dry-run: verified storage plan"
	}
	switch tier {
	case v1alpha1.DurabilityTierExternalStorage:
		return fmt.Sprintf("%s (tier=%s, retention=%s)", prefix, tier, retention)
	case v1alpha1.DurabilityTierSyncCheckpoint:
		return fmt.Sprintf("%s with degraded crash durability (tier=%s, retention=%s, synchronous checkpoint fallback)", prefix, tier, retention)
	default:
		return fmt.Sprintf("%s (tier=%s, retention=%s)", prefix, tier, retention)
	}
}
