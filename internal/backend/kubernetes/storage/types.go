package storage

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
	corestorage "github.com/iMerica/kubeclaw/internal/storage"
)

// ClusterStorageCapabilities reports live cluster storage capability discovery
// used to choose between ExternalStorage (CSI ExternalVolumes) and SyncCheckpoint (durableDir).
type ClusterStorageCapabilities struct {
	// ExternalVolumesAvailable reports whether Agent Substrate --preview=ExternalVolumes
	// is enabled AND CSIDriverConfig + StorageClass + SPIFFE mTLS + atelet CSI node socket are ready.
	ExternalVolumesAvailable bool

	// PreviewGateEnabled indicates ate-api-server is running with --preview=ExternalVolumes.
	PreviewGateEnabled bool

	// CSIDriverConfigReady indicates the cluster-scoped ate.dev/v1 CSIDriverConfig is ready.
	CSIDriverConfigReady bool

	// CSIDriverConfigName optionally overrides the discovered CSIDriverConfig name.
	CSIDriverConfigName string

	// StorageClassName optionally overrides the discovered StorageClass name.
	StorageClassName string

	// UsePodIdentity indicates SPIFFE mTLS pod identity is active for CSI Controller gRPC.
	UsePodIdentity bool

	// ControllerEndpoint optionally overrides the discovered CSI Controller gRPC endpoint.
	ControllerEndpoint string

	// NodeSocketReady indicates atelet can reach the node CSI Unix domain socket.
	NodeSocketReady bool

	// NodeSocketPath optionally overrides the discovered node CSI Unix socket path.
	NodeSocketPath string

	// ObjectStoreAvailable indicates the S3-compatible snapshot object store is reachable.
	ObjectStoreAvailable bool

	// Details captures human-readable diagnostic notes from capability probing.
	Details string
}

// ExternalStorageReady reports whether every prerequisite for crash-safe ExternalVolumes
// is satisfied.
func (c ClusterStorageCapabilities) ExternalStorageReady() bool {
	return c.ExternalVolumesAvailable &&
		c.PreviewGateEnabled &&
		c.CSIDriverConfigReady &&
		c.UsePodIdentity &&
		c.NodeSocketReady
}

// StorageCapabilityProbe is a pluggable cluster probe that inspects whether
// Agent Substrate ExternalVolumes (CSIDriverConfig + StorageClass + SPIFFE mTLS)
// and snapshot object storage are available on the target cluster.
type StorageCapabilityProbe interface {
	ProbeStorageCapabilities(ctx context.Context) (ClusterStorageCapabilities, error)
}

// StaticCapabilityProbe returns fixed ClusterStorageCapabilities for tests and offline planning.
type StaticCapabilityProbe struct {
	Caps ClusterStorageCapabilities
	Err  error
}

// ProbeStorageCapabilities implements StorageCapabilityProbe.
func (p StaticCapabilityProbe) ProbeStorageCapabilities(ctx context.Context) (ClusterStorageCapabilities, error) {
	if err := ctx.Err(); err != nil {
		return ClusterStorageCapabilities{}, err
	}
	return p.Caps, p.Err
}

// EncryptionMode identifies server-side encryption required for snapshot object storage (C-04).
type EncryptionMode string

const (
	EncryptionModeNone   EncryptionMode = ""
	EncryptionModeSSEKMS EncryptionMode = "SSE-KMS"
	EncryptionModeSSES3  EncryptionMode = "SSE-S3"
)

// ObjectStoreTLSConfig captures mandatory transport TLS settings for S3/object storage (C-04).
type ObjectStoreTLSConfig struct {
	Enabled            bool
	InsecureSkipVerify bool
	CABundleRef        string
}

// ObjectStoreEncryptionConfig captures mandatory server-side encryption settings (C-04).
type ObjectStoreEncryptionConfig struct {
	Enabled  bool
	Mode     EncryptionMode
	KMSKeyID string
}

// ObjectStoreIAMConfig captures mandatory least-privilege IAM / access settings (C-04).
type ObjectStoreIAMConfig struct {
	LeastPrivilege      bool
	Principal           string
	AllowedPrefix       string
	AllowedActions      []string
	PublicAccessBlocked bool
}

// Clone returns a deep copy of ObjectStoreIAMConfig.
func (c ObjectStoreIAMConfig) Clone() ObjectStoreIAMConfig {
	out := c
	out.AllowedActions = slices.Clone(c.AllowedActions)
	return out
}

// ObjectStoreGCConfig captures mandatory deletion garbage-collection settings (C-04).
type ObjectStoreGCConfig struct {
	Enabled                       bool
	DeleteOnWorkloadRemoval       bool
	MaxRetention                  time.Duration
	AbortIncompleteMultipartAfter time.Duration
}

// ObjectStoreConfig captures S3/object-store security and lifecycle controls required
// fail-closed by C-04 whenever ExternalStorage or runtime snapshots are enabled.
type ObjectStoreConfig struct {
	Endpoint          string
	Bucket            string
	Region            string
	Prefix            string
	TLS               ObjectStoreTLSConfig
	Encryption        ObjectStoreEncryptionConfig
	IAM               ObjectStoreIAMConfig
	GarbageCollection ObjectStoreGCConfig
}

// Clone returns a deep copy of ObjectStoreConfig.
func (c ObjectStoreConfig) Clone() ObjectStoreConfig {
	out := c
	out.IAM = c.IAM.Clone()
	return out
}

// ExternalStorageConfig models Agent Substrate v1.0.1 preview ExternalVolumes
// (CSIDriverConfig + StorageClass + SPIFFE mTLS; zero K8s PV/PVC objects).
type ExternalStorageConfig struct {
	CSIDriverConfigName   string
	StorageClassName      string
	UsePodIdentity        bool
	ControllerEndpoint    string
	NodeSocketPath        string
	CreatesKubernetesPVC  bool
	ExcludedFromSnapshots bool
	RewoundOnRevert       bool
}

// CheckpointPolicy enforces synchronous checkpointing and bounded crash-loss windows
// when durable state uses Agent Substrate durableDir (ADR-011).
type CheckpointPolicy struct {
	DurabilityMode         substrate.DurabilityMode
	CheckpointInterval     time.Duration
	MaxCheckpointInterval  time.Duration
	SuspendOnEviction      bool
	EvictionShutdownBudget time.Duration
}

// SnapshotPolicy models Tier 4 runtime snapshot settings (activation optimization only).
type SnapshotPolicy struct {
	PreferredFidelity   substrate.SnapshotFidelity
	GoldenSnapshot      bool
	ActivationOnly      bool
	ZeroSecretsRequired bool
}

// Enabled reports whether runtime snapshots are active under this policy. Per C-03,
// an empty or SNAPSHOT_FIDELITY_UNSPECIFIED fidelity is treated as the most dangerous
// default (SNAPSHOT_FIDELITY_MEMORY), matching Agent Substrate and FakeStorageClient.
func (p SnapshotPolicy) Enabled() bool {
	return p.GoldenSnapshot || EffectiveSnapshotFidelity(p.PreferredFidelity) != substrate.SnapshotFidelityNone
}

// EffectiveSnapshotFidelity maps empty and SNAPSHOT_FIDELITY_UNSPECIFIED to
// SNAPSHOT_FIDELITY_MEMORY (the most dangerous default, C-03); other values pass through.
func EffectiveSnapshotFidelity(f substrate.SnapshotFidelity) substrate.SnapshotFidelity {
	if f == "" || f == substrate.SnapshotFidelityUnspecified {
		return substrate.SnapshotFidelityMemory
	}
	return f
}

// ResolveConfigSnapshotFidelity resolves a backend Config's preferred fidelity
// exactly as substrate.normalizeAndValidateConfig does (ADR-016.1): empty or
// SNAPSHOT_FIDELITY_UNSPECIFIED always becomes SNAPSHOT_FIDELITY_MEMORY.
// GoldenSnapshots=false disables only the golden template snapshot, never
// runtime snapshots. SNAPSHOT_FIDELITY_NONE passes through and is rejected by
// resolveSnapshotPolicy. goldenSnapshots is kept for call-site compatibility.
func ResolveConfigSnapshotFidelity(f substrate.SnapshotFidelity, goldenSnapshots *bool) substrate.SnapshotFidelity {
	_ = goldenSnapshots
	if f == "" || f == substrate.SnapshotFidelityUnspecified {
		return substrate.SnapshotFidelityMemory
	}
	return f
}

// GitWorkspaceInitSpec enforces W0-P05 git ownership safety on Kubernetes volumes:
// repositories are initialized inside a uid-1000-owned subdirectory beneath /workspace
// rather than the uid-0 / fsGroup-1000 volume mount root.
type GitWorkspaceInitSpec struct {
	Enabled               bool
	RootPath              string
	SubdirPath            string
	OwnerUID              int64
	OwnerGID              int64
	FSGroup               int64
	DirMode               uint32
	SafeDirectoryFallback bool
}

// VolumeSpec describes a canonical durable logical volume compiled for Agent Substrate.
// Names, mount paths, and volume kinds are immutable across upgrades (ADR-011).
type VolumeSpec struct {
	Tier                  int
	Name                  string
	Kind                  substrate.VolumeKind
	MountPath             string
	SizeBytes             int64
	CSIDriverConfigName   string
	StorageClassName      string
	ExcludedFromSnapshots bool
	RewoundOnRevert       bool
	Immutable             bool
}

// ToActorVolume converts VolumeSpec to substrate.ActorVolume for W4-P02/W4-P10 integration.
func (v VolumeSpec) ToActorVolume() substrate.ActorVolume {
	return substrate.ActorVolume{
		Name:                v.Name,
		Kind:                v.Kind,
		MountPath:           v.MountPath,
		SizeBytes:           v.SizeBytes,
		CSIDriverConfigName: v.CSIDriverConfigName,
	}
}

// TierGuarantee records the exact runtime durability behavior for one ADR-011 tier.
type TierGuarantee struct {
	Tier                 corestorage.PersistenceTier
	Number               int
	Name                 string
	MountName            string
	MountPath            string
	Backing              string
	DurableAcrossCrash   bool
	DurableAcrossUpgrade bool
	IncludedInSnapshots  bool
	RewoundOnRevert      bool
	ZeroSecretsRequired  bool
	ActivationOnly       bool
	CrashWindow          time.Duration
	Notes                string
}

// FourTierModel captures the complete compiled ADR-011 4-tier persistence plan.
type FourTierModel struct {
	Tiers                  []TierGuarantee
	ZeroSecretsInSnapshots bool
	SnapshotsAreSoleSource bool
	ClaimsZeroRPO          bool
}

// Clone returns a deep copy of FourTierModel.
func (m FourTierModel) Clone() FourTierModel {
	out := m
	out.Tiers = slices.Clone(m.Tiers)
	return out
}

// CompiledStorageSpec is the validated, backend-internal storage plan compiled
// from a backend-neutral OpenClawIntent and cluster capability probe.
type CompiledStorageSpec struct {
	Ref                 backend.WorkloadRef
	WorkloadKey         string
	PersistenceEnabled  bool
	Retention           intent.RetentionPolicy
	SizeBytes           int64
	DurabilityTier      v1alpha1.DurabilityTier
	DegradedDurability  bool
	ZeroSecretsVerified bool
	OwnershipLabels     map[string]string
	Volumes             []VolumeSpec
	VolumeMounts        []substrate.VolumeMount
	GitWorkspaceInit    GitWorkspaceInitSpec
	ExternalStorage     *ExternalStorageConfig
	CheckpointPolicy    CheckpointPolicy
	SnapshotPolicy      SnapshotPolicy
	ObjectStore         *ObjectStoreConfig
	FourTierModel       FourTierModel
	Warnings            []string
}

// ToActorVolumes converts compiled VolumeSpecs into substrate.ActorVolume slices.
func (s *CompiledStorageSpec) ToActorVolumes() []substrate.ActorVolume {
	if s == nil || len(s.Volumes) == 0 {
		return nil
	}
	out := make([]substrate.ActorVolume, len(s.Volumes))
	for i, v := range s.Volumes {
		out[i] = v.ToActorVolume()
	}
	return out
}

// Clone returns a deep copy of CompiledStorageSpec.
func (s *CompiledStorageSpec) Clone() *CompiledStorageSpec {
	if s == nil {
		return nil
	}
	out := *s
	out.OwnershipLabels = maps.Clone(s.OwnershipLabels)
	out.Volumes = slices.Clone(s.Volumes)
	out.VolumeMounts = slices.Clone(s.VolumeMounts)
	if s.ExternalStorage != nil {
		ext := *s.ExternalStorage
		out.ExternalStorage = &ext
	}
	if s.ObjectStore != nil {
		osCfg := s.ObjectStore.Clone()
		out.ObjectStore = &osCfg
	}
	out.FourTierModel = s.FourTierModel.Clone()
	out.Warnings = slices.Clone(s.Warnings)
	return &out
}

// StorageRecord tracks persisted non-secret workload storage state managed by StorageClient.
type StorageRecord struct {
	Ref                 backend.WorkloadRef
	WorkloadKey         string
	Generation          int64
	PersistenceEnabled  bool
	Retention           intent.RetentionPolicy
	SizeBytes           int64
	DurabilityTier      v1alpha1.DurabilityTier
	DegradedDurability  bool
	ZeroSecretsVerified bool
	Volumes             []VolumeSpec
	GitWorkspaceInit    GitWorkspaceInitSpec
	CheckpointPolicy    CheckpointPolicy
	SnapshotPolicy      SnapshotPolicy
	OwnershipLabels     map[string]string
	LastCheckpointAt    time.Time
	CheckpointCount     int
	RetainedOnDelete    bool
	Warnings            []string
	UpdatedAt           time.Time
}

// Clone returns a deep copy of StorageRecord.
func (r StorageRecord) Clone() StorageRecord {
	out := r
	out.Volumes = slices.Clone(r.Volumes)
	out.OwnershipLabels = maps.Clone(r.OwnershipLabels)
	out.Warnings = slices.Clone(r.Warnings)
	return out
}

// CheckpointResult summarizes a completed DURABILITY_MODE_SYNCHRONOUS checkpoint.
type CheckpointResult struct {
	Ref            backend.WorkloadRef
	DurabilityMode substrate.DurabilityMode
	Fidelity       substrate.SnapshotFidelity
	SnapshotID     string
	ArtifactCount  int
	CompletedAt    time.Time
}

// LossKind classifies simulated failure scenarios for restore-after-loss verification.
type LossKind string

const (
	LossKindActor  LossKind = "actor"
	LossKindWorker LossKind = "worker"
	LossKindNode   LossKind = "node"
)

// RestoreResult reports the observed state after a loss + recovery cycle.
type RestoreResult struct {
	Ref                       backend.WorkloadRef
	LossKind                  LossKind
	DurabilityTier            v1alpha1.DurabilityTier
	DegradedDurability        bool
	RevertedToSnapshotID      string
	Tier1Survived             bool
	Tier2Survived             bool
	PostCheckpointWritesLost  bool
	EphemeralWiped            bool
	ExternalVolumesNotRewound bool
	Message                   string
}
