package storage

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/api/resource"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

const (
	// DefaultPersistenceSize is the default requested durable capacity.
	DefaultPersistenceSize = "20Gi"

	// DefaultRetentionPolicy is the default retention policy for durable state.
	DefaultRetentionPolicy = v1alpha1.RetentionPolicyRetain

	// OpenClawStatePath is the canonical in-container path for OpenClaw durable application state.
	OpenClawStatePath = "/home/node/.openclaw"

	// WorkspaceMountName is the canonical logical volume name for Tier 1 user workspace state.
	WorkspaceMountName = "workspace"

	// OpenClawStateMountName is the canonical logical volume name for Tier 2 OpenClaw state.
	OpenClawStateMountName = "openclaw-state"

	// WorkspaceOwnerUID is the non-root UID owning mounted git workspaces to avoid dubious-ownership errors.
	WorkspaceOwnerUID int64 = 1000
)

// PersistenceTier identifies a tier in the authoritative 4-tier persistence model (ADR-011).
type PersistenceTier string

const (
	TierDurableWorkspace PersistenceTier = "durable-workspace"
	TierDurableAppState  PersistenceTier = "durable-app-state"
	TierEphemeralScratch PersistenceTier = "ephemeral-scratch"
	TierRuntimeSnapshot  PersistenceTier = "runtime-snapshot"
)

// PersistenceTierContract describes the durability and security guarantees for a persistence tier.
type PersistenceTierContract struct {
	Tier                 PersistenceTier
	Number               int
	Name                 string
	MountName            string
	MountPath            string
	DurableAcrossCrash   bool
	DurableAcrossUpgrade bool
	IncludedInSnapshots  bool
	ZeroSecretsRequired  bool
	ActivationOnly       bool
	Description          string
}

// PersistenceContract captures the authoritative 4-tier persistence contract and invariants (ADR-011).
type PersistenceContract struct {
	Tiers                  []PersistenceTierContract
	ZeroSecretsInSnapshots bool
	CanonicalMountNames    []string
	WorkspaceOwnerUID      int64
}

// DefaultPersistenceContract returns the authoritative 4-tier persistence contract defined by ADR-011.
func DefaultPersistenceContract() PersistenceContract {
	return PersistenceContract{
		ZeroSecretsInSnapshots: true,
		CanonicalMountNames:    []string{WorkspaceMountName, OpenClawStateMountName},
		WorkspaceOwnerUID:      WorkspaceOwnerUID,
		Tiers: []PersistenceTierContract{
			{
				Tier:                 TierDurableWorkspace,
				Number:               1,
				Name:                 "Durable User / Workspace",
				MountName:            WorkspaceMountName,
				DurableAcrossCrash:   true,
				DurableAcrossUpgrade: true,
				IncludedInSnapshots:  false,
				ZeroSecretsRequired:  true,
				ActivationOnly:       false,
				Description:          "User workspace files; crash-safe, excluded from snapshot rewinds, and never reliant solely on runtime snapshots.",
			},
			{
				Tier:                 TierDurableAppState,
				Number:               2,
				Name:                 "OpenClaw Durable App State",
				MountName:            OpenClawStateMountName,
				MountPath:            OpenClawStatePath,
				DurableAcrossCrash:   true,
				DurableAcrossUpgrade: true,
				IncludedInSnapshots:  false,
				ZeroSecretsRequired:  true,
				ActivationOnly:       false,
				Description:          "OpenClaw configuration, memory, and session metadata; never left on ephemeral container rootfs overlay.",
			},
			{
				Tier:                 TierEphemeralScratch,
				Number:               3,
				Name:                 "Ephemeral Process Memory & Scratch",
				DurableAcrossCrash:   false,
				DurableAcrossUpgrade: false,
				IncludedInSnapshots:  false,
				ZeroSecretsRequired:  false,
				ActivationOnly:       false,
				Description:          "Process heap, environment, /tmp, /dev/shm, /var/tmp, and container rootfs overlay; no durability across crashes, reverts, or upgrades.",
			},
			{
				Tier:                 TierRuntimeSnapshot,
				Number:               4,
				Name:                 "Runtime Snapshots",
				DurableAcrossCrash:   false,
				DurableAcrossUpgrade: false,
				IncludedInSnapshots:  true,
				ZeroSecretsRequired:  true,
				ActivationOnly:       true,
				Description:          "Activation optimization only; never the sole durable source of Tier 1 data and must contain zero plaintext secrets.",
			},
		},
	}
}

// NormalizedPersistence is the validated, defaulted representation of v1alpha1.PersistenceSpec.
type NormalizedPersistence struct {
	Enabled   bool
	Size      resource.Quantity
	SizeText  string
	Retention v1alpha1.RetentionPolicy
	Contract  PersistenceContract
}

// NormalizePersistence validates and applies defaults to PersistenceSpec.
func NormalizePersistence(spec v1alpha1.PersistenceSpec) (NormalizedPersistence, error) {
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}

	rawSize := strings.TrimSpace(spec.Size)
	if rawSize == "" {
		rawSize = DefaultPersistenceSize
	}
	qty, err := resource.ParseQuantity(rawSize)
	if err != nil {
		return NormalizedPersistence{}, fmt.Errorf("invalid persistence.size %q: %w", rawSize, err)
	}
	if qty.Sign() <= 0 {
		return NormalizedPersistence{}, fmt.Errorf("invalid persistence.size %q: must be greater than zero", rawSize)
	}

	retention := spec.Retention
	if retention == "" {
		retention = DefaultRetentionPolicy
	}
	switch retention {
	case v1alpha1.RetentionPolicyRetain, v1alpha1.RetentionPolicyDelete:
	default:
		return NormalizedPersistence{}, fmt.Errorf("invalid persistence.retention %q: must be %q or %q", retention, v1alpha1.RetentionPolicyRetain, v1alpha1.RetentionPolicyDelete)
	}

	return NormalizedPersistence{
		Enabled:   enabled,
		Size:      qty,
		SizeText:  qty.String(),
		Retention: retention,
		Contract:  DefaultPersistenceContract(),
	}, nil
}
