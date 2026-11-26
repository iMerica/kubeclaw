package storage

import (
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	corestorage "github.com/iMerica/kubeclaw/internal/storage"
)

const (
	// Tier1MountName is the canonical name for the durable user workspace mount (ADR-011).
	Tier1MountName = corestorage.WorkspaceMountName

	// Tier2MountName is the canonical name for the durable OpenClaw state mount (ADR-011).
	Tier2MountName = corestorage.OpenClawStateMountName

	// OpenClawStateContainerPath is the mandatory container target for Tier 2 state.
	OpenClawStateContainerPath = corestorage.OpenClawStatePath

	// VirtioFSFilesystem identifies the Docker Sandbox host mount filesystem proven in W0-P07.
	VirtioFSFilesystem = "virtiofs"

	// MetadataFileName is the atomic local metadata filename stored per workload under BaseDir.
	MetadataFileName = "storage-metadata.json"
)

// MountSpec describes a minimal, validated host virtiofs bind mount passed to sbx create.
type MountSpec struct {
	Tier          int
	Name          string
	HostPath      string
	ContainerPath string
	Filesystem    string
	ReadOnly      bool
	Managed       bool
}

// SBXArg formats the mount specification as an sbx create positional argument:
// `<WS_DIR>` for Tier 1 workspace or `<STATE_DIR>:/home/node/.openclaw` for Tier 2 state.
func (m MountSpec) SBXArg() string {
	if m.ContainerPath == "" {
		return m.HostPath
	}
	return m.HostPath + ":" + m.ContainerPath
}

// EphemeralSurfaceSpec documents Tier 3 ephemeral runtime surfaces (ADR-011).
type EphemeralSurfaceSpec struct {
	Tier                int
	Paths               []string
	DurableAcrossCrash  bool
	DurableAcrossRemove bool
	Description         string
}

// SnapshotPostureSpec documents Tier 4 runtime snapshot posture for local sbx (ADR-011).
type SnapshotPostureSpec struct {
	Tier                int
	Enabled             bool
	ZeroSecretsRequired bool
	Description         string
}

// StorageLayout maps backend-neutral PersistenceIntent onto the 4-tier local sbx model.
type StorageLayout struct {
	Ref                backend.WorkloadRef
	SandboxName        string
	PersistenceEnabled bool
	Retention          intent.RetentionPolicy
	DurabilityTier     v1alpha1.DurabilityTier
	Workspace          MountSpec
	OpenClawState      MountSpec
	Ephemeral          EphemeralSurfaceSpec
	Snapshots          SnapshotPostureSpec
}

// SBXMountArgs returns the ordered positional mount arguments for `sbx create`.
// When persistence is enabled, both Tier 1 workspace and Tier 2 /home/node/.openclaw
// virtiofs mounts are emitted so OpenClaw state is never left on the rootfs overlay.
func (l StorageLayout) SBXMountArgs() []string {
	if !l.PersistenceEnabled {
		if l.Workspace.HostPath != "" {
			return []string{l.Workspace.SBXArg()}
		}
		return nil
	}
	var args []string
	if l.Workspace.HostPath != "" {
		args = append(args, l.Workspace.SBXArg())
	}
	if l.OpenClawState.HostPath != "" {
		args = append(args, l.OpenClawState.SBXArg())
	}
	return args
}

// Metadata stores non-secret local storage state persisted atomically on disk.
type Metadata struct {
	WorkloadKey         string                  `json:"workloadKey"`
	Namespace           string                  `json:"namespace,omitempty"`
	Name                string                  `json:"name"`
	SandboxName         string                  `json:"sandboxName"`
	Generation          int64                   `json:"generation"`
	PersistenceEnabled  bool                    `json:"persistenceEnabled"`
	Retention           intent.RetentionPolicy  `json:"retention"`
	DurabilityTier      v1alpha1.DurabilityTier `json:"durabilityTier"`
	SizeBytes           int64                   `json:"sizeBytes"`
	WorkspaceDir        string                  `json:"workspaceDir"`
	ManagedWorkspace    bool                    `json:"managedWorkspace"`
	StateDir            string                  `json:"stateDir,omitempty"`
	ManagedState        bool                    `json:"managedState"`
	OwnershipLabels     map[string]string       `json:"ownershipLabels,omitempty"`
	ZeroSecretsVerified bool                    `json:"zeroSecretsVerified"`
	UpdatedAt           time.Time               `json:"updatedAt"`
}

func defaultEphemeralSpec() EphemeralSurfaceSpec {
	return EphemeralSurfaceSpec{
		Tier:                3,
		Paths:               []string{"/tmp", "/var/tmp", "/run", "/dev/shm", "rootfs-overlay"},
		DurableAcrossCrash:  false,
		DurableAcrossRemove: false,
		Description:         "Ephemeral scratch/memory/rootfs overlay; wiped on sbx rm --force (ADR-011 Tier 3).",
	}
}

func defaultSnapshotSpec() SnapshotPostureSpec {
	return SnapshotPostureSpec{
		Tier:                4,
		Enabled:             false,
		ZeroSecretsRequired: true,
		Description:         "Runtime snapshots unused on local Docker Sandbox (ADR-011 Tier 4).",
	}
}
