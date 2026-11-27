package storage

import (
	"time"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	corestorage "github.com/iMerica/kubeclaw/internal/storage"
)

// Canonical ADR-011 storage constants aligned with W4-P01 (bootstrap),
// W4-P02 (substrate), and internal/storage.
const (
	// AgentSubstrateVersion is the pinned Agent Substrate release verified in W0-P07.
	AgentSubstrateVersion = bootstrap.AgentSubstrateVersion

	// AgentSubstrateCommit is the git commit for the pinned Agent Substrate release.
	AgentSubstrateCommit = bootstrap.AgentSubstrateCommit

	// CanonicalWorkspaceVolumeName is the immutable Tier 1 logical volume name (ADR-011).
	CanonicalWorkspaceVolumeName = substrate.CanonicalWorkspaceVolumeName

	// CanonicalStateVolumeName is the immutable Tier 2 logical volume name (ADR-011).
	CanonicalStateVolumeName = substrate.CanonicalStateVolumeName

	// DefaultWorkspaceMountPath is the canonical Tier 1 mount root.
	DefaultWorkspaceMountPath = substrate.DefaultWorkspaceMountPath

	// DefaultGitWorkspaceSubdir is the uid-1000-owned subdirectory under /workspace
	// where git repositories are initialized so git 2.39.5 does not fail with
	// dubious-ownership on Kubernetes uid 0 / fsGroup 1000 volume roots (W0-P05).
	DefaultGitWorkspaceSubdir = DefaultWorkspaceMountPath + "/repo"

	// DefaultOpenClawStateMountPath is the canonical Tier 2 mount path (/home/node/.openclaw).
	DefaultOpenClawStateMountPath = substrate.DefaultOpenClawStateMountPath

	// WorkspaceOwnerUID is the mandatory non-root UID owning git workspace subdirs (W0-P05).
	WorkspaceOwnerUID = corestorage.WorkspaceOwnerUID

	// WorkspaceOwnerGID is the mandatory non-root GID / fsGroup for workspace subdirs.
	WorkspaceOwnerGID = substrate.NonRootActorGID

	// DefaultWorkspaceSubdirMode is the directory permission mode for uid-1000 git subdirs.
	DefaultWorkspaceSubdirMode uint32 = 0o750

	// DefaultCSIDriverConfigName is the default Substrate CSIDriverConfig name for external volumes.
	DefaultCSIDriverConfigName = substrate.DefaultCSIDriverConfigName

	// DefaultCSIStorageClassName is the default StorageClass for production external CSI volumes.
	DefaultCSIStorageClassName = "standard-rwo"

	// DefaultCSIControllerEndpoint is the default CSI Controller gRPC endpoint using SPIFFE mTLS.
	DefaultCSIControllerEndpoint = "dns:///csi-controller.kube-system.svc.cluster.local:9000"

	// DefaultCSINodeSocketPath is the default atelet CSI Node Unix domain socket path.
	DefaultCSINodeSocketPath = "/var/lib/kubelet/plugins/pd.csi.storage.gke.io/csi.sock"

	// DefaultCheckpointInterval bounds the crash-loss window when operating on SyncCheckpoint fallback.
	DefaultCheckpointInterval = 5 * time.Minute

	// MaxCheckpointInterval is the upper bound for SyncCheckpoint intervals (ADR-011).
	MaxCheckpointInterval = 30 * time.Minute

	// DefaultEvictionShutdownBudget matches Agent Substrate's worker eviction grace window
	// used to flush DURABILITY_MODE_SYNCHRONOUS checkpoints on SIGTERM (W0-P07 §6).
	DefaultEvictionShutdownBudget = 30 * time.Minute

	// DefaultObjectStoreGCRetention bounds snapshot retention after workload deletion (C-04).
	DefaultObjectStoreGCRetention = 7 * 24 * time.Hour

	// MaxObjectStoreGCRetention is the maximum permitted snapshot GC retention window.
	MaxObjectStoreGCRetention = 90 * 24 * time.Hour

	// DefaultAbortIncompleteMultipartAfter bounds orphan multipart upload cleanup in object storage.
	DefaultAbortIncompleteMultipartAfter = 24 * time.Hour

	// ATESPRSEMagic is the 8-byte Agent Substrate sparse-zstd snapshot header magic (W0-P07 §4).
	ATESPRSEMagic = "ATESPRSE"

	// ATESPRSEHeaderLen is the exact 12-byte ATESPRSE header size (8-byte magic + 4-byte LE uint32 version).
	ATESPRSEHeaderLen = 12

	// ATESPRSEVersion2 is the observed Agent Substrate v1.0.1 sparse-zstd header version.
	ATESPRSEVersion2 uint32 = 2

	// DefaultMaxDecompressedArtifactBytes caps single-artifact zstd decompression during
	// snapshot secret scanning to defend against decompression bombs.
	DefaultMaxDecompressedArtifactBytes int64 = 64 * 1024 * 1024

	// DefaultMaxRawArtifactBytes caps the raw (pre-decompression) size of each snapshot
	// artifact accepted by the scanner.
	DefaultMaxRawArtifactBytes int64 = 64 * 1024 * 1024

	// DefaultMaxTotalDecompressedBundleBytes caps cumulative plain bytes scanned across
	// a whole snapshot bundle to defend against bundle-level decompression bombs.
	DefaultMaxTotalDecompressedBundleBytes int64 = 256 * 1024 * 1024
)

// DefaultEphemeralPaths enumerates Tier 3 ephemeral paths that carry zero durability guarantee (ADR-011).
var DefaultEphemeralPaths = []string{
	"/tmp",
	"/dev/shm",
	"/var/tmp",
	"/run",
}
