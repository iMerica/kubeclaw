package substrate

import (
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/openclaw"
	"github.com/iMerica/kubeclaw/internal/storage"
	"time"
)

// Exact pinned Agent Substrate v1.0.1 and workload constants sourced from W4-P01
// (docs/roadmap/COMPATIBILITY.md) and ADR-006 / ADR-007 / ADR-011.
const (
	// AgentSubstrateVersion is the exact approved Agent Substrate release.
	AgentSubstrateVersion = bootstrap.AgentSubstrateVersion

	// AgentSubstrateCommit is the git commit for the pinned Agent Substrate release.
	AgentSubstrateCommit = bootstrap.AgentSubstrateCommit

	// PinnedOpenClawImage is the digest-pinned OpenClaw workload image (C-10).
	PinnedOpenClawImage = bootstrap.OpenClawImage

	// PinnedWorkerImage is the digest-pinned Agent Substrate gVisor worker image (C-10).
	PinnedWorkerImage = bootstrap.SubstrateAteWorkerGVisorImage

	// GVisorSandboxClass is the mandatory Agent Substrate sandbox class (ADR-006, never runc).
	GVisorSandboxClass = bootstrap.GVisorSandboxClass

	// GVisorSandboxConfigName is the cluster-scoped gVisor SandboxConfig name.
	GVisorSandboxConfigName = bootstrap.GVisorSandboxConfigName

	// SubstrateNamespace is the Agent Substrate control-plane namespace.
	SubstrateNamespace = bootstrap.SubstrateNamespace

	// DefaultWorkerNamespacePrefix prefixes dedicated per-tenant WorkerPool namespaces (C-06).
	DefaultWorkerNamespacePrefix = bootstrap.DefaultWorkerNamespace

	// AteAPIGroupVersion is the Agent Substrate Kubernetes CRD group/version.
	AteAPIGroupVersion = bootstrap.AteAPIGroupVersion

	// DefaultGatewayPort is the OpenClaw Gateway WebSocket/HTTP port.
	DefaultGatewayPort = openclaw.DefaultGatewayPort

	// DefaultActorCPUMillicores is the default CPU limit for an OpenClaw Actor.
	DefaultActorCPUMillicores int64 = 2000

	// DefaultActorMemoryBytes is the default 2 GiB memory limit for an OpenClaw Actor.
	DefaultActorMemoryBytes int64 = 2 * 1024 * 1024 * 1024

	// SubstrateWorkerOverheadBytes is the 64 MiB memory overhead reserved by
	// ateworker-gvisor (observed in W0-P04 AssignWorker failure).
	SubstrateWorkerOverheadBytes int64 = 64 * 1024 * 1024

	// MinWorkerPoolMemoryPaddingBytes is the binding minimum +256 MiB (268435456 bytes)
	// WorkerPool memory headroom above Actor limits (C-06 / W0-P04).
	MinWorkerPoolMemoryPaddingBytes int64 = 256 * 1024 * 1024

	// DefaultWorkerPoolReplicas is the default warm WorkerPool replica count.
	DefaultWorkerPoolReplicas int32 = 2

	// DefaultWakeupProbePath is the OpenClaw Gateway liveness/wakeup HTTP path.
	DefaultWakeupProbePath = "/healthz"

	// DefaultWorkerPoolResolveTimeout bounds the wait for a WorkerPool to resolve gvisor.
	DefaultWorkerPoolResolveTimeout = 4 * time.Minute

	// DefaultWakeupProbeTimeoutSeconds bounds OpenClaw wakeup readiness probing.
	DefaultWakeupProbeTimeoutSeconds int32 = 60

	// CanonicalWorkspaceVolumeName is the immutable Tier 1 logical volume name (ADR-011).
	CanonicalWorkspaceVolumeName = storage.WorkspaceMountName

	// CanonicalStateVolumeName is the immutable Tier 2 logical volume name (ADR-011).
	CanonicalStateVolumeName = storage.OpenClawStateMountName

	// DefaultWorkspaceMountPath is the canonical Tier 1 mount path.
	DefaultWorkspaceMountPath = "/workspace"

	// DeliveryDir is the in-memory fetch target for ADR-016.4 config and auth-ID
	// delivery. ateapi v1.0.1 has no tmpfs/Memory emptyDir volume kind, so the
	// path is the runtime's default memory-backed /dev/shm (tmpfs under gVisor
	// and runc). The delivery agent in the OpenClaw image MUST:
	//   - create DeliveryDir mode 0700 owned by the container user;
	//   - fetch openclaw.json and the auth ID from the KubeClaw delivery
	//     endpoint via atenet-egress, authenticated by the Actor SPIFFE identity
	//     (system_info), before starting the Gateway and after every
	//     resume/restore, writing DeliveryOpenClawConfigPath and
	//     DeliveryAuthIDPath mode 0600 with atomic rename;
	//   - never copy either file to the state or workspace mounts or any other
	//     durable path, and fail closed (do not start the Gateway) when the fetch
	//     fails.
	// The path is excluded from durable volumes; with SNAPSHOT_FIDELITY_MEMORY
	// tmpfs pages are part of the memory image, so the refetch after restore is
	// what guarantees freshness (see W4-P02 Handoff).
	DeliveryDir = "/dev/shm/kubeclaw"

	// DeliveryOpenClawConfigPath is the in-memory openclaw.json (OPENCLAW_CONFIG_PATH).
	DeliveryOpenClawConfigPath = DeliveryDir + "/openclaw.json"

	// DeliveryAuthIDPath is the in-memory per-workload auth ID.
	DeliveryAuthIDPath = DeliveryDir + "/auth-id"

	// StateOpenClawConfigPath is where the Actor entrypoint writes openclaw.json in
	// Waves 3-4 (ADR-017.1): the secret-free rendered config travels in the
	// ActorTemplate env (EnvOpenClawConfigB64) and is written to the state mount
	// before the Gateway starts. Replaced by DeliveryOpenClawConfigPath once
	// ADR-016.4 config delivery lands.
	StateOpenClawConfigPath = DefaultOpenClawStateMountPath + "/openclaw.json"

	// ModelGatewayTokenPlaceholder is the non-secret value the Actor entrypoint sets for
	// KUBECLAW_MODEL_GATEWAY_TOKEN so the Gateway starts (backlog N1).
	ModelGatewayTokenPlaceholder = "kubeclaw-model-gateway-token-not-delivered"

	// EnvOpenClawConfigB64 carries the base64 secret-free openclaw.json (ADR-017.1).
	EnvOpenClawConfigB64 = "KUBECLAW_OPENCLAW_CONFIG_B64"

	// DefaultOpenClawStateMountPath is the canonical Tier 2 mount path.
	DefaultOpenClawStateMountPath = storage.OpenClawStatePath

	// NonRootActorUID enforces non-root execution inside gVisor Actor containers (C-06).
	NonRootActorUID int64 = 1000

	// NonRootActorGID enforces non-root group execution inside gVisor Actor containers (C-06).
	NonRootActorGID int64 = 1000

	// DefaultRouterAllowedSPIFFEID is the default atenet-router SPIFFE mTLS identity (C-04).
	DefaultRouterAllowedSPIFFEID = "spiffe://cluster.local/ns/ate-system/sa/atenet-client"

	// DefaultCSIDriverConfigName is the default Substrate CSIDriverConfig for external volumes.
	DefaultCSIDriverConfigName = "kubeclaw-csi-default"

	// TokenDeliveryModePerActorRuntime describes per-actor runtime auth injection
	// outside golden ActorTemplate snapshots (C-04).
	TokenDeliveryModePerActorRuntime = "per-actor-runtime-secret"

	// Internal labels/annotations applied strictly to internal Substrate objects.
	LabelTenant              = "kubeclaw.ai/tenant"
	LabelWorkerPoolIsolation = "kubeclaw.ai/workerpool-isolation"
	LabelSandboxClass        = "kubeclaw.ai/sandbox-class"
	LabelWorkloadKey         = "kubeclaw.ai/workload"
	WorkerPoolIsolationValue = "per-tenant"

	AnnotationOpenClawConfigSHA256 = "kubeclaw.ai/openclaw-config-sha256"
	AnnotationPerActorAuthID       = "kubeclaw.ai/per-actor-auth-id"
	AnnotationBrowserEnabled       = "kubeclaw.ai/browser-enabled"
	AnnotationUnsafeEnvActive      = "kubeclaw.ai/unsafe-env-active"
)
