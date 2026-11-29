package substrate

import (
	"maps"
	"slices"
	"time"

	"github.com/iMerica/kubeclaw/internal/openclaw"
)

// ActorState models Agent Substrate v1.0.1 ateapi/v1 Actor lifecycle states.
// These states are strictly internal to this adapter and are never exposed in public APIs.
type ActorState string

const (
	ActorStateUnspecified ActorState = "ACTOR_STATE_UNSPECIFIED"
	ActorStateCreating    ActorState = "ACTOR_STATE_CREATING"
	ActorStateRunning     ActorState = "ACTOR_STATE_RUNNING"
	ActorStateSuspending  ActorState = "ACTOR_STATE_SUSPENDING"
	ActorStateSuspended   ActorState = "ACTOR_STATE_SUSPENDED"
	ActorStateResuming    ActorState = "ACTOR_STATE_RESUMING"
	ActorStateFailed      ActorState = "ACTOR_STATE_FAILED"
	ActorStateDeleting    ActorState = "ACTOR_STATE_DELETING"
)

// SnapshotFidelity models Agent Substrate v1.0.1 ateapi/v1 SnapshotConfig fidelity levels.
type SnapshotFidelity string

const (
	SnapshotFidelityUnspecified SnapshotFidelity = "SNAPSHOT_FIDELITY_UNSPECIFIED"
	SnapshotFidelityNone        SnapshotFidelity = "SNAPSHOT_FIDELITY_NONE"
	SnapshotFidelityVolumes     SnapshotFidelity = "SNAPSHOT_FIDELITY_VOLUMES"
	SnapshotFidelityRootFS      SnapshotFidelity = "SNAPSHOT_FIDELITY_ROOTFS"
	SnapshotFidelityMemory      SnapshotFidelity = "SNAPSHOT_FIDELITY_MEMORY"
)

// DurabilityMode models Agent Substrate v1.0.1 ateapi/v1 SuspendActor durability modes.
type DurabilityMode string

const (
	DurabilityModeUnspecified  DurabilityMode = "DURABILITY_MODE_UNSPECIFIED"
	DurabilityModeAsynchronous DurabilityMode = "DURABILITY_MODE_ASYNCHRONOUS"
	DurabilityModeSynchronous  DurabilityMode = "DURABILITY_MODE_SYNCHRONOUS"
)

// VolumeKind distinguishes Substrate external CSI volumes from durableDir volumes.
type VolumeKind string

const (
	VolumeKindExternal   VolumeKind = "external"
	VolumeKindDurableDir VolumeKind = "durableDir"
)

// Atespace models an internal Agent Substrate v1.0.1 ateapi/v1 Atespace.
type Atespace struct {
	Name                    string
	TenantID                string
	Labels                  map[string]string
	Annotations             map[string]string
	IngressAllowedSPIFFEIDs []string
}

// Clone returns a deep copy of Atespace.
func (a Atespace) Clone() Atespace {
	out := a
	out.Labels = maps.Clone(a.Labels)
	out.Annotations = maps.Clone(a.Annotations)
	out.IngressAllowedSPIFFEIDs = slices.Clone(a.IngressAllowedSPIFFEIDs)
	return out
}

// SandboxClassRef identifies a sandbox class attached to a WorkerPool.
type SandboxClassRef struct {
	Name string
}

// WorkerPool models an internal Agent Substrate v1.0.1 ate.dev/v1 WorkerPool CR.
type WorkerPool struct {
	APIVersion             string
	Kind                   string
	Name                   string
	Namespace              string
	TenantID               string
	Labels                 map[string]string
	Annotations            map[string]string
	Replicas               int32
	WorkerImage            string
	SandboxClasses         []SandboxClassRef
	CPURequestMillicores   int64
	CPULimitMillicores     int64
	MemoryRequestBytes     int64
	MemoryLimitBytes       int64
	ResolvedSandboxClasses map[string]string
}

// AvailableMemoryBytes returns the schedulable actor memory advertised by each worker
// after subtracting Agent Substrate's 64 MiB ateworker-gvisor reservation (W0-P04).
func (w WorkerPool) AvailableMemoryBytes() int64 {
	if w.MemoryLimitBytes <= SubstrateWorkerOverheadBytes {
		return 0
	}
	return w.MemoryLimitBytes - SubstrateWorkerOverheadBytes
}

// Clone returns a deep copy of WorkerPool.
func (w WorkerPool) Clone() WorkerPool {
	out := w
	out.Labels = maps.Clone(w.Labels)
	out.Annotations = maps.Clone(w.Annotations)
	out.SandboxClasses = slices.Clone(w.SandboxClasses)
	out.ResolvedSandboxClasses = maps.Clone(w.ResolvedSandboxClasses)
	return out
}

// EnvVar represents a container environment variable in an ActorTemplate.
type EnvVar struct {
	Name  string
	Value string
}

// HTTPProbe represents an Agent Substrate Actor wakeupProbe HTTP check.
type HTTPProbe struct {
	Path           string
	Port           int32
	TimeoutSeconds int32
}

// VolumeMount maps a logical volume name onto an in-container mount path.
type VolumeMount struct {
	Name      string
	MountPath string
	ReadOnly  bool
}

// ActorSecurityContext models the hardened non-root OCI container security context
// enforced inside gVisor Actor sandboxes (C-06).
type ActorSecurityContext struct {
	RunAsNonRoot             bool
	RunAsUser                int64
	RunAsGroup               int64
	AllowPrivilegeEscalation bool
	ReadOnlyRootFilesystem   bool
	CapabilitiesDrop         []string
}

// Clone returns a deep copy of ActorSecurityContext.
func (s ActorSecurityContext) Clone() ActorSecurityContext {
	out := s
	out.CapabilitiesDrop = slices.Clone(s.CapabilitiesDrop)
	return out
}

// ActorContainerSpec models a container entry inside an ateapi/v1 ActorTemplate.
type ActorContainerSpec struct {
	Name            string
	Image           string
	Args            []string
	Env             []EnvVar
	WakeupProbe     *HTTPProbe
	VolumeMounts    []VolumeMount
	SecurityContext ActorSecurityContext
}

// Clone returns a deep copy of ActorContainerSpec.
func (c ActorContainerSpec) Clone() ActorContainerSpec {
	out := c
	out.Args = slices.Clone(c.Args)
	out.Env = slices.Clone(c.Env)
	if c.WakeupProbe != nil {
		p := *c.WakeupProbe
		out.WakeupProbe = &p
	}
	out.VolumeMounts = slices.Clone(c.VolumeMounts)
	out.SecurityContext = c.SecurityContext.Clone()
	return out
}

// ActorResourceRequirements models Actor CPU and memory limits.
type ActorResourceRequirements struct {
	CPUMillicores int64
	MemoryBytes   int64
}

// SnapshotConfig models ActorTemplate snapshot fidelity and golden snapshot settings.
type SnapshotConfig struct {
	PreferredFidelity SnapshotFidelity
	GoldenSnapshot    bool
}

// ActorVolume models a logical durable volume attached to an ActorTemplate and Actor.
// Logical volume names and mount paths MUST remain immutable across UpdateActor upgrades (ADR-011).
type ActorVolume struct {
	Name                string
	Kind                VolumeKind
	MountPath           string
	SizeBytes           int64
	CSIDriverConfigName string
}

// IngressAuthConfig models per-actor gateway auth and atenet-router SPIFFE mTLS policy (C-04).
type IngressAuthConfig struct {
	PerActorAuth          bool
	AllowedSPIFFEIDs      []string
	RequireDeviceIdentity bool
	GatewayProtocol       int
	TokenDeliveryMode     string
}

// Clone returns a deep copy of IngressAuthConfig.
func (c IngressAuthConfig) Clone() IngressAuthConfig {
	out := c
	out.AllowedSPIFFEIDs = slices.Clone(c.AllowedSPIFFEIDs)
	return out
}

// ActorTemplate models an immutable internal Agent Substrate v1.0.1 ateapi/v1 ActorTemplate.
type ActorTemplate struct {
	Atespace       string
	Name           string
	Labels         map[string]string
	Annotations    map[string]string
	WorkerSelector map[string]string
	SandboxClass   string
	Containers     []ActorContainerSpec
	Resources      ActorResourceRequirements
	SnapshotConfig SnapshotConfig
	Volumes        []ActorVolume
	IngressAuth    IngressAuthConfig
}

// Clone returns a deep copy of ActorTemplate.
func (t ActorTemplate) Clone() ActorTemplate {
	out := t
	out.Labels = maps.Clone(t.Labels)
	out.Annotations = maps.Clone(t.Annotations)
	out.WorkerSelector = maps.Clone(t.WorkerSelector)
	if len(t.Containers) > 0 {
		out.Containers = make([]ActorContainerSpec, len(t.Containers))
		for i, c := range t.Containers {
			out.Containers[i] = c.Clone()
		}
	}
	out.Volumes = slices.Clone(t.Volumes)
	out.IngressAuth = t.IngressAuth.Clone()
	return out
}

// Actor models an internal Agent Substrate v1.0.1 ateapi/v1 Actor instance.
type Actor struct {
	Atespace                string
	Name                    string
	UID                     string
	TemplateName            string
	Generation              int64
	Labels                  map[string]string
	Annotations             map[string]string
	State                   ActorState
	Endpoint                string
	SandboxClass            string
	WorkerPoolName          string
	WorkerNamespace         string
	WorkerPod               string
	Volumes                 []ActorVolume
	OpenClawConfigJSON      []byte
	OpenClawConfigSHA256    string
	PerActorAuthID          string
	IngressAllowedSPIFFEIDs []string
	LastDurabilityMode      DurabilityMode
	LastCheckpointAt        time.Time
	SnapshotCount           int
	Message                 string
}

// Clone returns a deep copy of Actor.
func (a Actor) Clone() Actor {
	out := a
	out.Labels = maps.Clone(a.Labels)
	out.Annotations = maps.Clone(a.Annotations)
	out.Volumes = slices.Clone(a.Volumes)
	out.OpenClawConfigJSON = slices.Clone(a.OpenClawConfigJSON)
	out.IngressAllowedSPIFFEIDs = slices.Clone(a.IngressAllowedSPIFFEIDs)
	return out
}

// SuspendRequest configures an Agent Substrate SuspendActor call.
type SuspendRequest struct {
	Atespace       string
	ActorName      string
	DurabilityMode DurabilityMode
}

// UpdateActorRequest configures an Agent Substrate UpdateActor call while suspended.
type UpdateActorRequest struct {
	Atespace                string
	ActorName               string
	TemplateName            string
	Generation              int64
	Labels                  map[string]string
	Annotations             map[string]string
	Volumes                 []ActorVolume
	OpenClawConfigJSON      []byte
	OpenClawConfigSHA256    string
	IngressAllowedSPIFFEIDs []string
}

// CompiledWorkload bundles the validated internal Agent Substrate resources compiled
// from a backend-neutral OpenClawIntent.
type CompiledWorkload struct {
	Atespace       Atespace
	WorkerPool     WorkerPool
	ActorTemplate  ActorTemplate
	Actor          Actor
	RenderedConfig *openclaw.RenderedConfig
}
