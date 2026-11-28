package browser

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Topology selects how the Separate Brokered Browser Sandbox is scheduled in Kubernetes (ADR-012).
type Topology string

const (
	// TopologySubstrateActor runs the Browser Sandbox as a separate Agent Substrate Actor
	// under gVisor SandboxConfig (preferred topology: shares atunnel + atenet-egress without Cilium).
	TopologySubstrateActor Topology = "substrate-actor"

	// TopologyRuntimeClassPod runs the Browser Sandbox as an ephemeral standalone Pod with
	// mandatory RuntimeClass: gvisor. Only permitted when atenet-egress routing is asserted.
	TopologyRuntimeClassPod Topology = "runtimeclass-pod"
)

// DeniedServiceTarget documents an explicit non-bypassable egress deny target for browser sandboxes.
type DeniedServiceTarget struct {
	Name      string
	Namespace string
	Hostnames []string
	CIDRs     []string
	Ports     []int32
}

// Config configures the production Kubernetes Separate Brokered Browser Sandbox compiler and backend.
type Config struct {
	// Client applies/removes compiled browser sandbox resources (Actor or Pod topology).
	Client BrowserClient

	// ClusterProbe inspects Agent Substrate / gVisor / CNI prerequisites (W4-P01).
	ClusterProbe bootstrap.ClusterProbe

	// RuntimeProbe optionally inspects standalone RuntimeClass:gvisor and atenet-egress routing
	// assertions (used when TopologyRuntimeClassPod is requested).
	RuntimeProbe BrowserRuntimeProbe

	// Topology selects the scheduling topology. Defaults to TopologySubstrateActor (preferred).
	Topology Topology

	// AtenetEgressRoutingAsserted must be true to permit TopologyRuntimeClassPod (ADR-012 / C-08).
	// When false, TopologyRuntimeClassPod fails closed with ErrCapabilityUnsupported.
	AtenetEgressRoutingAsserted bool

	// ChromiumImage is the immutable digest-pinned chromedp/headless-shell image (C-10).
	// Defaults to PinnedChromiumImage (Chromium 159.0.8154.13).
	ChromiumImage string

	// BrokerImage is the immutable digest-pinned :9443 CDP Broker image (C-10).
	// Defaults to PinnedBrokerImage(); while that release pin is empty, it is REQUIRED (C-10).
	BrokerImage string

	// WorkerImage is the immutable digest-pinned ateworker-gvisor image (Actor topology).
	// Defaults to PinnedWorkerImage.
	WorkerImage string

	// SandboxClass selects the Agent Substrate sandbox class. Must remain "gvisor".
	SandboxClass string

	// RuntimeClassName selects the Kubernetes RuntimeClass for Pod topology. Must remain "gvisor".
	RuntimeClassName string

	// WorkerNamespacePrefix prefixes per-tenant browser WorkerPool namespaces.
	WorkerNamespacePrefix string

	// PodNamespacePrefix prefixes isolated browser Pod namespaces (alternative Pod topology).
	PodNamespacePrefix string

	// ModelGatewayNamespace identifies the isolated Model Gateway namespace denied from browser egress.
	ModelGatewayNamespace string

	// K8sAPIServerCIDRs optionally specifies explicit K8s API server CIDRs to deny in addition to private CIDRs.
	K8sAPIServerCIDRs []string

	// ActorCPUMillicores sets the browser Actor CPU limit (defaults to 2000m).
	ActorCPUMillicores int64

	// ActorMemoryBytes sets the browser Actor memory limit (defaults to 2 GiB).
	ActorMemoryBytes int64

	// WorkerPoolMemoryPaddingBytes sets headroom above ActorMemoryBytes (>= +256 MiB, C-06).
	WorkerPoolMemoryPaddingBytes int64

	// OwningSessionID optionally specifies a deterministic session identifier; derived from workload ref if empty.
	OwningSessionID string

	// OwningSPIFFEID optionally specifies the owning OpenClaw session's SPIFFE mTLS identity.
	OwningSPIFFEID string

	// AllowedBrokerOrigins optionally lists explicit non-wildcard Origin headers accepted by the :9443 broker.
	AllowedBrokerOrigins []string

	// DualStackIPv6Enabled records whether cluster IPv6 dual-stack egress is verified.
	DualStackIPv6Enabled bool

	// Now overrides time.Now for deterministic timestamps in tests.
	Now func() time.Time
}

// RuntimeClassStatus captures live verification of Kubernetes node.k8s.io/v1 RuntimeClass: gvisor
// and atenet-egress routing for standalone browser Pods.
type RuntimeClassStatus struct {
	RuntimeClassPresent       bool
	RuntimeClassName          string
	RuntimeClassHandler       string
	AtenetEgressRoutingActive bool
	Details                   string
}

// BrowserRuntimeProbe checks standalone gVisor RuntimeClass and atenet-egress routing readiness.
type BrowserRuntimeProbe interface {
	CheckGVisorRuntimeClass(ctx context.Context) (RuntimeClassStatus, error)
}

// CapabilityReport provides an explicit, auditable capability verdict for production browser support.
// It never fabricates live cluster proof results: C-08 live proof in an ateworker-gvisor ActorTemplate
// is explicitly reported as deferred to W4-P10 until live cluster execution completes.
type CapabilityReport struct {
	Supported              bool
	PreferredTopology      Topology
	ActiveTopology         Topology
	SandboxVerified        bool
	SeparateSandbox        bool
	WithoutNoSandbox       bool
	FallbackRuncAllowed    bool
	SilentNoSandboxAllowed bool
	BrokerPort             int32
	RawCDPExposed          bool
	AtenetEgressRouting    bool
	LiveC08ProofStatus     string
	LiveC08ProofNote       string
	Reason                 string
	Remediation            string
	Checks                 []backend.PreflightCheck
	CheckedAt              time.Time
}

// BrowserEgressRule represents a compiled default-deny outbound allow rule for the browser sandbox.
type BrowserEgressRule struct {
	Host     string
	Port     int32
	Protocol string
}

// BrowserEgressPolicy captures the compiled default-deny egress policy for the Browser Sandbox
// (matching spec.network with zero credential mediation and explicit internal denies).
type BrowserEgressPolicy struct {
	Name                   string
	Atespace               string
	DefaultAction          string
	DNSLookupFamily        string
	Allow                  []BrowserEgressRule
	ExplicitDeniedCIDRs    []string
	ExplicitDeniedHosts    []string
	ExplicitDeniedServices []DeniedServiceTarget
	CredentialRulesCount   int // MUST always be 0 (browser sandbox holds zero credentials)
}

// BrowserEphemeralVolume represents an ephemeral volume attached to the Browser Sandbox.
// Only /tmp (256Mi) and /dev/shm (512Mi Memory) are permitted.
type BrowserEphemeralVolume struct {
	Name      string
	MountPath string
	Medium    corev1.StorageMedium
	SizeLimit string
	SizeBytes int64
}

// BrowserActorContainer extends substrate container specs with explicit command, ports,
// and SeccompProfile auditing for browser workloads.
type BrowserActorContainer struct {
	Name            string
	Image           string
	Command         []string
	Args            []string
	Env             []substrate.EnvVar
	Ports           []corev1.ContainerPort
	VolumeMounts    []substrate.VolumeMount
	SecurityContext BrowserContainerSecurityContext
	WakeupProbe     *substrate.HTTPProbe
}

// BrowserContainerSecurityContext captures every mandatory hardening field audited by NT-10.
type BrowserContainerSecurityContext struct {
	RunAsNonRoot             bool
	RunAsUser                int64
	RunAsGroup               int64
	AllowPrivilegeEscalation bool
	ReadOnlyRootFilesystem   bool
	CapabilitiesDrop         []string
	CapabilitiesAdd          []string
	SeccompProfileType       corev1.SeccompProfileType
}

// BrowserActorTemplate models the compiled Agent Substrate ActorTemplate for the Separate
// Brokered Browser Sandbox (preferred topology).
type BrowserActorTemplate struct {
	Atespace                     string
	Name                         string
	Labels                       map[string]string
	Annotations                  map[string]string
	WorkerSelector               map[string]string
	SandboxClass                 string
	AutomountServiceAccountToken bool
	EnableServiceLinks           bool
	Containers                   []BrowserActorContainer
	EphemeralVolumes             []BrowserEphemeralVolume
	Resources                    substrate.ActorResourceRequirements
	SnapshotConfig               substrate.SnapshotConfig
	IngressAllowedSPIFFEIDs      []string
	IngressPort                  int32
	// BrokerTLS is the read-only projected TLS volume mounted only into the cdp-broker container.
	BrokerTLS *BrowserProjectedTLSVolume
}

// BrowserProjectedTLSVolume models the broker's read-only projected TLS volume: a PodCertificate
// serving key/chain and a ClusterTrustBundle for owning-session client certificates.
type BrowserProjectedTLSVolume struct {
	Name            string
	MountPath       string
	SignerName      string
	KeyType         string
	KeyPath         string
	CertChainPath   string
	TrustSignerName string
	TrustBundlePath string
	DefaultMode     int32
}

// BrowserActor models the compiled Agent Substrate Actor instance for a browser session.
type BrowserActor struct {
	Atespace                string
	Name                    string
	TemplateName            string
	SessionID               string
	UserDataDir             string
	Labels                  map[string]string
	Annotations             map[string]string
	SandboxClass            string
	WorkerPoolName          string
	WorkerNamespace         string
	IngressAllowedSPIFFEIDs []string
	BrokerEndpoint          string
}

// SessionSpec captures the isolated per-session identity, user-data-dir, and broker policy inputs.
type SessionSpec struct {
	SessionID        string
	BrowserContextID string
	UserDataDir      string
	OwningWorkload   string
	OwningNamespace  string
	OwningSPIFFEID   string
	BrokerHost       string
	BrokerEndpoint   string
	AllowedOrigins   []string
	AllowedHosts     []string
	// CapabilitySHA256 is the hex SHA-256 of the broker capability (never the capability itself).
	CapabilitySHA256 string
}

// CompiledBrowser bundles all validated production resources for a workload's Browser Sandbox.
// When Enabled is false (tools.browser=false), all resource fields are nil and nothing is launched.
type CompiledBrowser struct {
	Enabled  bool
	Topology Topology
	Ref      backend.WorkloadRef
	Session  SessionSpec

	// Preferred Agent Substrate Actor topology resources (non-nil iff Enabled && Topology==TopologySubstrateActor).
	Atespace            *substrate.Atespace
	WorkerPool          *substrate.WorkerPool
	ActorTemplate       *BrowserActorTemplate
	Actor               *BrowserActor
	WorkerNetworkPolicy *networkingv1.NetworkPolicy

	// Alternative RuntimeClass:gvisor Pod topology resources (non-nil iff Enabled && Topology==TopologyRuntimeClassPod).
	Pod            *corev1.Pod
	ServiceAccount *corev1.ServiceAccount

	// Shared service, egress policy, and ingress/egress NetworkPolicy (non-nil iff Enabled).
	Service              *corev1.Service
	BrowserNetworkPolicy *networkingv1.NetworkPolicy
	EgressPolicy         *BrowserEgressPolicy

	SpecSHA256       string
	LiveC08ProofNote string

	// capability is the ADR-015 bearer capability for the broker pod. Unexported and behind a
	// pointer so it is never serialized, hashed into SpecSHA256, or printed by fmt (%v / %+v show
	// only the pointer address).
	capability *brokerCapability
}

type brokerCapability struct{ value string }

// Capability returns the broker capability generated for this compiled spec. It is a secret.
func (c *CompiledBrowser) Capability() string {
	if c == nil || c.capability == nil {
		return ""
	}
	return c.capability.value
}

// BrowserStatus summarizes the observed state of a workload's production browser sandbox.
type BrowserStatus struct {
	Ref                backend.WorkloadRef
	Enabled            bool
	Ready              bool
	Topology           Topology
	SandboxVerified    bool
	BrokerEndpoint     string
	SessionID          string
	ObservedGeneration int64
	LiveC08ProofStatus string
	Message            string
	Warnings           []string
}

// BrowserClient applies, inspects, and deletes compiled browser sandbox resources.
type BrowserClient interface {
	ApplyBrowser(ctx context.Context, spec *CompiledBrowser) (BrowserStatus, error)
	DeleteBrowser(ctx context.Context, ref backend.WorkloadRef) error
	GetBrowserStatus(ctx context.Context, ref backend.WorkloadRef) (BrowserStatus, error)
	// BrowserCDPURL returns the secret ADR-015 capability cdpUrl of the running broker.
	BrowserCDPURL(ctx context.Context, ref backend.WorkloadRef) (string, error)
}

// ClientCall records an operation executed against FakeBrowserClient.
type ClientCall struct {
	Operation string
	Key       string
	Topology  Topology
}

// FakeBrowserClient is a thread-safe in-memory BrowserClient enforcing NT-10 audit invariants.
type FakeBrowserClient struct {
	mu        sync.RWMutex
	specs     map[string]*CompiledBrowser
	caps      map[string]string
	status    map[string]BrowserStatus
	calls     []ClientCall
	ApplyErr  error
	DeleteErr error
	StatusErr error
}

var _ BrowserClient = (*FakeBrowserClient)(nil)

// NewFakeBrowserClient creates an initialized in-memory FakeBrowserClient.
func NewFakeBrowserClient() *FakeBrowserClient {
	return &FakeBrowserClient{
		specs:  make(map[string]*CompiledBrowser),
		caps:   make(map[string]string),
		status: make(map[string]BrowserStatus),
	}
}

// ApplyBrowser audits and stores spec in memory.
func (f *FakeBrowserClient) ApplyBrowser(ctx context.Context, spec *CompiledBrowser) (BrowserStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return BrowserStatus{}, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.ApplyErr != nil {
		return BrowserStatus{}, f.ApplyErr
	}
	if spec == nil || !spec.Enabled {
		return BrowserStatus{}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"cannot apply disabled or nil browser spec",
			"skip ApplyBrowser when tools.browser=false",
			intent.ErrValidation,
		)
	}
	if err := AuditCompiledBrowser(spec); err != nil {
		return BrowserStatus{}, err
	}

	key := spec.Ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "ApplyBrowser", Key: key, Topology: spec.Topology})
	f.specs[key] = spec
	if c := spec.Capability(); c != "" {
		f.caps[key] = c
	}
	st := BrowserStatus{
		Ref:                spec.Ref,
		Enabled:            true,
		Ready:              true,
		Topology:           spec.Topology,
		SandboxVerified:    true,
		BrokerEndpoint:     spec.Session.BrokerEndpoint,
		SessionID:          spec.Session.SessionID,
		ObservedGeneration: spec.Ref.Generation,
		LiveC08ProofStatus: LiveC08ProofStatusDeferred,
		Message:            fmt.Sprintf("isolated brokered browser sandbox active (%s, broker %s)", spec.Topology, spec.Session.BrokerEndpoint),
		Warnings:           []string{spec.LiveC08ProofNote},
	}
	f.status[key] = st
	return st, nil
}

// DeleteBrowser removes a stored browser sandbox idempotently.
func (f *FakeBrowserClient) DeleteBrowser(ctx context.Context, ref backend.WorkloadRef) error {
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.DeleteErr != nil {
		return f.DeleteErr
	}
	key := ref.Key()
	f.calls = append(f.calls, ClientCall{Operation: "DeleteBrowser", Key: key})
	delete(f.specs, key)
	delete(f.status, key)
	delete(f.caps, key)
	return nil
}

// GetBrowserStatus returns the stored browser status or ErrNotFound.
func (f *FakeBrowserClient) GetBrowserStatus(ctx context.Context, ref backend.WorkloadRef) (BrowserStatus, error) {
	if ctx != nil && ctx.Err() != nil {
		return BrowserStatus{}, ctx.Err()
	}
	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.StatusErr != nil {
		return BrowserStatus{}, f.StatusErr
	}
	key := ref.Key()
	st, ok := f.status[key]
	if !ok {
		return BrowserStatus{Ref: ref, Enabled: false, Ready: false}, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			fmt.Sprintf("browser sandbox for %q not found", key),
			"reconcile workload with tools.browser=true",
			nil,
		)
	}
	return st, nil
}

// BrowserCDPURL returns the capability cdpUrl recorded at ApplyBrowser.
func (f *FakeBrowserClient) BrowserCDPURL(ctx context.Context, ref backend.WorkloadRef) (string, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	spec, ok := f.specs[ref.Key()]
	c := f.caps[ref.Key()]
	if !ok || c == "" {
		return "", backend.NewError(intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodeNotFound,
			"browser broker capability is not known for this workload", "reconcile the workload", nil)
	}
	return BuildCDPURL(BrokerCDPURLScheme, spec.Session.BrokerHost, c)
}

// Calls returns a copy of recorded operations.
func (f *FakeBrowserClient) Calls() []ClientCall {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return slices.Clone(f.calls)
}

// StoredSpec returns the last applied CompiledBrowser for key.
func (f *FakeBrowserClient) StoredSpec(key string) (*CompiledBrowser, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	s, ok := f.specs[key]
	return s, ok
}

// ActiveCount returns the number of active browser sandboxes currently stored.
func (f *FakeBrowserClient) ActiveCount() int {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return len(f.specs)
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	return maps.Clone(m)
}
