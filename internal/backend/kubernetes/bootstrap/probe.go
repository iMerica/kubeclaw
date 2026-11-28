package bootstrap

import (
	"context"

	corev1 "k8s.io/api/core/v1"
)

// CertificateAPIsStatus captures cluster support for Kubernetes
// certificates.k8s.io/v1beta1 APIs and Agent Substrate trust bundles.
type CertificateAPIsStatus struct {
	HasPodCertificateRequest        bool
	HasClusterTrustBundle           bool
	HasClusterTrustBundleProjection bool
	TrustBundles                    []string
	// APIGroupVersion is the certificates group version used for discovery
	// and listing: certificates.k8s.io/v1 when served, else v1beta1 (F10).
	APIGroupVersion string
}

// SubstrateControlPlaneStatus captures the live readiness of Agent Substrate
// control-plane components and gVisor SandboxConfig/WorkerPool resolution.
type SubstrateControlPlaneStatus struct {
	AteAPIServerReady              bool
	AteControllerReady             bool
	AteletDaemonSetReady           bool
	AtenetEgressReady              bool
	AtenetEgressDNSLookupFamily    string
	GVisorSandboxConfigPresent     bool
	GVisorSandboxConfigName        string
	WorkerPoolSandboxClassResolved bool
	// NoWorkerPools is true when the probe listed zero WorkerPools. A fresh cluster has
	// none until the runtime creates the first one; the runtime backend then verifies
	// the created pool resolves gvisor before any Actor is created (fail closed).
	NoWorkerPools bool
}

// NodeSysctlStatus captures node-level sysctl and IPv6 dual-stack verification.
type NodeSysctlStatus struct {
	NodesChecked          int
	AllProxyARPEnabled    bool
	FailingNodes          []string
	DualStackIPv6Verified bool
}

// CNIProbeResult captures the outcome of an active negative CNI NetworkPolicy
// enforcement test (NT-01 / C-06). API presence alone is never sufficient.
type CNIProbeResult struct {
	NetworkPolicyAPIPresent  bool
	ActiveProbeExecuted      bool
	DefaultDenyBlockedEgress bool
	CNIName                  string
	Details                  string
}

// ClusterProbe defines pluggable discovery and live-verification probes used by
// PreflightChecker and BootstrapPlanner.
type ClusterProbe interface {
	CheckCertificateAPIs(ctx context.Context) (CertificateAPIsStatus, error)
	CheckSubstrateControlPlane(ctx context.Context) (SubstrateControlPlaneStatus, error)
	CheckNodeSysctl(ctx context.Context) (NodeSysctlStatus, error)
	CheckCNIEnforcement(ctx context.Context) (CNIProbeResult, error)
}

// CNIEnforcerProbe executes an active negative NetworkPolicy probe to prove
// that the cluster CNI enforces default-deny egress (never inferred from API presence).
type CNIEnforcerProbe interface {
	ProbeDefaultDenyEgress(ctx context.Context) (CNIProbeResult, error)
}

// NodeSysctlInspector inspects cluster nodes for required sysctl settings
// (net.ipv4.conf.all.proxy_arp=1) and optional dual-stack IPv6 readiness.
type NodeSysctlInspector interface {
	InspectNodes(ctx context.Context, nodes []corev1.Node) (NodeSysctlStatus, error)
}
