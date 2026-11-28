package network

import (
	"context"
	"maps"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
)

// EgressPolicy models Agent Substrate v1.0.1 ateapi/v1 EgressPolicy.
// Strictly internal to the Kubernetes network adapter (never exposed in public APIs).
type EgressPolicy struct {
	Rules []EgressRule `json:"rules" yaml:"rules"`
}

// Clone returns a deep copy of EgressPolicy.
func (p EgressPolicy) Clone() EgressPolicy {
	out := EgressPolicy{}
	if len(p.Rules) > 0 {
		out.Rules = make([]EgressRule, len(p.Rules))
		for i, r := range p.Rules {
			out.Rules[i] = r.Clone()
		}
	}
	return out
}

// EgressRule models one ateapi/v1 EgressRule union element. Exactly one field
// (HTTP, HTTPS, or TLSPassthrough) must be set.
type EgressRule struct {
	HTTP           *HTTPRule           `json:"http,omitempty" yaml:"http,omitempty"`
	HTTPS          *HTTPSRule          `json:"https,omitempty" yaml:"https,omitempty"`
	TLSPassthrough *TLSPassthroughRule `json:"tlsPassthrough,omitempty" yaml:"tlsPassthrough,omitempty"`
}

// Clone returns a deep copy of EgressRule.
func (r EgressRule) Clone() EgressRule {
	out := EgressRule{}
	if r.HTTP != nil {
		c := r.HTTP.Clone()
		out.HTTP = &c
	}
	if r.HTTPS != nil {
		c := r.HTTPS.Clone()
		out.HTTPS = &c
	}
	if r.TLSPassthrough != nil {
		c := r.TLSPassthrough.Clone()
		out.TLSPassthrough = &c
	}
	return out
}

// HTTPRule models ateapi/v1 HttpRule (cleartext HTTP with L7 authority/header inspection).
type HTTPRule struct {
	Hostnames []string         `json:"hostnames" yaml:"hostnames"`
	Ports     *Ports           `json:"ports" yaml:"ports"`
	Effects   *HTTPRuleEffects `json:"effects,omitempty" yaml:"effects,omitempty"`
}

// Clone returns a deep copy of HTTPRule.
func (r HTTPRule) Clone() HTTPRule {
	out := HTTPRule{
		Hostnames: slices.Clone(r.Hostnames),
	}
	if r.Ports != nil {
		p := r.Ports.Clone()
		out.Ports = &p
	}
	if r.Effects != nil {
		e := r.Effects.Clone()
		out.Effects = &e
	}
	return out
}

// HTTPSRule models ateapi/v1 HttpsRule (TLS MITM with inner-Host verification & optional replaceHeaders).
type HTTPSRule struct {
	Hostnames []string         `json:"hostnames" yaml:"hostnames"`
	Ports     *Ports           `json:"ports" yaml:"ports"`
	Effects   *HTTPRuleEffects `json:"effects,omitempty" yaml:"effects,omitempty"`
}

// Clone returns a deep copy of HTTPSRule.
func (r HTTPSRule) Clone() HTTPSRule {
	out := HTTPSRule{
		Hostnames: slices.Clone(r.Hostnames),
	}
	if r.Ports != nil {
		p := r.Ports.Clone()
		out.Ports = &p
	}
	if r.Effects != nil {
		e := r.Effects.Clone()
		out.Effects = &e
	}
	return out
}

// TLSPassthroughRule models ateapi/v1 TlsPassthroughRule (opaque SNI passthrough; no L7/credential effects).
type TLSPassthroughRule struct {
	Hostnames []string `json:"hostnames" yaml:"hostnames"`
	Ports     *Ports   `json:"ports" yaml:"ports"`
}

// Clone returns a deep copy of TLSPassthroughRule.
func (r TLSPassthroughRule) Clone() TLSPassthroughRule {
	out := TLSPassthroughRule{
		Hostnames: slices.Clone(r.Hostnames),
	}
	if r.Ports != nil {
		p := r.Ports.Clone()
		out.Ports = &p
	}
	return out
}

// Ports models ateapi/v1 Ports (explicit TCP port allowlist).
type Ports struct {
	Numbers []int32 `json:"numbers" yaml:"numbers"`
}

// Clone returns a deep copy of Ports.
func (p Ports) Clone() Ports {
	return Ports{
		Numbers: slices.Clone(p.Numbers),
	}
}

// HTTPRuleEffects models ateapi/v1 HttpRuleEffects (header-only credential replacement).
type HTTPRuleEffects struct {
	ReplaceHeaders []ReplaceHeader `json:"replaceHeaders,omitempty" yaml:"replaceHeaders,omitempty"`
}

// Clone returns a deep copy of HTTPRuleEffects.
func (e HTTPRuleEffects) Clone() HTTPRuleEffects {
	return HTTPRuleEffects{
		ReplaceHeaders: slices.Clone(e.ReplaceHeaders),
	}
}

// ReplaceHeader models ateapi/v1 CredentialHeader for k8s-credential-provider mediation.
type ReplaceHeader struct {
	Header        string `json:"header" yaml:"header"`
	Prefix        string `json:"prefix,omitempty" yaml:"prefix,omitempty"`
	CredentialURI string `json:"credentialUri" yaml:"credentialUri"`
}

// CompiledPolicy bundles the validated ateapi/v1 EgressPolicy and normalized
// routing/port metadata compiled from an OpenClawIntent.
type CompiledPolicy struct {
	Ref              backend.WorkloadRef
	Atespace         string
	PolicyName       string
	WorkerNamespace  string
	TenantID         string
	WorkloadLabel    string
	EgressPolicy     EgressPolicy
	UserRuleCount    int
	ExternalTCPPorts []int32
	GatewayMediated  bool
	DNSLookupFamily  string
	Digest           string
	Warnings         []string
}

// Clone returns a deep copy of CompiledPolicy.
func (c CompiledPolicy) Clone() CompiledPolicy {
	out := c
	out.EgressPolicy = c.EgressPolicy.Clone()
	out.ExternalTCPPorts = slices.Clone(c.ExternalTCPPorts)
	out.Warnings = slices.Clone(c.Warnings)
	return out
}

// CNIManifestBundle bundles the mandatory C-06 Kubernetes networking.k8s.io/v1
// NetworkPolicy resources emitted alongside the Agent Substrate EgressPolicy.
type CNIManifestBundle struct {
	// WorkerPoolEgress locks down privileged ateworker-gvisor pods strictly to
	// kube-system DNS (:53) and minimal ate-system Substrate endpoints/ports (C-06a / NT-02).
	WorkerPoolEgress *networkingv1.NetworkPolicy

	// AtenetEgress restricts atenet-egress outbound connections to DNS, explicit
	// Model Gateway podSelector, and public internet (excluding private/metadata/CGNAT/IPv6-ULA
	// and K8s apiserver IPs) on explicit allowed ports (C-06b / NT-04).
	AtenetEgress *networkingv1.NetworkPolicy

	// NonSubstrateDefaultDeny enforces default-deny Ingress + Egress for
	// non-Substrate pods scoped to the workload (C-06c).
	NonSubstrateDefaultDeny *networkingv1.NetworkPolicy

	// AtenetEgressDNSConfigYAML holds the rendered atenet-egress egress_dns_cache
	// ConfigMap YAML with dns_lookup_family: V4_ONLY (or ALL when dual-stack IPv6 verified).
	AtenetEgressDNSConfigYAML string
}

// Clone returns a deep copy of CNIManifestBundle.
func (b *CNIManifestBundle) Clone() *CNIManifestBundle {
	if b == nil {
		return nil
	}
	out := &CNIManifestBundle{
		AtenetEgressDNSConfigYAML: b.AtenetEgressDNSConfigYAML,
	}
	if b.WorkerPoolEgress != nil {
		out.WorkerPoolEgress = b.WorkerPoolEgress.DeepCopy()
	}
	if b.AtenetEgress != nil {
		out.AtenetEgress = b.AtenetEgress.DeepCopy()
	}
	if b.NonSubstrateDefaultDeny != nil {
		out.NonSubstrateDefaultDeny = b.NonSubstrateDefaultDeny.DeepCopy()
	}
	return out
}

// AllPolicies returns all non-nil NetworkPolicy resources in deterministic apply order.
func (b *CNIManifestBundle) AllPolicies() []*networkingv1.NetworkPolicy {
	if b == nil {
		return nil
	}
	var out []*networkingv1.NetworkPolicy
	if b.WorkerPoolEgress != nil {
		out = append(out, b.WorkerPoolEgress)
	}
	if b.AtenetEgress != nil {
		out = append(out, b.AtenetEgress)
	}
	if b.NonSubstrateDefaultDeny != nil {
		out = append(out, b.NonSubstrateDefaultDeny)
	}
	return out
}

// SubstrateEndpoint configures a minimal ate-system endpoint/port allowed for
// WorkerPool pod egress (C-06a).
type SubstrateEndpoint struct {
	Name      string
	PodLabels map[string]string
	Port      int32
	Protocol  corev1.Protocol
}

// Clone returns a deep copy of SubstrateEndpoint.
func (e SubstrateEndpoint) Clone() SubstrateEndpoint {
	out := e
	out.PodLabels = maps.Clone(e.PodLabels)
	return out
}

// Config configures the production Kubernetes NetworkPolicyBackend.
type Config struct {
	// EgressClient reconciles ateapi/v1 EgressPolicy resources against Agent Substrate.
	// Required: New fails closed when nil unless UnsafeAllowInMemoryClients is set.
	EgressClient EgressPolicyClient

	// CNIApplier persists C-06 Kubernetes networking.k8s.io/v1 NetworkPolicy resources.
	// Required: New fails closed when nil unless UnsafeAllowInMemoryClients is set.
	CNIApplier NetworkPolicyApplier

	// UnsafeAllowInMemoryClients explicitly opts into in-memory FakeEgressPolicyClient /
	// MemoryNetworkPolicyApplier defaults when EgressClient / CNIApplier are nil.
	// TESTS AND CONFORMANCE ONLY: in-memory clients never reach the cluster, so
	// "verified" status would be meaningless in production.
	UnsafeAllowInMemoryClients bool

	// CredentialContributions is the single-writer hand-off from the credential backend.
	// The network backend is the only writer of the per-workload EgressPolicy; mediated
	// credential URIs come exclusively from the contribution published for the same
	// intent generation (see contribution.go). Required whenever the intent declares
	// mediated credentials, unless UnsafeAllowInMemoryClients is set (tests only).
	CredentialContributions *ContributionRegistry

	// UnsafeSkipCredentialContributions lets the network backend emit intent-derived
	// credential URIs without a contribution. TESTS ONLY.
	UnsafeSkipCredentialContributions bool

	// UnsafeSkipDNSLookupFamilyProbe disables the mandatory ClusterProbe-based
	// atenet-egress dns_lookup_family verification. TESTS ONLY: without it,
	// ApplyPolicy and VerifyEnforcement fail closed when ClusterProbe is nil.
	UnsafeSkipDNSLookupFamilyProbe bool

	// CNIProbe executes a live negative CNI NetworkPolicy enforcement probe (NT-01 / C-06).
	// CNIEnforced is NEVER assumed; if both CNIProbe and ClusterProbe are nil, CNIEnforced
	// is false and ApplyPolicy/VerifyEnforcement fail closed.
	CNIProbe bootstrap.CNIEnforcerProbe

	// ClusterProbe optionally supplies full cluster probes (CNI enforcement, node dual-stack
	// IPv6 verification, and atenet-egress dns_lookup_family validation).
	ClusterProbe bootstrap.ClusterProbe

	// SubstrateNamespace is the Agent Substrate control-plane namespace (defaults to "ate-system").
	SubstrateNamespace string

	// WorkerNamespacePrefix prefixes dedicated per-tenant WorkerPool namespaces
	// (defaults to "kubeclaw-workers", matching internal/backend/kubernetes/substrate).
	WorkerNamespacePrefix string

	// ModelGatewayNamespace is the isolated Model Gateway namespace (defaults to "kubeclaw-model-gateway").
	ModelGatewayNamespace string

	// ModelGatewayPodLabels selects Model Gateway pods for atenet-egress CNI NetworkPolicy (C-06b).
	// Defaults to {"app.kubernetes.io/name": "kubeclaw-model-gateway"}.
	ModelGatewayPodLabels map[string]string

	// ModelGatewayPort is the Model Gateway ClusterIP port (defaults to 8080).
	ModelGatewayPort int32

	// ModelGatewayServiceHost optionally configures the internal cluster DNS hostname
	// of the Model Gateway (e.g. "kc-gw-ns-name.kubeclaw-model-gateway.svc.cluster.local")
	// to emit an internal HTTP EgressPolicy route when gateway mediation is active.
	ModelGatewayServiceHost string

	// AtenetEgressPodLabels selects atenet-egress pods in SubstrateNamespace.
	// Defaults to {"app": "atenet-egress"}.
	AtenetEgressPodLabels map[string]string

	// DNSNamespace and DNSPodLabels select cluster DNS pods (defaults to kube-system / k8s-app=kube-dns).
	DNSNamespace string
	DNSPodLabels map[string]string

	// WorkerSubstrateEndpoints overrides the minimal ate-system endpoints/ports reachable
	// from WorkerPool pods (defaults to atenet-egress:8443 and ate-api-server:8443).
	WorkerSubstrateEndpoints []SubstrateEndpoint

	// APIServerCIDRs lists Kubernetes API server IP/CIDR addresses (e.g. "10.96.0.1/32" or
	// managed cluster control-plane endpoint IPs like "34.120.1.10/32") that MUST be denied
	// by atenet-egress CNI NetworkPolicy IPBlock exceptions (C-06b / NT-04).
	APIServerCIDRs []string

	// ClusterCIDRs optionally lists pod/service CIDRs that are not covered by the
	// built-in private ranges (e.g. non-RFC 1918 IPv4 pod CIDRs, IPv6 GUA pod ranges).
	// They are denied by the atenet-egress public ipBlock exceptions like APIServerCIDRs.
	ClusterCIDRs []string

	// DualStackIPv6Verified enables dns_lookup_family: ALL and IPv6 public internet IPBlock
	// egress ONLY when dual-stack IPv6 egress has been verified. Defaults to false (V4_ONLY).
	DualStackIPv6Verified bool

	// PolicyCacheTTL configures the Agent Substrate atenet-egress policy cache TTL
	// (defaults to DefaultPolicyCacheTTL = 10s, C-09).
	PolicyCacheTTL time.Duration

	// DefaultPropagationTimeout configures the default wait budget when
	// ApplyOptions.PropagationTimeout is 0. Defaults to PolicyCacheTTL (10s).
	// Set to a negative value to disable waiting on ApplyPolicy (report Converged=false until TTL elapses).
	DefaultPropagationTimeout time.Duration

	// Now overrides time.Now for deterministic TTL and convergence testing.
	Now func() time.Time

	// Wait blocks for duration d (or until ctx is canceled) during policy propagation
	// convergence. Defaults to a real time.NewTimer wait; tests can inject a virtual
	// clock waiter to exercise the full 10s TTL without real wall-clock delay.
	Wait func(ctx context.Context, d time.Duration) error
}
