package network

import (
	"time"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
)

// Exact pinned Agent Substrate v1.0.1 and CNI network enforcement constants
// sourced from W4-P01 (bootstrap), W4-P02 (substrate), ADR-008, ADR-013, and C-06/C-09.
const (
	// AgentSubstrateVersion is the approved Agent Substrate release.
	AgentSubstrateVersion = bootstrap.AgentSubstrateVersion

	// AgentSubstrateCommit is the git commit for the approved Agent Substrate release.
	AgentSubstrateCommit = bootstrap.AgentSubstrateCommit

	// SubstrateNamespace is the Agent Substrate control-plane namespace.
	SubstrateNamespace = bootstrap.SubstrateNamespace

	// DefaultWorkerNamespacePrefix prefixes dedicated per-tenant WorkerPool namespaces (C-06).
	DefaultWorkerNamespacePrefix = substrate.DefaultWorkerNamespacePrefix

	// DNSLookupFamilyV4Only is the mandatory atenet-egress egress_dns_cache lookup
	// family on IPv4-only clusters (prevents 503 UF on dual-stack domains, ADR-008 / W0-P11).
	DNSLookupFamilyV4Only = bootstrap.DNSLookupFamilyV4Only

	// DNSLookupFamilyDualStack enables dual-stack DNS resolution ONLY when IPv6
	// egress has been verified by cluster preflight.
	DNSLookupFamilyDualStack = bootstrap.DNSLookupFamilyDualStack

	// DefaultPolicyCacheTTL is Agent Substrate atenet-egress's DefaultPolicyCacheTTL
	// observed in W0-P10 / W0-P11 (10 seconds). Policy convergence after additions
	// or revocations must account for this cache window (C-09).
	DefaultPolicyCacheTTL = 10 * time.Second

	// DefaultAtunnelDNSCacheTTL is Agent Substrate atunnel's DNS relay cache TTL (~5s).
	DefaultAtunnelDNSCacheTTL = 5 * time.Second

	// DefaultDNSNamespace and selector identify cluster CoreDNS/kube-dns pods.
	DefaultDNSNamespace   = "kube-system"
	DefaultDNSPodLabelKey = "k8s-app"
	DefaultDNSPodLabelVal = "kube-dns"
	DefaultDNSPort        = int32(53)

	// DefaultAtenetEgressPodLabelKey/Val select atenet-egress pods in ate-system
	// (aligned with bootstrap/planner.go).
	DefaultAtenetEgressPodLabelKey = "app"
	DefaultAtenetEgressPodLabelVal = "atenet-egress"
	DefaultAtenetEgressPort        = int32(8443)

	// DefaultAteAPIServerPodLabelKey/Val and port identify ate-api-server in ate-system.
	DefaultAteAPIServerPodLabelKey = "app"
	DefaultAteAPIServerPodLabelVal = "ate-api-server"
	DefaultAteAPIServerPort        = int32(8443)

	// DefaultModelGatewayNamespace and pod selector identify the isolated
	// Agentgateway v1.7.0 deployment (aligned with internal/backend/kubernetes/model).
	DefaultModelGatewayNamespace   = "kubeclaw-model-gateway"
	DefaultModelGatewayPodLabelKey = "app.kubernetes.io/name"
	DefaultModelGatewayPodLabelVal = "kubeclaw-model-gateway"
	DefaultModelGatewayPort        = int32(8080)

	// DefaultKubeAPIServerServiceIP is the canonical default cluster-internal Kubernetes
	// API server Service IPv4 address (excluded from atenet-egress IPBlock egress).
	DefaultKubeAPIServerServiceCIDR = "10.96.0.1/32"

	// DefaultHTTPSPort and DefaultHTTPPort are the portable protocol port defaults.
	DefaultHTTPSPort int32 = 443
	DefaultHTTPPort  int32 = 80

	// Protocol constants for portable KubeClaw egress intent.
	ProtocolHTTPS = "https"
	ProtocolHTTP  = "http"
	ProtocolTLS   = "tls"

	// DefaultActionDeny is the sole permitted default egress posture.
	DefaultActionDeny = "deny"

	// NonSubstratePodComponentLabelValue tags non-Substrate workload pods targeted
	// by the C-06(c) default-deny NetworkPolicy.
	NonSubstratePodComponentLabelKey = "kubeclaw.ai/workload-role"
	NonSubstratePodComponentLabelVal = "non-substrate"

	// AnnotationPolicyDigest records the deterministic SHA-256 digest of compiled rules.
	AnnotationPolicyDigest = "kubeclaw.ai/policy-digest"

	// AnnotationDNSLookupFamily records the active atenet-egress DNS lookup family.
	AnnotationDNSLookupFamily = "kubeclaw.ai/dns-lookup-family"

	// CredentialProviderURIScheme is Agent Substrate's k8s-credential-provider URI prefix.
	CredentialProviderURIScheme = "ate-secret://k8s.io/default/"
)

// PrivateIPv4CIDRs enumerates all RFC 1918, link-local/metadata, CGNAT, loopback,
// unspecified, IETF protocol assignments, benchmarking, multicast, and reserved
// (incl. limited broadcast) IPv4 CIDRs that atenet-egress CNI NetworkPolicy MUST
// deny (C-06 / NT-04).
var PrivateIPv4CIDRs = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
}

// PrivateIPv6CIDRs enumerates all ULA, link-local, loopback, unspecified, and
// IPv4-mapped IPv6 CIDRs that atenet-egress CNI NetworkPolicy MUST deny when
// dual-stack IPv6 egress is enabled (C-06 / NT-04).
// NAT64 (64:ff9b::/96, 64:ff9b:1::/48) and 6to4 (2002::/16) are denied because
// they embed arbitrary (including private) IPv4 destinations.
// Teredo (2001::/32) and IPv4-compatible (::/96) addresses are denied for the same reason.
var PrivateIPv6CIDRs = []string{
	"::/96",
	"::/128",
	"::1/128",
	"::ffff:0:0/96",
	"64:ff9b::/96",
	"64:ff9b:1::/48",
	"2001::/32",
	"2002::/16",
	"fc00::/7",
	"fe80::/10",
}
