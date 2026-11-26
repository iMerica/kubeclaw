package network

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

var (
	forbiddenIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
	}

	forbiddenIPv6Prefixes = []netip.Prefix{
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
		// IPv4-mapped IPv6 equivalents of all private/CGNAT/loopback/link-local/unspecified ranges.
		netip.MustParsePrefix("::ffff:0.0.0.0/104"),
		netip.MustParsePrefix("::ffff:10.0.0.0/104"),
		netip.MustParsePrefix("::ffff:100.64.0.0/106"),
		netip.MustParsePrefix("::ffff:127.0.0.0/104"),
		netip.MustParsePrefix("::ffff:169.254.0.0/112"),
		netip.MustParsePrefix("::ffff:172.16.0.0/108"),
		netip.MustParsePrefix("::ffff:192.168.0.0/112"),
	}
)

// DNSLookupFamily returns V4_ONLY on IPv4-only clusters (default, preventing
// Envoy 503 UF on dual-stack domains, ADR-008 / W0-P11) and ALL only when
// dualStackIPv6Verified is true.
func DNSLookupFamily(dualStackIPv6Verified bool) string {
	if dualStackIPv6Verified {
		return DNSLookupFamilyDualStack
	}
	return DNSLookupFamilyV4Only
}

// RenderAtenetEgressDNSConfig renders the atenet-egress egress_dns_cache ConfigMap
// YAML using bootstrap.RenderAtenetEgressConfigMap (V4_ONLY by default).
func RenderAtenetEgressDNSConfig(namespace string, dualStackIPv6Verified bool) string {
	return bootstrap.RenderAtenetEgressConfigMap(namespace, dualStackIPv6Verified)
}

// WorkerPoolNetworkPolicyName returns the deterministic C-06(a) NetworkPolicy name.
func WorkerPoolNetworkPolicyName(ref backend.WorkloadRef) string {
	return joinDNSLabelSuffix("kc-wp-egress-"+sanitizeDNSLabelOrDefault(ref.Name, "openclaw"), shortHash(ref.Namespace+"\x00"+ref.Name), 63)
}

// AtenetEgressNetworkPolicyName returns the deterministic C-06(b) NetworkPolicy name.
func AtenetEgressNetworkPolicyName(ref backend.WorkloadRef) string {
	return joinDNSLabelSuffix("kc-atenet-egress-"+sanitizeDNSLabelOrDefault(ref.Name, "openclaw"), shortHash(ref.Namespace+"\x00"+ref.Name), 63)
}

// NonSubstrateDefaultDenyPolicyName returns the deterministic C-06(c) NetworkPolicy name.
func NonSubstrateDefaultDenyPolicyName(ref backend.WorkloadRef) string {
	return joinDNSLabelSuffix("kc-default-deny-"+sanitizeDNSLabelOrDefault(ref.Name, "openclaw"), shortHash(ref.Namespace+"\x00"+ref.Name), 63)
}

// BuildCNIBundle builds and statically validates all mandatory C-06 Kubernetes
// networking.k8s.io/v1 NetworkPolicy manifests for compiled:
//   - (a) WorkerPool pods egress lockdown (NT-02),
//   - (b) atenet-egress egress lockdown defeating DNS-rebinding SSRF (NT-04),
//   - (c) default-deny Ingress+Egress for non-Substrate pods.
func BuildCNIBundle(
	desired *intent.OpenClawIntent,
	compiled *CompiledPolicy,
	cfg Config,
	opts backend.ApplyOptions,
) (*CNIManifestBundle, error) {
	if compiled == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"compiled policy must not be nil",
			"compile EgressPolicy before building CNI NetworkPolicies",
			intent.ErrValidation,
		)
	}

	subNS := strings.TrimSpace(cfg.SubstrateNamespace)
	if subNS == "" {
		subNS = SubstrateNamespace
	}
	baseLabels := buildNetworkLabels(compiled, opts.OwnershipLabels)
	annotations := map[string]string{
		ownership.AnnotationGeneration: strconv.FormatInt(compiled.Ref.Generation, 10),
		AnnotationPolicyDigest:         compiled.Digest,
		AnnotationDNSLookupFamily:      compiled.DNSLookupFamily,
	}

	wpNP, err := BuildWorkerPoolEgressNetworkPolicy(compiled, cfg, baseLabels, annotations)
	if err != nil {
		return nil, err
	}
	egressNP, err := BuildAtenetEgressNetworkPolicy(compiled, cfg, baseLabels, annotations)
	if err != nil {
		return nil, err
	}
	defaultDenyNP, err := BuildNonSubstrateDefaultDenyNetworkPolicy(desired, compiled, baseLabels, annotations)
	if err != nil {
		return nil, err
	}

	bundle := &CNIManifestBundle{
		WorkerPoolEgress:          wpNP,
		AtenetEgress:              egressNP,
		NonSubstrateDefaultDeny:   defaultDenyNP,
		AtenetEgressDNSConfigYAML: RenderAtenetEgressDNSConfig(subNS, cfg.DualStackIPv6Verified),
	}

	if err := ValidateCNIBundle(bundle, cfg); err != nil {
		return nil, err
	}
	return bundle, nil
}

// BuildWorkerPoolEgressNetworkPolicy constructs the C-06(a) / NT-02 WorkerPool
// egress lockdown NetworkPolicy restricting per-tenant ateworker-gvisor pods
// strictly to kube-system DNS (:53) and minimal ate-system endpoints/ports.
func BuildWorkerPoolEgressNetworkPolicy(
	compiled *CompiledPolicy,
	cfg Config,
	baseLabels map[string]string,
	annotations map[string]string,
) (*networkingv1.NetworkPolicy, error) {
	subNS := strings.TrimSpace(cfg.SubstrateNamespace)
	if subNS == "" {
		subNS = SubstrateNamespace
	}
	dnsNS, dnsLabels := resolveDNSSelector(cfg)
	endpoints := resolveWorkerSubstrateEndpoints(cfg)

	udp := corev1.ProtocolUDP
	tcp := corev1.ProtocolTCP
	dnsPort := intstr.FromInt32(DefaultDNSPort)

	egressRules := []networkingv1.NetworkPolicyEgressRule{
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": dnsNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(dnsLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &udp, Port: &dnsPort},
				{Protocol: &tcp, Port: &dnsPort},
			},
		},
	}

	for _, ep := range endpoints {
		proto := ep.Protocol
		if proto == "" {
			proto = corev1.ProtocolTCP
		}
		p := intstr.FromInt32(ep.Port)
		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": subNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(ep.PodLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &proto, Port: &p},
			},
		})
	}

	np := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        WorkerPoolNetworkPolicyName(compiled.Ref),
			Namespace:   compiled.WorkerNamespace,
			Labels:      maps.Clone(baseLabels),
			Annotations: maps.Clone(annotations),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					ownership.LabelManagedBy:           ownership.ManagedByValue,
					substrate.LabelWorkerPoolIsolation: substrate.WorkerPoolIsolationValue,
					substrate.LabelTenant:              compiled.TenantID,
					substrate.LabelWorkloadKey:         compiled.WorkloadLabel,
					substrate.LabelSandboxClass:        substrate.GVisorSandboxClass,
				},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
			Egress: egressRules,
		},
	}

	if err := ValidateWorkerPoolNetworkPolicy(np, subNS); err != nil {
		return nil, err
	}
	return np, nil
}

// BuildAtenetEgressNetworkPolicy constructs the C-06(b) / NT-04 atenet-egress
// egress NetworkPolicy denying all private/RFC1918/link-local/CGNAT/loopback/
// IPv6-ULA/IPv4-mapped-IPv6 CIDRs and K8s apiserver IP(s), while permitting only
// DNS, explicit podSelector for Model Gateway, and public internet on explicit
// ports declared in compiled.ExternalTCPPorts.
func BuildAtenetEgressNetworkPolicy(
	compiled *CompiledPolicy,
	cfg Config,
	baseLabels map[string]string,
	annotations map[string]string,
) (*networkingv1.NetworkPolicy, error) {
	subNS := strings.TrimSpace(cfg.SubstrateNamespace)
	if subNS == "" {
		subNS = SubstrateNamespace
	}
	dnsNS, dnsLabels := resolveDNSSelector(cfg)
	gwNS, gwLabels, gwPort := resolveModelGatewaySelector(cfg)
	egressPodLabels := resolveAtenetEgressSelector(cfg)

	apiV4, apiV6, err := parseAPIServerCIDRs(cfg.APIServerCIDRs)
	if err != nil {
		return nil, err
	}

	udp := corev1.ProtocolUDP
	tcp := corev1.ProtocolTCP
	dnsPort := intstr.FromInt32(DefaultDNSPort)
	modelGWPort := intstr.FromInt32(gwPort)

	egressRules := []networkingv1.NetworkPolicyEgressRule{
		// 1. DNS strictly to kube-system kube-dns (:53 UDP/TCP).
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": dnsNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(dnsLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &udp, Port: &dnsPort},
				{Protocol: &tcp, Port: &dnsPort},
			},
		},
		// 2. Explicit podSelector + namespaceSelector for Model Gateway (never broad RFC 1918).
		{
			To: []networkingv1.NetworkPolicyPeer{
				{
					NamespaceSelector: &metav1.LabelSelector{
						MatchLabels: map[string]string{
							"kubernetes.io/metadata.name": gwNS,
						},
					},
					PodSelector: &metav1.LabelSelector{
						MatchLabels: maps.Clone(gwLabels),
					},
				},
			},
			Ports: []networkingv1.NetworkPolicyPort{
				{Protocol: &tcp, Port: &modelGWPort},
			},
		},
	}

	// 3. Public internet egress ONLY when compiled policy declares explicit external ports.
	// Never emit an unconditional allow-all HTTPS (TCP/443) rule when no allow rules exist.
	if len(compiled.ExternalTCPPorts) > 0 {
		ports := make([]networkingv1.NetworkPolicyPort, 0, len(compiled.ExternalTCPPorts))
		for _, portNum := range compiled.ExternalTCPPorts {
			p := intstr.FromInt32(portNum)
			ports = append(ports, networkingv1.NetworkPolicyPort{
				Protocol: &tcp,
				Port:     &p,
			})
		}

		v4Except := buildUniqueSortedCIDRs(PrivateIPv4CIDRs, apiV4)
		peers := []networkingv1.NetworkPolicyPeer{
			{
				IPBlock: &networkingv1.IPBlock{
					CIDR:   "0.0.0.0/0",
					Except: v4Except,
				},
			},
		}

		if cfg.DualStackIPv6Verified {
			v6Except := buildUniqueSortedCIDRs(PrivateIPv6CIDRs, apiV6)
			peers = append(peers, networkingv1.NetworkPolicyPeer{
				IPBlock: &networkingv1.IPBlock{
					CIDR:   "::/0",
					Except: v6Except,
				},
			})
		}

		egressRules = append(egressRules, networkingv1.NetworkPolicyEgressRule{
			To:    peers,
			Ports: ports,
		})
	}

	np := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        AtenetEgressNetworkPolicyName(compiled.Ref),
			Namespace:   subNS,
			Labels:      maps.Clone(baseLabels),
			Annotations: maps.Clone(annotations),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: maps.Clone(egressPodLabels),
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeEgress,
			},
			Egress: egressRules,
		},
	}

	if err := ValidateAtenetEgressNetworkPolicy(np, subNS, gwNS, cfg.APIServerCIDRs, cfg.DualStackIPv6Verified); err != nil {
		return nil, err
	}
	return np, nil
}

// BuildNonSubstrateDefaultDenyNetworkPolicy constructs the C-06(c) default-deny
// Ingress+Egress NetworkPolicy for non-Substrate pods scoped to the workload.
func BuildNonSubstrateDefaultDenyNetworkPolicy(
	desired *intent.OpenClawIntent,
	compiled *CompiledPolicy,
	baseLabels map[string]string,
	annotations map[string]string,
) (*networkingv1.NetworkPolicy, error) {
	ns := "default"
	if desired != nil && strings.TrimSpace(desired.Namespace) != "" {
		ns = strings.TrimSpace(desired.Namespace)
	} else if strings.TrimSpace(compiled.Ref.Namespace) != "" {
		ns = strings.TrimSpace(compiled.Ref.Namespace)
	}

	np := &networkingv1.NetworkPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Name:        NonSubstrateDefaultDenyPolicyName(compiled.Ref),
			Namespace:   ns,
			Labels:      maps.Clone(baseLabels),
			Annotations: maps.Clone(annotations),
		},
		Spec: networkingv1.NetworkPolicySpec{
			PodSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{
					ownership.LabelManagedBy:         ownership.ManagedByValue,
					substrate.LabelWorkloadKey:       compiled.WorkloadLabel,
					NonSubstratePodComponentLabelKey: NonSubstratePodComponentLabelVal,
				},
			},
			PolicyTypes: []networkingv1.PolicyType{
				networkingv1.PolicyTypeIngress,
				networkingv1.PolicyTypeEgress,
			},
			Ingress: []networkingv1.NetworkPolicyIngressRule{},
			Egress:  []networkingv1.NetworkPolicyEgressRule{},
		},
	}

	if err := ValidateDefaultDenyNetworkPolicy(np); err != nil {
		return nil, err
	}
	return np, nil
}

// ValidateCNIBundle audits all three mandatory C-06 NetworkPolicies fail-closed.
func ValidateCNIBundle(bundle *CNIManifestBundle, cfg Config) error {
	if bundle == nil || bundle.WorkerPoolEgress == nil || bundle.AtenetEgress == nil || bundle.NonSubstrateDefaultDeny == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"C-06 violation: incomplete CNI NetworkPolicy bundle (WorkerPool egress, atenet-egress egress, and non-Substrate default-deny policies are all required)",
			"build and reconcile all three C-06 CNI NetworkPolicies",
			intent.ErrValidation,
		)
	}
	subNS := strings.TrimSpace(cfg.SubstrateNamespace)
	if subNS == "" {
		subNS = SubstrateNamespace
	}
	gwNS := strings.TrimSpace(cfg.ModelGatewayNamespace)
	if gwNS == "" {
		gwNS = DefaultModelGatewayNamespace
	}

	if err := ValidateWorkerPoolNetworkPolicy(bundle.WorkerPoolEgress, subNS); err != nil {
		return err
	}
	if err := ValidateAtenetEgressNetworkPolicy(bundle.AtenetEgress, subNS, gwNS, cfg.APIServerCIDRs, cfg.DualStackIPv6Verified); err != nil {
		return err
	}
	if err := ValidateDefaultDenyNetworkPolicy(bundle.NonSubstrateDefaultDeny); err != nil {
		return err
	}
	return nil
}

// ValidateWorkerPoolNetworkPolicy enforces C-06(a) / NT-02 on WorkerPool egress lockdown:
// - Non-empty podSelector with per-tenant isolation labels (kubeclaw.ai/tenant, kubeclaw.ai/workerpool-isolation=per-tenant).
// - PolicyTypes includes Egress.
// - Explicit non-empty Egress rules with explicit non-empty Ports and non-empty To peers.
// - ZERO IPBlock egress (blocks arbitrary external IPs, K8s API server, and private CIDRs).
// - Peers strictly restricted to kube-system DNS (:53) and substrateNS endpoints (zero peer-tenant access).
func ValidateWorkerPoolNetworkPolicy(np *networkingv1.NetworkPolicy, substrateNS string) error {
	if np == nil {
		return c06Err("WorkerPool NetworkPolicy must not be nil", "emit a WorkerPool egress NetworkPolicy")
	}
	if substrateNS == "" {
		substrateNS = SubstrateNamespace
	}
	if !isSelectorNonEmpty(&np.Spec.PodSelector) {
		return c06Err("WorkerPool NetworkPolicy podSelector must not be empty", "select per-tenant WorkerPool pods explicitly")
	}
	if np.Spec.PodSelector.MatchLabels[substrate.LabelWorkerPoolIsolation] != substrate.WorkerPoolIsolationValue ||
		strings.TrimSpace(np.Spec.PodSelector.MatchLabels[substrate.LabelTenant]) == "" {
		return c06Err("WorkerPool NetworkPolicy podSelector missing per-tenant isolation labels", "bind kubeclaw.ai/workerpool-isolation=per-tenant and kubeclaw.ai/tenant")
	}
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return c06Err("WorkerPool NetworkPolicy must declare policyTypes: [Egress]", "add Egress to spec.policyTypes")
	}
	if len(np.Spec.Egress) == 0 {
		return c06Err("WorkerPool NetworkPolicy must declare explicit DNS and ate-system egress rules", "add minimal DNS (:53) and ate-system egress rules")
	}

	for ei, rule := range np.Spec.Egress {
		if err := validateExplicitPorts(rule.Ports, fmt.Sprintf("WorkerPool NetworkPolicy egress[%d]", ei)); err != nil {
			return err
		}
		if len(rule.To) == 0 {
			return c06Err(fmt.Sprintf("WorkerPool NetworkPolicy egress[%d] has empty 'to' (permits unrestricted egress)", ei), "scope every WorkerPool egress rule")
		}
		for pi, peer := range rule.To {
			if peer.IPBlock != nil {
				return c06Err(
					fmt.Sprintf("WorkerPool NetworkPolicy egress[%d].to[%d] uses ipBlock %q (external/direct-IP egress from WorkerPool pods is forbidden, NT-02)", ei, pi, peer.IPBlock.CIDR),
					"restrict WorkerPool pods strictly via namespaceSelector + podSelector to kube-system DNS and ate-system endpoints",
				)
			}
			if !isSelectorNonEmpty(peer.NamespaceSelector) || !isSelectorNonEmpty(peer.PodSelector) {
				return c06Err(
					fmt.Sprintf("WorkerPool NetworkPolicy egress[%d].to[%d] must specify non-empty namespaceSelector and podSelector", ei, pi),
					"avoid empty {} selectors on WorkerPool egress peers",
				)
			}
			targetNS := peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]
			if targetNS != DefaultDNSNamespace && targetNS != substrateNS {
				return c06Err(
					fmt.Sprintf("WorkerPool NetworkPolicy egress[%d].to[%d] targets unauthorized namespace %q (only %q DNS and %q allowed, NT-02)", ei, pi, targetNS, DefaultDNSNamespace, substrateNS),
					"restrict WorkerPool pod egress strictly to kube-system DNS and ate-system endpoints",
				)
			}
			if targetNS == DefaultDNSNamespace {
				for _, p := range rule.Ports {
					if p.Port == nil || p.Port.IntVal != DefaultDNSPort {
						return c06Err(
							fmt.Sprintf("WorkerPool NetworkPolicy egress[%d] to kube-system allows non-DNS port %v", ei, p.Port),
							"restrict kube-system egress strictly to port 53 (UDP/TCP)",
						)
					}
				}
			}
		}
	}
	return nil
}

// ValidateAtenetEgressNetworkPolicy enforces C-06(b) / NT-04 on atenet-egress:
// - Resides in substrateNS with non-empty podSelector and Egress policyType.
// - Explicit non-empty Ports and non-empty To peers on every egress rule.
// - Every IPBlock passes ValidateIPBlockNoPrivateOverlap (denying all RFC 1918,
//   link-local/metadata, CGNAT, loopback, IPv6 ULA/link-local, IPv4-mapped IPv6,
//   and K8s API server IPs via net/netip).
// - IPv6 IPBlocks are rejected on IPv4-only clusters (!dualStackIPv6).
// - Non-IPBlock peers must specify non-empty namespaceSelector + podSelector targeting
//   only kube-system DNS (:53) or the explicit Model Gateway namespace (never arbitrary tenants).
func ValidateAtenetEgressNetworkPolicy(
	np *networkingv1.NetworkPolicy,
	substrateNS string,
	modelGatewayNS string,
	apiServerCIDRs []string,
	dualStackIPv6 bool,
) error {
	if np == nil {
		return c06Err("atenet-egress NetworkPolicy must not be nil", "emit an atenet-egress egress NetworkPolicy")
	}
	if substrateNS == "" {
		substrateNS = SubstrateNamespace
	}
	if modelGatewayNS == "" {
		modelGatewayNS = DefaultModelGatewayNamespace
	}
	if np.Namespace != substrateNS {
		return c06Err(
			fmt.Sprintf("atenet-egress NetworkPolicy namespace %q must match Substrate namespace %q", np.Namespace, substrateNS),
			"place the atenet-egress NetworkPolicy in "+substrateNS,
		)
	}
	if !isSelectorNonEmpty(&np.Spec.PodSelector) {
		return c06Err("atenet-egress NetworkPolicy podSelector must not be empty", "select atenet-egress pods explicitly")
	}
	if !slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return c06Err("atenet-egress NetworkPolicy must declare policyTypes: [Egress]", "add Egress to spec.policyTypes")
	}
	if len(np.Spec.Egress) == 0 {
		return c06Err("atenet-egress NetworkPolicy must declare explicit DNS and Model Gateway egress rules", "add explicit DNS and Model Gateway rules")
	}

	for ei, rule := range np.Spec.Egress {
		if err := validateExplicitPorts(rule.Ports, fmt.Sprintf("atenet-egress NetworkPolicy egress[%d]", ei)); err != nil {
			return err
		}
		if len(rule.To) == 0 {
			return c06Err(fmt.Sprintf("atenet-egress NetworkPolicy egress[%d] has empty 'to' (permits unrestricted egress)", ei), "scope every atenet-egress egress rule")
		}
		for pi, peer := range rule.To {
			path := fmt.Sprintf("atenet-egress NetworkPolicy egress[%d].to[%d]", ei, pi)
			if peer.IPBlock != nil {
				if peer.NamespaceSelector != nil || peer.PodSelector != nil {
					return c06Err(path+" mixes ipBlock with namespaceSelector/podSelector", "keep ipBlock peers separate from selector peers")
				}
				cidr, err := netip.ParsePrefix(strings.TrimSpace(peer.IPBlock.CIDR))
				if err != nil {
					return c06Err(fmt.Sprintf("%s has invalid CIDR %q: %v", path, peer.IPBlock.CIDR, err), "provide a valid CIDR prefix")
				}
				if cidr.Addr().Is6() && !dualStackIPv6 {
					return c06Err(
						fmt.Sprintf("%s uses IPv6 CIDR %q on an IPv4-only cluster (dns_lookup_family: V4_ONLY)", path, peer.IPBlock.CIDR),
						"omit IPv6 ipBlock egress unless DualStackIPv6Verified=true",
					)
				}
				if err := ValidateIPBlockNoPrivateOverlap(peer.IPBlock, apiServerCIDRs, path); err != nil {
					return err
				}
				continue
			}

			if !isSelectorNonEmpty(peer.NamespaceSelector) || !isSelectorNonEmpty(peer.PodSelector) {
				return c06Err(path+" must specify non-empty namespaceSelector and podSelector", "avoid empty {} selectors on atenet-egress peers")
			}
			targetNS := peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]
			switch targetNS {
			case DefaultDNSNamespace:
				for _, p := range rule.Ports {
					if p.Port == nil || p.Port.IntVal != DefaultDNSPort {
						return c06Err(
							fmt.Sprintf("atenet-egress NetworkPolicy egress[%d] to kube-system allows non-DNS port %v", ei, p.Port),
							"restrict kube-system egress strictly to port 53 (UDP/TCP)",
						)
					}
				}
			case modelGatewayNS:
				// Explicitly allowed Model Gateway namespace with non-empty podSelector + explicit ports.
			default:
				return c06Err(
					fmt.Sprintf("%s targets unauthorized internal namespace %q (only %q DNS and %q Model Gateway allowed, NT-04)", path, targetNS, DefaultDNSNamespace, modelGatewayNS),
					"remove internal lateral-movement peer from atenet-egress NetworkPolicy",
				)
			}
		}
	}
	return nil
}

// ValidateDefaultDenyNetworkPolicy enforces C-06(c) on non-Substrate pods:
// non-empty podSelector, both Ingress and Egress policyTypes, and zero allow rules.
func ValidateDefaultDenyNetworkPolicy(np *networkingv1.NetworkPolicy) error {
	if np == nil {
		return c06Err("non-Substrate default-deny NetworkPolicy must not be nil", "emit a default-deny NetworkPolicy for non-Substrate pods")
	}
	if !isSelectorNonEmpty(&np.Spec.PodSelector) {
		return c06Err("non-Substrate default-deny NetworkPolicy podSelector must not be empty", "select non-Substrate workload pods explicitly")
	}
	hasIngress := slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeIngress)
	hasEgress := slices.Contains(np.Spec.PolicyTypes, networkingv1.PolicyTypeEgress)
	if !hasIngress || !hasEgress {
		return c06Err("non-Substrate default-deny NetworkPolicy must declare both Ingress and Egress policyTypes", "set spec.policyTypes: [Ingress, Egress]")
	}
	if len(np.Spec.Ingress) > 0 || len(np.Spec.Egress) > 0 {
		return c06Err("non-Substrate default-deny NetworkPolicy must not permit ingress or egress rules", "leave spec.ingress and spec.egress empty")
	}
	return nil
}

// ValidateIPBlockNoPrivateOverlap validates block using net/netip and rejects any
// overlap with IPv4 private/metadata/CGNAT/loopback/unspecified ranges, IPv6
// ULA/link-local/loopback/unspecified ranges, IPv4-mapped IPv6 private ranges,
// or configured Kubernetes API server CIDRs unless completely excluded by block.Except.
func ValidateIPBlockNoPrivateOverlap(block *networkingv1.IPBlock, apiServerCIDRs []string, path string) error {
	if block == nil {
		return c06Err(path+" ipBlock must not be nil", "provide a valid ipBlock")
	}
	cidr, err := netip.ParsePrefix(strings.TrimSpace(block.CIDR))
	if err != nil {
		return c06Err(fmt.Sprintf("%s has invalid CIDR %q: %v", path, block.CIDR, err), "provide a valid CIDR prefix in ipBlock.cidr")
	}
	cidr = cidr.Masked()

	excepts := make([]netip.Prefix, 0, len(block.Except))
	for xi, rawEx := range block.Except {
		ex, err := netip.ParsePrefix(strings.TrimSpace(rawEx))
		if err != nil {
			return c06Err(fmt.Sprintf("%s.except[%d] has invalid CIDR %q: %v", path, xi, rawEx, err), "provide valid CIDR prefixes in ipBlock.except")
		}
		ex = ex.Masked()
		if ex.Addr().Is4() != cidr.Addr().Is4() {
			return c06Err(
				fmt.Sprintf("%s.except[%d] %q IP family mismatches ipBlock.cidr %q", path, xi, rawEx, cidr.String()),
				"use matching IP family prefixes in ipBlock.except",
			)
		}
		excepts = append(excepts, ex)
	}

	apiV4Strings, apiV6Strings, err := parseAPIServerCIDRs(apiServerCIDRs)
	if err != nil {
		return err
	}

	var forbidden []netip.Prefix
	if cidr.Addr().Is4() {
		forbidden = append(forbidden, forbiddenIPv4Prefixes...)
		for _, s := range apiV4Strings {
			forbidden = append(forbidden, netip.MustParsePrefix(s))
		}
	} else {
		forbidden = append(forbidden, forbiddenIPv6Prefixes...)
		for _, s := range apiV6Strings {
			forbidden = append(forbidden, netip.MustParsePrefix(s))
		}
		// Also include IPv4-mapped IPv6 representations of every IPv4 API server CIDR
		// so IPv6 IPBlocks can never bypass API server denial via ::ffff:a.b.c.d.
		for _, s := range apiV4Strings {
			v4p := netip.MustParsePrefix(s)
			forbidden = append(forbidden, mapIPv4PrefixToIPv6(v4p))
		}
	}

	for _, forb := range forbidden {
		if !cidr.Overlaps(forb) {
			continue
		}
		// Both are valid prefixes in the same address family; their intersection
		// is whichever prefix is more specific (larger bit length).
		intersection := forb
		if cidr.Bits() > forb.Bits() {
			intersection = cidr
		}
		if !isPrefixCovered(intersection, excepts) {
			return c06Err(
				fmt.Sprintf("%s CIDR %q overlaps forbidden private/metadata/loopback/apiserver range %q without complete exclusion in except (NT-04)", path, cidr.String(), forb.String()),
				"exclude all IPv4/IPv6 private, link-local, CGNAT, loopback, IPv4-mapped IPv6, and K8s apiserver CIDRs in ipBlock.except",
			)
		}
	}

	// Extra defense-in-depth for explicit IPv4-mapped IPv6 CIDRs (e.g., ::ffff:10.1.2.3/128):
	// unmap to IPv4 and verify against all IPv4 forbidden ranges + API server IPv4 ranges.
	if cidr.Addr().Is4In6() && cidr.Bits() >= 96 {
		unmappedCIDR := netip.PrefixFrom(cidr.Addr().Unmap(), cidr.Bits()-96).Masked()
		var unmappedExcepts []netip.Prefix
		for _, ex := range excepts {
			if ex.Addr().Is4In6() && ex.Bits() >= 96 {
				unmappedExcepts = append(unmappedExcepts, netip.PrefixFrom(ex.Addr().Unmap(), ex.Bits()-96).Masked())
			} else if ex.Overlaps(cidr) && ex.Bits() <= cidr.Bits() {
				unmappedExcepts = append(unmappedExcepts, unmappedCIDR)
			}
		}
		v4Forbidden := slices.Clone(forbiddenIPv4Prefixes)
		for _, s := range apiV4Strings {
			v4Forbidden = append(v4Forbidden, netip.MustParsePrefix(s))
		}
		for _, forb := range v4Forbidden {
			if !unmappedCIDR.Overlaps(forb) {
				continue
			}
			intersection := forb
			if unmappedCIDR.Bits() > forb.Bits() {
				intersection = unmappedCIDR
			}
			if !isPrefixCovered(intersection, unmappedExcepts) {
				return c06Err(
					fmt.Sprintf("%s IPv4-mapped IPv6 CIDR %q overlaps forbidden IPv4 range %q without exclusion in except (NT-04)", path, cidr.String(), forb.String()),
					"exclude IPv4-mapped IPv6 private/metadata/apiserver ranges (::ffff:0:0/96) from IPv6 ipBlocks",
				)
			}
		}
	}

	return nil
}

// isPrefixCovered reports whether target is completely covered by the union of
// excepts using exact binary prefix subtraction in net/netip.
func isPrefixCovered(target netip.Prefix, excepts []netip.Prefix) bool {
	remaining := []netip.Prefix{target.Masked()}
	for _, ex := range excepts {
		ex = ex.Masked()
		if ex.Addr().Is4() != target.Addr().Is4() {
			continue
		}
		var next []netip.Prefix
		for _, rem := range remaining {
			if !rem.Overlaps(ex) {
				next = append(next, rem)
				continue
			}
			if ex.Bits() <= rem.Bits() {
				// ex completely covers rem.
				continue
			}
			next = append(next, subtractPrefix(rem, ex)...)
		}
		remaining = next
		if len(remaining) == 0 {
			return true
		}
	}
	return len(remaining) == 0
}

// subtractPrefix returns the disjoint prefixes remaining after removing strict
// subnet sub from supernet sup.
func subtractPrefix(sup, sub netip.Prefix) []netip.Prefix {
	var leftovers []netip.Prefix
	cur := sup.Masked()
	for cur.Bits() < sub.Bits() {
		left, right := splitPrefix(cur)
		if left.Overlaps(sub) {
			leftovers = append(leftovers, right)
			cur = left
		} else {
			leftovers = append(leftovers, left)
			cur = right
		}
	}
	return leftovers
}

func splitPrefix(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	left := netip.PrefixFrom(p.Addr(), bits+1).Masked()
	if p.Addr().Is4() {
		b := p.Addr().As4()
		byteIdx := bits / 8
		bitMask := byte(1 << (7 - (bits % 8)))
		b[byteIdx] |= bitMask
		right := netip.PrefixFrom(netip.AddrFrom4(b), bits+1).Masked()
		return left, right
	}
	b := p.Addr().As16()
	byteIdx := bits / 8
	bitMask := byte(1 << (7 - (bits % 8)))
	b[byteIdx] |= bitMask
	right := netip.PrefixFrom(netip.AddrFrom16(b), bits+1).Masked()
	return left, right
}

func mapIPv4PrefixToIPv6(v4 netip.Prefix) netip.Prefix {
	v4 = v4.Masked()
	a4 := v4.Addr().As4()
	var a16 [16]byte
	a16[10] = 0xff
	a16[11] = 0xff
	copy(a16[12:], a4[:])
	return netip.PrefixFrom(netip.AddrFrom16(a16), 96+v4.Bits()).Masked()
}

func parseAPIServerCIDRs(raw []string) (v4 []string, v6 []string, err error) {
	items := raw
	if len(items) == 0 {
		items = []string{DefaultKubeAPIServerServiceCIDR}
	}
	for i, s := range items {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(trimmed, "/") {
			p, err = netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, nil, c06Err(fmt.Sprintf("config.apiServerCIDRs[%d] invalid CIDR %q: %v", i, s, err), "provide valid IP or CIDR strings for apiServerCIDRs")
			}
		} else {
			addr, addrErr := netip.ParseAddr(trimmed)
			if addrErr != nil {
				return nil, nil, c06Err(fmt.Sprintf("config.apiServerCIDRs[%d] invalid IP %q: %v", i, s, addrErr), "provide valid IP or CIDR strings for apiServerCIDRs")
			}
			if addr.Is4In6() {
				v4p := netip.PrefixFrom(addr.Unmap(), 32)
				v4 = append(v4, v4p.String())
				v6 = append(v6, mapIPv4PrefixToIPv6(v4p).String())
				continue
			}
			p = netip.PrefixFrom(addr, addr.BitLen())
		}
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, p.String())
		} else if p.Addr().Is4In6() && p.Bits() >= 96 {
			v4p := netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked()
			v4 = append(v4, v4p.String())
			v6 = append(v6, p.String())
		} else {
			v6 = append(v6, p.String())
		}
	}
	return v4, v6, nil
}

func buildUniqueSortedCIDRs(base []string, extra []string) []string {
	seen := make(map[string]struct{}, len(base)+len(extra))
	out := make([]string, 0, len(base)+len(extra))
	for _, list := range [][]string{base, extra} {
		for _, item := range list {
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	slices.Sort(out)
	return out
}

func validateExplicitPorts(ports []networkingv1.NetworkPolicyPort, path string) error {
	if len(ports) == 0 {
		return c06Err(path+" must specify explicit ports (empty ports permits all ports/protocols)", "specify explicit protocol and TCP/UDP port numbers")
	}
	for i, p := range ports {
		if p.Port == nil {
			return c06Err(fmt.Sprintf("%s.ports[%d] has nil port", path, i), "specify an explicit numeric port")
		}
		if p.Port.Type != intstr.Int || p.Port.IntVal < 1 || p.Port.IntVal > 65535 {
			return c06Err(fmt.Sprintf("%s.ports[%d] has invalid port %v (must be numeric 1-65535)", path, i, p.Port), "use numeric ports in [1, 65535]")
		}
		if p.EndPort != nil && (*p.EndPort < p.Port.IntVal || *p.EndPort > 65535) {
			return c06Err(fmt.Sprintf("%s.ports[%d] has invalid endPort %d", path, i, *p.EndPort), "use valid port range [port, 65535]")
		}
	}
	return nil
}

func isSelectorNonEmpty(sel *metav1.LabelSelector) bool {
	return sel != nil && (len(sel.MatchLabels) > 0 || len(sel.MatchExpressions) > 0)
}

func resolveDNSSelector(cfg Config) (string, map[string]string) {
	ns := strings.TrimSpace(cfg.DNSNamespace)
	if ns == "" {
		ns = DefaultDNSNamespace
	}
	labels := cfg.DNSPodLabels
	if len(labels) == 0 {
		labels = map[string]string{DefaultDNSPodLabelKey: DefaultDNSPodLabelVal}
	}
	return ns, labels
}

func resolveModelGatewaySelector(cfg Config) (string, map[string]string, int32) {
	ns := strings.TrimSpace(cfg.ModelGatewayNamespace)
	if ns == "" {
		ns = DefaultModelGatewayNamespace
	}
	labels := cfg.ModelGatewayPodLabels
	if len(labels) == 0 {
		labels = map[string]string{DefaultModelGatewayPodLabelKey: DefaultModelGatewayPodLabelVal}
	}
	port := cfg.ModelGatewayPort
	if port <= 0 {
		port = DefaultModelGatewayPort
	}
	return ns, labels, port
}

func resolveAtenetEgressSelector(cfg Config) map[string]string {
	if len(cfg.AtenetEgressPodLabels) > 0 {
		return cfg.AtenetEgressPodLabels
	}
	return map[string]string{DefaultAtenetEgressPodLabelKey: DefaultAtenetEgressPodLabelVal}
}

func resolveWorkerSubstrateEndpoints(cfg Config) []SubstrateEndpoint {
	if len(cfg.WorkerSubstrateEndpoints) > 0 {
		out := make([]SubstrateEndpoint, len(cfg.WorkerSubstrateEndpoints))
		for i, ep := range cfg.WorkerSubstrateEndpoints {
			out[i] = ep.Clone()
		}
		return out
	}
	return []SubstrateEndpoint{
		{
			Name:      "atenet-egress",
			PodLabels: map[string]string{DefaultAtenetEgressPodLabelKey: DefaultAtenetEgressPodLabelVal},
			Port:      DefaultAtenetEgressPort,
			Protocol:  corev1.ProtocolTCP,
		},
		{
			Name:      "ate-api-server",
			PodLabels: map[string]string{DefaultAteAPIServerPodLabelKey: DefaultAteAPIServerPodLabelVal},
			Port:      DefaultAteAPIServerPort,
			Protocol:  corev1.ProtocolTCP,
		},
	}
}

func buildNetworkLabels(compiled *CompiledPolicy, extra map[string]string) map[string]string {
	labels := make(map[string]string, len(extra)+7)
	for k, v := range extra {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			labels[k] = v
		}
	}
	labels[ownership.LabelManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppManagedBy] = ownership.ManagedByValue
	labels[ownership.LabelAppName] = ownership.AppNameValue
	labels[ownership.LabelTarget] = string(intent.TargetKubernetes)
	labels[ownership.LabelComponent] = string(backend.ComponentNetworkPolicy)
	labels[substrate.LabelTenant] = compiled.TenantID
	labels[substrate.LabelWorkloadKey] = compiled.WorkloadLabel
	if v := sanitizeDNSLabel(compiled.Ref.Name); v != "" {
		labels[ownership.LabelOwnerName] = v
		labels[ownership.LabelAppInstance] = v
	}
	if v := sanitizeDNSLabel(compiled.Ref.Namespace); v != "" {
		labels[ownership.LabelOwnerNamespace] = v
	}
	return labels
}

func c06Err(msg, remediation string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodePolicyViolation,
		"C-06 violation: "+msg,
		remediation,
		intent.ErrValidation,
	)
}

func verifyAtenetEgressPublicPortsMatch(np *networkingv1.NetworkPolicy, wantPorts []int32) error {
	observedSet := make(map[int32]struct{})
	for _, rule := range np.Spec.Egress {
		hasIPBlock := false
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				hasIPBlock = true
				break
			}
		}
		if !hasIPBlock {
			continue
		}
		for _, p := range rule.Ports {
			if p.Port != nil && p.Port.Type == intstr.Int {
				observedSet[p.Port.IntVal] = struct{}{}
			}
		}
	}
	observed := make([]int32, 0, len(observedSet))
	for p := range observedSet {
		observed = append(observed, p)
	}
	slices.Sort(observed)
	want := slices.Clone(wantPorts)
	slices.Sort(want)
	if !slices.Equal(observed, want) {
		return c06Err(
			fmt.Sprintf("atenet-egress CNI NetworkPolicy public internet ports drifted (observed=%v, want=%v)", observed, want),
			"re-run ApplyPolicy to reconcile atenet-egress CNI NetworkPolicy ports",
		)
	}
	return nil
}
