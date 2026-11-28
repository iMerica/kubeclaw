package network

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"

	k8svalidation "k8s.io/apimachinery/pkg/util/validation"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
	coremodel "github.com/iMerica/kubeclaw/internal/model"
)

var (
	// rfc7230TokenRe validates HTTP header names (RFC 7230 tchar).
	rfc7230TokenRe = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)
	// k8sSecretIdentifierRe validates Kubernetes Secret names and keys for ate-secret URIs.
	k8sSecretNameRe = regexp.MustCompile(`^[a-z0-9]([-.a-z0-9]{0,251}[a-z0-9])?$`)
	k8sSecretKeyRe  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// CompileEgressPolicy validates desired fail-closed against C-01, C-02, ADR-004,
// ADR-008, ADR-013, and NT-12, and compiles it into a deterministic Agent Substrate
// v1.0.1 ateapi/v1 EgressPolicy. Never emits a generic allow-all HTTPS rule.
func CompileEgressPolicy(desired *intent.OpenClawIntent, cfg Config, opts backend.ApplyOptions) (*CompiledPolicy, error) {
	if desired == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"desired OpenClaw intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != "" && desired.Runtime.Target != intent.TargetKubernetes {
		return nil, backend.NewError(
			desired.Runtime.Target,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("kubernetes network policy backend cannot enforce target %q", desired.Runtime.Target),
			"set spec.runtime.target to 'kubernetes'",
			nil,
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if err := ValidateRefIdentity(ref); err != nil {
		return nil, err
	}

	// Mandatory default-deny egress invariant (ADR-008 / ADR-013 / NT-12).
	def := strings.TrimSpace(desired.Network.Default)
	if def != "" && def != DefaultActionDeny {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("network.default=%q violates mandatory default-deny invariant (only %q is allowed)", desired.Network.Default, DefaultActionDeny),
			"set spec.network.default to 'deny'",
			nil,
		)
	}

	// Reject all non-portable network extensions fail-closed on Kubernetes / ateapi/v1 (ADR-013 / NT-12).
	if err := rejectUnsupportedExtensions(desired.Network.Extensions); err != nil {
		return nil, err
	}

	rawNS := strings.TrimSpace(desired.Namespace)
	if rawNS == "" {
		rawNS = "default"
	}

	// Normalize and validate all allow rules first, checking protocols, ports, hostnames, and duplicates.
	seenHostPort := make(map[string]string, len(desired.Network.Allow))
	normRules := make([]normalizedAllowRule, 0, len(desired.Network.Allow))
	extPortSet := make(map[int32]struct{}, len(desired.Network.Allow))

	for i, r := range desired.Network.Allow {
		field := fmt.Sprintf("spec.network.allow[%d]", i)
		if err := validatePortableHostname(field+".host", r.Host); err != nil {
			return nil, err
		}
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto == "" {
			proto = ProtocolHTTPS
		}
		switch proto {
		case ProtocolHTTPS, ProtocolHTTP, ProtocolTLS:
		default:
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("%s.protocol %q is unsupported by Agent Substrate ateapi/v1 EgressPolicy (only https, http, and tls are supported)", field, r.Protocol),
				"use protocol 'https', 'http', or 'tls'",
				nil,
			)
		}

		port := r.Port
		if port == 0 && !r.PortExplicit {
			switch proto {
			case ProtocolHTTPS:
				port = DefaultHTTPSPort
			case ProtocolHTTP:
				port = DefaultHTTPPort
			case ProtocolTLS:
				return nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("%s.port is required when protocol is %q", field, ProtocolTLS),
					"specify an explicit TCP port in [1, 65535] for tls rules",
					intent.ErrValidation,
				)
			}
		}
		if port < 1 || port > 65535 {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s.port %d is out of valid TCP range [1, 65535]", field, port),
				"specify an explicit TCP port in [1, 65535]",
				intent.ErrValidation,
			)
		}

		hpKey := fmt.Sprintf("%s:%d", r.Host, port)
		if prevProto, dup := seenHostPort[hpKey]; dup {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s duplicates host:port %q (already declared with protocol %q; rejected at ateapi admission)", field, hpKey, prevProto),
				"remove duplicate host:port entries from spec.network.allow",
				intent.ErrValidation,
			)
		}
		seenHostPort[hpKey] = proto
		normRules = append(normRules, normalizedAllowRule{
			host:     r.Host,
			port:     port,
			protocol: proto,
		})
		extPortSet[port] = struct{}{}
	}

	// Enforce C-02: reject network.allow covering any active model provider upstream
	// whenever model gateway mediation is active (and forbid escape hatch under strict).
	if err := ValidateDirectProviderEgressBlocked(desired); err != nil {
		return nil, err
	}

	// Build mediated credential header replacement effects (header-only, matching http/https allow rules only).
	// To prevent cross-subdomain credential leakage (NT-08), if a credential names an exact host
	// covered only by a wildcard allow rule (*.domain), materialize a narrower exact rule carrying
	// replaceHeaders so the wildcard rule never injects the credential to sibling subdomains.
	userRuleCount := len(normRules)
	ruleEffects, extraExactRules, err := buildCredentialEffects(desired, rawNS, normRules, seenHostPort)
	if err != nil {
		return nil, err
	}
	normRules = append(normRules, extraExactRules...)

	// Deterministically sort rules by (host, port, protocol) so compiled output and digests are stable.
	slices.SortFunc(normRules, func(a, b normalizedAllowRule) int {
		if c := strings.Compare(a.host, b.host); c != 0 {
			return c
		}
		if a.port != b.port {
			if a.port < b.port {
				return -1
			}
			return 1
		}
		return strings.Compare(a.protocol, b.protocol)
	})

	egressRules := make([]EgressRule, 0, len(normRules)+1)
	boundEffects := make(map[string]struct{}, len(ruleEffects))
	for _, nr := range normRules {
		key := fmt.Sprintf("%s:%d:%s", nr.host, nr.port, nr.protocol)
		var effects *HTTPRuleEffects
		if rhs := ruleEffects[key]; len(rhs) > 0 {
			boundEffects[key] = struct{}{}
			if nr.protocol == ProtocolTLS {
				return nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodeCapabilityUnsupported,
					fmt.Sprintf("mediated credential injection cannot operate on opaque tlsPassthrough host %q", nr.host),
					"use protocol 'https' or 'http' for hosts requiring mediated credentials",
					nil,
				)
			}
			effects = &HTTPRuleEffects{
				ReplaceHeaders: slices.Clone(rhs),
			}
		}

		ports := &Ports{Numbers: []int32{nr.port}}
		switch nr.protocol {
		case ProtocolHTTPS:
			egressRules = append(egressRules, EgressRule{
				HTTPS: &HTTPSRule{
					Hostnames: []string{nr.host},
					Ports:     ports,
					Effects:   effects,
				},
			})
		case ProtocolHTTP:
			egressRules = append(egressRules, EgressRule{
				HTTP: &HTTPRule{
					Hostnames: []string{nr.host},
					Ports:     ports,
					Effects:   effects,
				},
			})
		case ProtocolTLS:
			egressRules = append(egressRules, EgressRule{
				TLSPassthrough: &TLSPassthroughRule{
					Hostnames: []string{nr.host},
					Ports:     ports,
				},
			})
		}
	}

	// Every mediated credential effect must be bound to exactly one emitted http/https
	// rule; an orphaned effect means a credential would be silently dropped.
	for key, rhs := range ruleEffects {
		if _, ok := boundEffects[key]; !ok && len(rhs) > 0 {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("mediated credential effect for %q is not bound to any emitted EgressPolicy rule (credential would be silently dropped)", key),
				"declare an explicit https/http allow rule for every mediated credential host:port",
				intent.ErrValidation,
			)
		}
	}

	gatewayMediated := isGatewayMediated(desired)
	if gatewayMediated && strings.TrimSpace(cfg.ModelGatewayServiceHost) != "" {
		gwHost := strings.ToLower(strings.TrimSpace(cfg.ModelGatewayServiceHost))
		if strings.Contains(gwHost, "*") {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("config.modelGatewayServiceHost %q must be an exact service host (wildcards forbidden)", cfg.ModelGatewayServiceHost),
				"set the exact Model Gateway Service DNS name",
				intent.ErrValidation,
			)
		}
		if err := validatePortableHostname("config.modelGatewayServiceHost", gwHost); err != nil {
			return nil, err
		}
		gwPort := cfg.ModelGatewayPort
		if gwPort <= 0 {
			gwPort = DefaultModelGatewayPort
		}
		hpKey := fmt.Sprintf("%s:%d", gwHost, gwPort)
		if _, dup := seenHostPort[hpKey]; !dup {
			egressRules = append(egressRules, EgressRule{
				HTTP: &HTTPRule{
					Hostnames: []string{gwHost},
					Ports:     &Ports{Numbers: []int32{gwPort}},
				},
			})
		}
	}

	policy := EgressPolicy{Rules: egressRules}
	if err := ValidateEgressPolicy(&policy); err != nil {
		return nil, err
	}

	externalPorts := make([]int32, 0, len(extPortSet))
	for p := range extPortSet {
		externalPorts = append(externalPorts, p)
	}
	slices.Sort(externalPorts)

	dnsFamily := DNSLookupFamily(cfg.DualStackIPv6Verified)
	workerPrefix := strings.TrimSpace(cfg.WorkerNamespacePrefix)
	if workerPrefix == "" {
		workerPrefix = DefaultWorkerNamespacePrefix
	}

	var warnings []string
	if desired.Model.Gateway.UnsafeAllowDirectEgress {
		warnings = append(warnings, "Direct model provider egress override (unsafeAllowDirectEgress) is active.")
	}

	digest, err := computePolicyDigest(policy, externalPorts, dnsFamily)
	if err != nil {
		return nil, err
	}

	return &CompiledPolicy{
		Ref:              ref,
		Atespace:         AtespaceNameForRef(ref),
		PolicyName:       EgressPolicyNameForRef(ref),
		WorkerNamespace:  WorkerNamespaceForTenant(workerPrefix, rawNS),
		TenantID:         TenantLabelValue(rawNS),
		WorkloadLabel:    WorkloadLabelValue(desired.Name),
		EgressPolicy:     policy,
		UserRuleCount:    userRuleCount,
		ExternalTCPPorts: externalPorts,
		GatewayMediated:  gatewayMediated,
		DNSLookupFamily:  dnsFamily,
		Digest:           digest,
		Warnings:         warnings,
	}, nil
}

// ValidateEgressPolicy statically audits an ateapi/v1 EgressPolicy to guarantee:
// - Every rule sets exactly one union arm (http, https, or tlsPassthrough).
// - Zero bare "*", zero multi-label "**", zero TLD-only wildcards, zero IP/CIDR literals.
// - Zero generic allow-all HTTPS rules (empty hostnames or empty/unbounded ports).
// - Zero duplicate (host, port) pairs across rules.
// - Zero credential effects on tlsPassthrough rules.
func ValidateEgressPolicy(policy *EgressPolicy) error {
	if policy == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"EgressPolicy must not be nil",
			"compile an EgressPolicy before validation",
			intent.ErrValidation,
		)
	}
	if err := validateEgressRuleConflicts(policy); err != nil {
		return err
	}
	seenHostPort := make(map[string]struct{})
	for i, r := range policy.Rules {
		arms := 0
		var hostnames []string
		var ports *Ports
		var effects *HTTPRuleEffects
		isTLS := false

		if r.HTTP != nil {
			arms++
			hostnames = r.HTTP.Hostnames
			ports = r.HTTP.Ports
			effects = r.HTTP.Effects
		}
		if r.HTTPS != nil {
			arms++
			hostnames = r.HTTPS.Hostnames
			ports = r.HTTPS.Ports
			effects = r.HTTPS.Effects
		}
		if r.TLSPassthrough != nil {
			arms++
			hostnames = r.TLSPassthrough.Hostnames
			ports = r.TLSPassthrough.Ports
			isTLS = true
		}

		if arms != 1 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("EgressPolicy.rules[%d] must specify exactly one of http, https, or tlsPassthrough (got %d)", i, arms),
				"emit a single protocol rule per EgressRule entry",
				intent.ErrValidation,
			)
		}
		if len(hostnames) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("EgressPolicy.rules[%d] has empty hostnames (generic allow-all rule forbidden)", i),
				"specify explicit RFC 1123 hostnames or single-label *.domain wildcards",
				intent.ErrValidation,
			)
		}
		if ports == nil || len(ports.Numbers) == 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("EgressPolicy.rules[%d] has empty ports (explicit TCP ports required)", i),
				"specify explicit TCP port numbers in [1, 65535]",
				intent.ErrValidation,
			)
		}
		for _, p := range ports.Numbers {
			if p < 1 || p > 65535 {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("EgressPolicy.rules[%d] has invalid port %d", i, p),
					"use TCP ports in [1, 65535]",
					intent.ErrValidation,
				)
			}
		}
		for hi, h := range hostnames {
			if err := validatePortableHostname(fmt.Sprintf("egressPolicy.rules[%d].hostnames[%d]", i, hi), h); err != nil {
				return err
			}
			for _, p := range ports.Numbers {
				key := fmt.Sprintf("%s:%d", h, p)
				if _, dup := seenHostPort[key]; dup {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentNetworkPolicy,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("EgressPolicy.rules[%d] duplicates host:port %q", i, key),
						"deduplicate host:port pairs before applying EgressPolicy",
						intent.ErrValidation,
					)
				}
				seenHostPort[key] = struct{}{}
			}
		}
		if isTLS && effects != nil && len(effects.ReplaceHeaders) > 0 {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("EgressPolicy.rules[%d] tlsPassthrough cannot carry replaceHeaders effects", i),
				"use https or http for mediated credential injection",
				nil,
			)
		}
		if effects != nil {
			seenHeaders := make(map[string]struct{}, len(effects.ReplaceHeaders))
			for ei, rh := range effects.ReplaceHeaders {
				if err := validateReplaceHeader(fmt.Sprintf("egressPolicy.rules[%d].effects.replaceHeaders[%d]", i, ei), rh); err != nil {
					return err
				}
				h := strings.ToLower(rh.Header)
				if _, dup := seenHeaders[h]; dup {
					return backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentNetworkPolicy,
						backend.ErrorCodeConflict,
						fmt.Sprintf("EgressPolicy.rules[%d] binds header %q more than once", i, rh.Header),
						"bind at most one credential per HTTP header on a given rule",
						backend.ErrConflict,
					)
				}
				seenHeaders[h] = struct{}{}
			}
		}
	}
	return nil
}

type egressRuleView struct {
	idx     int
	host    string
	ports   []int32
	proto   string
	effects map[string]struct{}
}

func ruleViews(policy *EgressPolicy) []egressRuleView {
	var out []egressRuleView
	for i, r := range policy.Rules {
		var hosts []string
		var ports *Ports
		var eff *HTTPRuleEffects
		var proto string
		switch {
		case r.HTTP != nil && r.HTTPS == nil && r.TLSPassthrough == nil:
			hosts, ports, eff, proto = r.HTTP.Hostnames, r.HTTP.Ports, r.HTTP.Effects, ProtocolHTTP
		case r.HTTPS != nil && r.HTTP == nil && r.TLSPassthrough == nil:
			hosts, ports, eff, proto = r.HTTPS.Hostnames, r.HTTPS.Ports, r.HTTPS.Effects, ProtocolHTTPS
		case r.TLSPassthrough != nil && r.HTTP == nil && r.HTTPS == nil:
			hosts, ports, proto = r.TLSPassthrough.Hostnames, r.TLSPassthrough.Ports, ProtocolTLS
		default:
			continue // union-arm errors are reported by ValidateEgressPolicy
		}
		effSet := make(map[string]struct{})
		if eff != nil {
			for _, rh := range eff.ReplaceHeaders {
				effSet[strings.ToLower(rh.Header)+"\x00"+rh.Prefix+"\x00"+rh.CredentialURI] = struct{}{}
			}
		}
		var nums []int32
		if ports != nil {
			nums = ports.Numbers
		}
		for _, h := range hosts {
			out = append(out, egressRuleView{idx: i, host: h, ports: nums, proto: proto, effects: effSet})
		}
	}
	return out
}

// validateEgressRuleConflicts mirrors the credential backend (W4-P07) NT-08 rules so
// both backends accept the same EgressPolicy shapes, with or without credentials:
//   - the same host with different protocols on overlapping ports is rejected;
//   - the same host and protocol with different replaceHeaders effects is rejected;
//   - a wildcard rule carrying effects shadowed by an exact host rule with a different
//     protocol or without those effects is rejected (credential would be dropped).
func validateEgressRuleConflicts(policy *EgressPolicy) error {
	conflict := func(msg string) error {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"NT-08 violation: "+msg,
			"use a single protocol per host and port, and bind mediated credentials consistently across overlapping wildcard and exact hosts",
			backend.ErrPolicyViolation,
		)
	}
	views := ruleViews(policy)
	for i, a := range views {
		for j, b := range views {
			if i == j || !portsOverlap(a.ports, b.ports) {
				continue
			}
			if a.host == b.host {
				if i > j {
					continue
				}
				if a.proto != b.proto {
					return conflict(fmt.Sprintf("EgressPolicy.rules[%d] (%s) and rules[%d] (%s) both match host %q on overlapping ports with conflicting protocols", a.idx, a.proto, b.idx, b.proto, a.host))
				}
				if !maps.Equal(a.effects, b.effects) {
					return conflict(fmt.Sprintf("EgressPolicy.rules[%d] and rules[%d] match %s://%s on overlapping ports with different replaceHeaders effects", a.idx, b.idx, a.proto, a.host))
				}
				continue
			}
			if len(a.effects) == 0 || !strings.HasPrefix(a.host, "*.") || strings.HasPrefix(b.host, "*.") || !hostMatchesAllowPattern(b.host, a.host) {
				continue
			}
			if a.proto != b.proto {
				return conflict(fmt.Sprintf("EgressPolicy.rules[%d] (%s %q) shadows mediated wildcard rules[%d] (%s %q) and would silently drop credential mediation", b.idx, b.proto, b.host, a.idx, a.proto, a.host))
			}
			for k := range a.effects {
				if _, ok := b.effects[k]; !ok {
					return conflict(fmt.Sprintf("EgressPolicy.rules[%d] (%s %q) shadows mediated wildcard rules[%d] (%q) without carrying its replaceHeaders", b.idx, b.proto, b.host, a.idx, a.host))
				}
			}
		}
	}
	return nil
}

func portsOverlap(a, b []int32) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

// ValidateDirectProviderEgressBlocked enforces Security Condition C-02:
// When model.gateway.required is true (or any credential uses expose: gateway)
// and !unsafeAllowDirectEgress, desired.Network.Allow must NOT cover any active
// model provider upstream host (primary or fallback). Under isolation.level=strict,
// unsafeAllowDirectEgress is always rejected fail-closed.
func ValidateDirectProviderEgressBlocked(desired *intent.OpenClawIntent) error {
	if desired == nil {
		return nil
	}
	if desired.Model.Gateway.UnsafeAllowDirectEgress && desired.Isolation.Level == intent.IsolationStrict {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			`C-02 violation: model.gateway.unsafeAllowDirectEgress is forbidden under isolation.level "strict"`,
			`set model.gateway.unsafeAllowDirectEgress to false when isolation.level is "strict"`,
			fmt.Errorf("%w: %w", intent.ErrCapability, coremodel.ErrDirectEgressBypass),
		)
	}

	if !isGatewayMediated(desired) || desired.Model.Gateway.UnsafeAllowDirectEgress {
		return nil
	}

	customHost, err := extractCustomBaseHost(desired.Model.BaseURL)
	if err != nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid model.baseURL: %v", err),
			"provide a valid https:// model.baseURL without credentials or query strings",
			intent.ErrValidation,
		)
	}

	upstreams := collectActiveProviderUpstreams(desired.Model.Provider, desired.Model.Fallbacks, desired.Credentials, customHost)
	for _, rule := range desired.Network.Allow {
		for _, up := range upstreams {
			if allowHostCoversUpstream(rule.Host, up) {
				return backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf(
						"C-02 direct provider egress bypass rejected: network.allow host %q covers active provider %q upstream %q while model gateway mediation is active",
						rule.Host,
						up.provider,
						up.display,
					),
					fmt.Sprintf("remove %q from spec.network.allow so model traffic routes exclusively through the model gateway", rule.Host),
					fmt.Errorf("%w: %w", intent.ErrCapability, coremodel.ErrDirectEgressBypass),
				)
			}
		}
	}
	return nil
}

func rejectUnsupportedExtensions(ext *intent.NetworkExtensionsIntent) error {
	if ext == nil {
		return nil
	}
	if len(ext.Deny) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"Agent Substrate ateapi/v1 EgressPolicy is allow-only and does not support explicit network.extensions.deny rules (ADR-013 / NT-12)",
			"remove explicit deny rules and express least-privilege allow rules under spec.network.allow",
			nil,
		)
	}
	if len(ext.HTTPConstraints) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"Agent Substrate ateapi/v1 EgressPolicy does not support L7 HTTP method or path filtering (network.extensions.httpConstraints, ADR-013 / NT-12)",
			"remove network.extensions.httpConstraints for Kubernetes target",
			nil,
		)
	}
	if len(ext.CIDRs) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"Agent Substrate ateapi/v1 EgressPolicy rejects IP/CIDR allowlists (network.extensions.cidrs, ADR-013 / NT-12)",
			"use exact DNS hostnames or single-label *.domain wildcards under spec.network.allow",
			nil,
		)
	}
	if ext.AllowWebSocketOnHTTP {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"Agent Substrate atenet-egress blocks WebSocket upgrades under HTTP/HTTPS MITM with 403 (network.extensions.allowWebSocketOnHTTP, ADR-013 / NT-12)",
			`use protocol: "tls" (without mediated credentials) for WebSocket (wss://) endpoints`,
			nil,
		)
	}
	return nil
}

// validatePortableHostname enforces C-01 / ADR-013 / NT-12 fail-closed:
// allows ONLY lowercase RFC 1123 DNS hostnames or leftmost single-label wildcards
// (*.example.com). Rejects bare "*", multi-label "**.domain", TLD-only "*.com",
// IPv4/IPv6/IPv4-mapped-IPv6 literals, CIDR blocks, URLs, embedded :port,
// trailing/leading dots, uppercase, glob characters, and all-numeric TLDs.
func validatePortableHostname(field, host string) error {
	if host == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: host is required", field),
			"specify a lowercase RFC 1123 DNS hostname or single-label *.domain wildcard",
			intent.ErrValidation,
		)
	}
	if strings.TrimSpace(host) != host || hasControlChars(host) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: host %q must not contain whitespace or control characters", field, host),
			"provide a clean lowercase RFC 1123 hostname",
			intent.ErrValidation,
		)
	}
	if host == "*" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf(`%s: bare wildcard "*" is forbidden (C-01 / NT-12; permits arbitrary FQDNs and IP literals)`, field),
			"replace '*' with explicit hostnames or single-label *.domain wildcards",
			nil,
		)
	}
	if strings.Contains(host, "**") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: Agent Substrate ateapi/v1 rejects multi-label wildcard %q (only exact DNS or single-label *.domain is supported, ADR-013 / NT-12)", field, host),
			"replace multi-label wildcard with explicit hostnames or single-label *.domain",
			nil,
		)
	}
	// Reject CIDR literals via net/netip (handles IPv4, IPv6, and IPv4-mapped IPv6).
	if _, err := netip.ParsePrefix(host); err == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: Agent Substrate ateapi/v1 rejects CIDR literal %q in hostnames (ADR-013 / NT-12)", field, host),
			"use DNS hostnames rather than IP/CIDR literals",
			nil,
		)
	}
	// Reject raw IP addresses via net/netip (handles IPv4, IPv6, IPv4-mapped IPv6, bracketed IPv6).
	unbracketed := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if _, err := netip.ParseAddr(unbracketed); err == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: Agent Substrate ateapi/v1 rejects raw IP literal %q in hostnames (ADR-013 / NT-12)", field, host),
			"use DNS hostnames rather than IP literals",
			nil,
		)
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#@") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: host %q must be a DNS hostname, not a URL, CIDR, or path", field, host),
			"specify only the DNS hostname without scheme, path, or query",
			intent.ErrValidation,
		)
	}
	if strings.Contains(host, ":") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: host %q must not embed :port or IPv6 literal (use explicit port field)", field, host),
			"specify the hostname without ':port' and set the port field explicitly",
			intent.ErrValidation,
		)
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: host %q must not have a leading or trailing dot", field, host),
			"remove leading/trailing dots from hostname",
			intent.ErrValidation,
		)
	}
	if strings.ContainsAny(host, "?[]") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: glob characters are forbidden in host %q (C-01 / NT-12)", field, host),
			"use exact DNS hostnames or leftmost single-label *.domain",
			nil,
		)
	}
	if len(host) > 253 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: host %q exceeds maximum DNS length of 253 characters", field, host),
			"use a valid RFC 1123 DNS hostname (<= 253 chars)",
			intent.ErrValidation,
		)
	}

	isWildcard := false
	dnsName := host
	if strings.HasPrefix(host, "*.") {
		isWildcard = true
		dnsName = strings.TrimPrefix(host, "*.")
	}
	if strings.Contains(dnsName, "*") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: wildcard '*' is only permitted as a single leftmost label (*.example.com); got %q (C-01)", field, host),
			"use exact DNS hostnames or leftmost single-label *.domain",
			nil,
		)
	}

	labels := strings.Split(dnsName, ".")
	if isWildcard && len(labels) < 2 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: TLD-only wildcard %q is forbidden (C-01); require at least two labels after '*.'", field, host),
			"scope wildcard to a concrete domain such as '*.example.com'",
			nil,
		)
	}

	for _, label := range labels {
		if err := validateRFC1123DNSLabel(field, host, label); err != nil {
			return err
		}
	}

	// Reject all-numeric final label (catches malformed IPv4 lookalikes like 999.999.999.999).
	if isAllDigits(labels[len(labels)-1]) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: host %q has an all-numeric top-level label (IPv4 lookalike rejected, C-01 / NT-12)", field, host),
			"use a valid RFC 1123 DNS hostname",
			nil,
		)
	}

	return nil
}

func validateRFC1123DNSLabel(field, host, label string) error {
	if len(label) == 0 || len(label) > 63 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: host %q contains invalid DNS label %q", field, host, label),
			"each DNS label must be 1-63 lowercase RFC 1123 characters",
			intent.ErrValidation,
		)
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if c >= 'A' && c <= 'Z' {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s: host %q must be lowercase RFC 1123 DNS", field, host),
				"lowercase all characters in the hostname",
				intent.ErrValidation,
			)
		}
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isHyphen := c == '-'
		if !isLower && !isDigit && !isHyphen {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s: host %q contains invalid DNS character %q", field, host, c),
				"use only lowercase letters, digits, and interior hyphens",
				intent.ErrValidation,
			)
		}
		if isHyphen && (i == 0 || i == len(label)-1) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s: host %q label %q must not start or end with a hyphen", field, host, label),
				"remove leading or trailing hyphens from DNS labels",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

type normalizedAllowRule struct {
	host     string
	port     int32
	protocol string
}

func buildCredentialEffects(
	desired *intent.OpenClawIntent,
	secretNamespace string,
	allowRules []normalizedAllowRule,
	seenHostPort map[string]string,
) (map[string][]ReplaceHeader, []normalizedAllowRule, error) {
	effects := make(map[string][]ReplaceHeader)
	var extraExact []normalizedAllowRule
	if desired == nil || len(desired.Credentials) == 0 {
		return effects, nil, nil
	}

	// Sort credentials by name for deterministic effect ordering.
	creds := slices.Clone(desired.Credentials)
	slices.SortFunc(creds, func(a, b intent.CredentialIntent) int {
		return strings.Compare(a.Name, b.Name)
	})

	for _, cred := range creds {
		if cred.Expose != intent.CredentialExposeMediated {
			continue
		}
		// The secret namespace is pinned to the workload namespace. An empty workload
		// namespace canonicalizes to "default", which the credential backend forbids
		// (C-05: namespace-policy grants are namespace-granular), so reject it here
		// instead of emitting an ate-secret://.../default/... URI.
		if strings.TrimSpace(secretNamespace) == "" || strings.EqualFold(strings.TrimSpace(secretNamespace), "default") {
			return nil, nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("mediated credential %q requires a dedicated workload namespace: secret namespace %q is forbidden (C-05; an empty namespace defaults to \"default\")", cred.Name, "default"),
				"set metadata.namespace to a dedicated tenant namespace (not empty and not 'default')",
				backend.ErrPolicyViolation,
			)
		}
		if cred.Inject == nil {
			return nil, nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("mediated credential %q missing inject configuration", cred.Name),
				"configure inject.location=header with a valid RFC 7230 header name",
				intent.ErrValidation,
			)
		}
		loc := strings.ToLower(strings.TrimSpace(cred.Inject.Location))
		if loc != "header" {
			return nil, nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("Agent Substrate ateapi/v1 HttpRuleEffects only supports header injection (replaceHeaders), not %q for credential %q (ADR-009 / NT-12)", cred.Inject.Location, cred.Name),
				`set inject.location to "header"`,
				nil,
			)
		}
		if !k8sSecretNameRe.MatchString(cred.SecretName) || !k8sSecretKeyRe.MatchString(cred.SecretKey) {
			return nil, nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("credential %q has invalid secretRef %q/%q", cred.Name, cred.SecretName, cred.SecretKey),
				"use valid Kubernetes Secret name and key identifiers",
				intent.ErrValidation,
			)
		}

		rh := ReplaceHeader{
			Header:        cred.Inject.Header,
			Prefix:        cred.Inject.Prefix,
			CredentialURI: fmt.Sprintf("%s%s/%s/%s", CredentialProviderURIScheme, secretNamespace, cred.SecretName, cred.SecretKey),
		}
		if err := validateReplaceHeader("spec.credentials."+cred.Name, rh); err != nil {
			return nil, nil, err
		}

		if len(cred.Hosts) == 0 {
			return nil, nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("mediated credential %q declares no hosts (credential would be silently dropped)", cred.Name),
				"list the exact hosts that receive the mediated credential under spec.credentials[].hosts",
				intent.ErrValidation,
			)
		}
		for _, h := range cred.Hosts {
			host := strings.ToLower(strings.TrimSpace(h))
			if err := validatePortableHostname("spec.credentials."+cred.Name+".hosts", host); err != nil {
				return nil, nil, err
			}

			// Classify every allow rule that can carry traffic for host. At atenet-egress
			// an exact host rule shadows a wildcard rule on the same port.
			var exactMatches []normalizedAllowRule
			var wildcardMatches []normalizedAllowRule
			exactProto := make(map[int32]string)
			var unboundPorts []int32
			matchedTLSOnly := false
			for _, ar := range allowRules {
				if ar.host != host {
					continue
				}
				exactProto[ar.port] = ar.protocol
				if ar.protocol == ProtocolHTTP || ar.protocol == ProtocolHTTPS {
					exactMatches = append(exactMatches, ar)
				} else {
					matchedTLSOnly = true
					unboundPorts = append(unboundPorts, ar.port)
				}
			}
			for _, ar := range allowRules {
				if ar.host == host || !hostMatchesAllowPattern(host, ar.host) {
					continue
				}
				if _, shadowed := exactProto[ar.port]; shadowed {
					continue
				}
				if ar.protocol == ProtocolHTTP || ar.protocol == ProtocolHTTPS {
					wildcardMatches = append(wildcardMatches, ar)
				} else {
					matchedTLSOnly = true
					unboundPorts = append(unboundPorts, ar.port)
				}
			}

			if len(exactMatches) == 0 && len(wildcardMatches) == 0 {
				if matchedTLSOnly {
					return nil, nil, backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentNetworkPolicy,
						backend.ErrorCodeCapabilityUnsupported,
						fmt.Sprintf("credential %q host %q is only allowed via opaque protocol 'tls'; mediated credential injection requires 'http' or 'https' (ADR-009 / NT-12)", cred.Name, host),
						"change the allow rule protocol to 'https' or 'http' for mediated credential injection",
						nil,
					)
				}
				return nil, nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodeCapabilityUnsupported,
					fmt.Sprintf("credential %q host %q is not covered by any HTTP/HTTPS rule in spec.network.allow (refusing implicit egress widening, ADR-009 / NT-12)", cred.Name, host),
					"explicitly allow the host with protocol 'https' or 'http' under spec.network.allow",
					nil,
				)
			}

			// Partial binding: host stays reachable on some port where the credential
			// would never be injected. Fail closed instead of silently binding a subset.
			if len(unboundPorts) > 0 {
				slices.Sort(unboundPorts)
				return nil, nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q host %q is also reachable via opaque 'tls' on port(s) %v where the credential cannot be injected (partial credential binding)", cred.Name, host, unboundPorts),
					"use https or http on every port that reaches the mediated credential host, or remove the tls rule",
					intent.ErrValidation,
				)
			}
			if len(exactMatches) > 0 && len(wildcardMatches) > 0 {
				var ports []int32
				for _, ar := range wildcardMatches {
					ports = append(ports, ar.port)
				}
				slices.Sort(ports)
				return nil, nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q host %q is bound only on its exact allow rule port(s) but remains reachable via wildcard %q on port(s) %v without injection (partial credential binding)", cred.Name, host, wildcardMatches[0].host, ports),
					"declare an exact allow rule for the credential host on every port its wildcard allows, or narrow the wildcard rule",
					intent.ErrValidation,
				)
			}

			if len(exactMatches) > 0 {
				for _, ar := range exactMatches {
					if err := addEffect(effects, ruleKeyOf(ar), rh); err != nil {
						return nil, nil, err
					}
				}
				continue
			}

			// Credential host is narrower than a wildcard allow rule (*.domain):
			// materialize an exact host rule with the same port/protocol so only
			// host receives the injected credential (NT-08).
			for _, ar := range wildcardMatches {
				hpKey := fmt.Sprintf("%s:%d", host, ar.port)
				if existing, exists := seenHostPort[hpKey]; exists && existing != ar.protocol {
					// e.g. *.github.com:443 (https) + api.github.com:443 (tls): the exact
					// tls rule wins at atenet-egress and the credential could never be injected.
					return nil, nil, backend.NewError(
						intent.TargetKubernetes,
						backend.ComponentNetworkPolicy,
						backend.ErrorCodePolicyViolation,
						fmt.Sprintf("credential %q host %q port %d conflicts: wildcard %q uses protocol %q but %q:%d is already declared with protocol %q", cred.Name, host, ar.port, ar.host, ar.protocol, host, ar.port, existing),
						"use a single protocol (https or http) for the credential host:port",
						intent.ErrValidation,
					)
				}
				if _, exists := seenHostPort[hpKey]; !exists {
					seenHostPort[hpKey] = ar.protocol
					extraExact = append(extraExact, normalizedAllowRule{
						host:     host,
						port:     ar.port,
						protocol: ar.protocol,
					})
				}
				if err := addEffect(effects, fmt.Sprintf("%s:%d:%s", host, ar.port, ar.protocol), rh); err != nil {
					return nil, nil, err
				}
			}
		}
	}

	// Parity with the credential backend (W4-P07): an exact host rule shadows a
	// covering wildcard rule on the same port at atenet-egress, so a mediated
	// wildcard credential must be copied onto every covered exact http/https rule.
	// A covered exact rule with a different protocol (e.g. opaque tls) would
	// silently drop the credential and is rejected.
	all := append(slices.Clone(allowRules), extraExact...)
	for _, w := range all {
		if !strings.HasPrefix(w.host, "*.") {
			continue
		}
		wEffects := slices.Clone(effects[ruleKeyOf(w)])
		if len(wEffects) == 0 {
			continue
		}
		for _, e := range all {
			if strings.HasPrefix(e.host, "*.") || e.port != w.port || !hostMatchesAllowPattern(e.host, w.host) {
				continue
			}
			if e.protocol != w.protocol {
				return nil, nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("exact %s rule %q:%d shadows mediated wildcard %s rule %q:%d and would silently drop credential injection", e.protocol, e.host, e.port, w.protocol, w.host, w.port),
					"use the same http/https protocol as the mediated wildcard rule, or remove the exact rule",
					backend.ErrPolicyViolation,
				)
			}
			for _, rh := range wEffects {
				if err := addEffect(effects, ruleKeyOf(e), rh); err != nil {
					return nil, nil, err
				}
			}
		}
	}
	return effects, extraExact, nil
}

func ruleKeyOf(r normalizedAllowRule) string {
	return fmt.Sprintf("%s:%d:%s", r.host, r.port, r.protocol)
}

// addEffect appends rh to effects[key], deduplicating identical bindings and
// failing with ErrConflict when the same header is bound to a different
// credential or prefix on the same rule (credential backend parity).
func addEffect(effects map[string][]ReplaceHeader, key string, rh ReplaceHeader) error {
	for _, ex := range effects[key] {
		if !strings.EqualFold(ex.Header, rh.Header) {
			continue
		}
		if ex.CredentialURI == rh.CredentialURI && ex.Prefix == rh.Prefix {
			return nil
		}
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeConflict,
			fmt.Sprintf("conflicting mediated replaceHeaders for header %q on %s", rh.Header, key),
			"bind at most one credential per HTTP header on a given destination host and port",
			backend.ErrConflict,
		)
	}
	effects[key] = append(effects[key], rh)
	return nil
}

func validateReplaceHeader(field string, rh ReplaceHeader) error {
	if !rfc7230TokenRe.MatchString(rh.Header) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: invalid RFC 7230 HTTP header name %q (C-01)", field, rh.Header),
			"use a valid RFC 7230 header token (e.g. Authorization, X-API-Key)",
			intent.ErrValidation,
		)
	}
	if hasControlChars(rh.Prefix) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: header prefix must not contain control characters (C-01)", field),
			"remove CR/LF or control characters from inject.prefix",
			intent.ErrValidation,
		)
	}
	if !strings.HasPrefix(rh.CredentialURI, CredentialProviderURIScheme) || hasControlChars(rh.CredentialURI) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: invalid credentialUri %q (must use %s)", field, rh.CredentialURI, CredentialProviderURIScheme),
			"reference secrets strictly via k8s-credential-provider ate-secret://k8s.io/default/<ns>/<secret>/<key> URIs",
			intent.ErrValidation,
		)
	}
	return nil
}

func hostMatchesAllowPattern(host, pattern string) bool {
	if host == pattern {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := pattern[1:] // ".example.com"
	if !strings.HasSuffix(host, suffix) {
		return false
	}
	prefix := strings.TrimSuffix(host, suffix)
	return prefix != "" && !strings.Contains(prefix, ".") && !strings.Contains(prefix, "*")
}

type providerUpstreamTarget struct {
	provider        intent.ModelProvider
	host            string
	isVertexPattern bool
	display         string
}

func isGatewayMediated(desired *intent.OpenClawIntent) bool {
	if desired == nil {
		return false
	}
	if desired.Model.Gateway.Required || len(desired.Model.GatewayCredentials) > 0 {
		return true
	}
	for _, c := range desired.Credentials {
		if c.Expose == intent.CredentialExposeGateway {
			return true
		}
	}
	return false
}

func extractCustomBaseHost(rawBaseURL string) (string, error) {
	trimmed := strings.TrimSpace(rawBaseURL)
	if trimmed == "" {
		return "", nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", err
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return "", fmt.Errorf("missing host in baseURL %q", rawBaseURL)
	}
	return host, nil
}

func collectActiveProviderUpstreams(
	primary intent.ModelProvider,
	fallbacks []intent.ModelFallbackIntent,
	creds []intent.CredentialIntent,
	customHost string,
) []providerUpstreamTarget {
	seen := make(map[intent.ModelProvider]struct{}, 1+len(fallbacks)+len(creds))
	var targets []providerUpstreamTarget

	add := func(p intent.ModelProvider) {
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		if u, ok := providerUpstream(p, customHost); ok {
			targets = append(targets, u)
		}
	}

	add(primary)
	for _, fb := range fallbacks {
		add(fb.Provider)
	}
	for _, c := range creds {
		if c.Expose != intent.CredentialExposeGateway {
			continue
		}
		if p, ok := providerFromCredentialName(c.Name); ok {
			add(p)
		}
	}
	return targets
}

func providerFromCredentialName(name string) (intent.ModelProvider, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case string(intent.ModelProviderAnthropic):
		return intent.ModelProviderAnthropic, true
	case string(intent.ModelProviderOpenAI):
		return intent.ModelProviderOpenAI, true
	case string(intent.ModelProviderGemini):
		return intent.ModelProviderGemini, true
	case string(intent.ModelProviderVertex):
		return intent.ModelProviderVertex, true
	case string(intent.ModelProviderCustom):
		return intent.ModelProviderCustom, true
	default:
		return "", false
	}
}

func providerUpstream(p intent.ModelProvider, customHost string) (providerUpstreamTarget, bool) {
	switch p {
	case intent.ModelProviderAnthropic:
		return providerUpstreamTarget{provider: p, host: "api.anthropic.com", display: "api.anthropic.com"}, true
	case intent.ModelProviderOpenAI:
		return providerUpstreamTarget{provider: p, host: "api.openai.com", display: "api.openai.com"}, true
	case intent.ModelProviderGemini:
		return providerUpstreamTarget{provider: p, host: "generativelanguage.googleapis.com", display: "generativelanguage.googleapis.com"}, true
	case intent.ModelProviderVertex:
		return providerUpstreamTarget{provider: p, isVertexPattern: true, display: "*-aiplatform.googleapis.com"}, true
	case intent.ModelProviderCustom:
		if customHost == "" {
			return providerUpstreamTarget{}, false
		}
		return providerUpstreamTarget{provider: p, host: customHost, display: customHost}, true
	default:
		return providerUpstreamTarget{}, false
	}
}

func allowHostCoversUpstream(rawRuleHost string, up providerUpstreamTarget) bool {
	ruleHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawRuleHost)), ".")
	if ruleHost == "" {
		return false
	}
	if ruleHost == "*" || ruleHost == "**" {
		return true
	}
	if up.isVertexPattern {
		return allowHostCoversVertex(ruleHost)
	}
	return allowHostCoversConcreteHost(ruleHost, up.host)
}

func allowHostCoversVertex(ruleHost string) bool {
	const vertexSuffix = "-aiplatform.googleapis.com"
	if ruleHost == "aiplatform.googleapis.com" || ruleHost == "*"+vertexSuffix || ruleHost == "*aiplatform.googleapis.com" {
		return true
	}
	if strings.HasSuffix(ruleHost, vertexSuffix) {
		prefix := strings.TrimSuffix(ruleHost, vertexSuffix)
		if prefix != "" && !strings.Contains(prefix, ".") {
			return true
		}
	}
	if strings.HasPrefix(ruleHost, "*.") {
		domain := strings.TrimPrefix(ruleHost, "*.")
		return domain == "googleapis.com" || strings.HasSuffix("googleapis.com", "."+domain)
	}
	if strings.HasPrefix(ruleHost, "**.") {
		domain := strings.TrimPrefix(ruleHost, "**.")
		return domain == "googleapis.com" || strings.HasSuffix("googleapis.com", "."+domain)
	}
	return false
}

func allowHostCoversConcreteHost(ruleHost, targetHost string) bool {
	if ruleHost == targetHost {
		return true
	}
	if strings.HasPrefix(ruleHost, "*.") {
		domain := strings.TrimPrefix(ruleHost, "*.")
		return domain != "" && strings.HasSuffix(targetHost, "."+domain)
	}
	if strings.HasPrefix(ruleHost, "**.") {
		domain := strings.TrimPrefix(ruleHost, "**.")
		return domain != "" && (targetHost == domain || strings.HasSuffix(targetHost, "."+domain))
	}
	return false
}

func computePolicyDigest(policy EgressPolicy, externalPorts []int32, dnsFamily string) (string, error) {
	payload := struct {
		Policy        EgressPolicy `json:"policy"`
		ExternalPorts []int32      `json:"externalPorts"`
		DNSFamily     string       `json:"dnsFamily"`
	}{
		Policy:        policy,
		ExternalPorts: externalPorts,
		DNSFamily:     dnsFamily,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal compiled policy for digest: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func policiesEqual(a, b EgressPolicy) bool {
	ab, errA := json.Marshal(a)
	bb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		return false
	}
	return string(ab) == string(bb)
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Deterministic collision-free identifiers aligned with internal/backend/kubernetes/substrate.

// AtespaceNameForRef returns the deterministic collision-free Agent Substrate
// Atespace name for ref (matching substrate/compiler.go).
func AtespaceNameForRef(ref backend.WorkloadRef) string {
	rawNS, rawName := canonicalRefParts(ref)
	sanNS := sanitizeDNSLabel(rawNS)
	if sanNS == "" {
		sanNS = "default"
	}
	sanName := sanitizeDNSLabel(rawName)
	if sanName == "" {
		sanName = "openclaw"
	}
	base := "kc-" + sanNS + "-" + sanName
	suffix := shortHash(rawNS + "\x00" + rawName)
	return joinDNSLabelSuffix(base, suffix, 63)
}

// EgressPolicyNameForRef returns the deterministic ateapi/v1 EgressPolicy name for ref.
func EgressPolicyNameForRef(ref backend.WorkloadRef) string {
	return refScopedName("kc-egress-", ref)
}

// canonicalRefParts trims ref.Namespace/ref.Name and normalizes an empty namespace
// to "default" so every name hash helper is stable across "" and "default"
// (post-restart DeletePolicy must address resources applied with either form).
func canonicalRefParts(ref backend.WorkloadRef) (string, string) {
	ns := strings.TrimSpace(ref.Namespace)
	if ns == "" {
		ns = "default"
	}
	return ns, strings.TrimSpace(ref.Name)
}

// canonicalRefKey is the canonical tracking key for ref.
func canonicalRefKey(ref backend.WorkloadRef) string {
	ns, name := canonicalRefParts(ref)
	return ns + "\x00" + name
}

// ValidateRefIdentity fails closed unless ref's trimmed namespace (empty means
// "default") is an RFC 1123 DNS label and its trimmed name is an RFC 1123
// subdomain. This keeps tracking keys and resource names injective: refs such as
// {tenant-a, "b/c"} and {tenant-a/b, "c"} are rejected instead of colliding.
func ValidateRefIdentity(ref backend.WorkloadRef) error {
	if err := ref.Validate(); err != nil {
		return err
	}
	ns, name := canonicalRefParts(ref)
	if errs := k8svalidation.IsDNS1123Label(ns); len(errs) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("workload namespace %q is not an RFC 1123 DNS label: %s", ns, strings.Join(errs, "; ")),
			"use a valid Kubernetes namespace name",
			intent.ErrValidation,
		)
	}
	if errs := k8svalidation.IsDNS1123Subdomain(name); len(errs) > 0 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("workload name %q is not an RFC 1123 subdomain: %s", name, strings.Join(errs, "; ")),
			"use a valid Kubernetes object name",
			intent.ErrValidation,
		)
	}
	return nil
}

// refScopedName builds a <=63-char DNS label of prefix + sanitized name + hash of
// the canonical (namespace, name) pair.
func refScopedName(prefix string, ref backend.WorkloadRef) string {
	ns, name := canonicalRefParts(ref)
	return joinDNSLabelSuffix(prefix+sanitizeDNSLabelOrDefault(name, "openclaw"), shortHash(ns+"\x00"+name), 63)
}

// labelValueFor returns a Kubernetes-valid (<=63 chars, alphanumeric ends) label
// value for raw, hashing when sanitization or truncation changed it. Empty input
// yields "".
func labelValueFor(raw string) string {
	canon := strings.TrimSpace(raw)
	san := sanitizeDNSLabel(canon)
	if san == "" {
		return ""
	}
	return hashedDNSLabel(san, canon, 63)
}

// WorkerNamespaceForTenant returns the dedicated per-tenant WorkerPool namespace
// (matching substrate/compiler.go).
func WorkerNamespaceForTenant(prefix, rawTenant string) string {
	rawP := strings.TrimSpace(prefix)
	if rawP == "" {
		rawP = DefaultWorkerNamespacePrefix
	}
	sanP := sanitizeDNSLabel(rawP)
	if sanP == "" {
		sanP = DefaultWorkerNamespacePrefix
	}
	rawT := strings.TrimSpace(rawTenant)
	if rawT == "" {
		rawT = "default"
	}
	sanT := sanitizeDNSLabel(rawT)
	if sanT == "" {
		sanT = "default"
	}
	cand := sanP + "-" + sanT
	if len(cand) <= 63 && sanT == rawT && sanP == rawP {
		return cand
	}
	return joinDNSLabelSuffix(cand, shortHash(rawP+"\x00"+rawT), 63)
}

// TenantLabelValue returns the deterministic per-tenant label value (matching substrate/compiler.go).
func TenantLabelValue(rawNamespace string) string {
	raw := strings.TrimSpace(rawNamespace)
	if raw == "" {
		return "default"
	}
	san := sanitizeDNSLabel(raw)
	if san == "" {
		san = "tenant"
	}
	return hashedDNSLabel(san, raw, 63)
}

// WorkloadLabelValue returns the deterministic workload label value (matching substrate/compiler.go).
func WorkloadLabelValue(rawName string) string {
	raw := strings.TrimSpace(rawName)
	san := sanitizeDNSLabel(raw)
	if san == "" {
		san = "openclaw"
	}
	return hashedDNSLabel(san, raw, 63)
}

func hashedDNSLabel(sanitized, rawCanonical string, maxLen int) string {
	if len(sanitized) <= maxLen && sanitized == rawCanonical {
		return sanitized
	}
	return joinDNSLabelSuffix(sanitized, shortHash(rawCanonical), maxLen)
}

func joinDNSLabelSuffix(base, suffix string, maxLen int) string {
	if suffix == "" {
		return truncateDNSLabel(base, maxLen)
	}
	maxBase := maxLen - 1 - len(suffix)
	if maxBase <= 0 {
		return truncateDNSLabel(suffix, maxLen)
	}
	trimmedBase := truncateDNSLabel(base, maxBase)
	if trimmedBase == "" {
		return truncateDNSLabel(suffix, maxLen)
	}
	return trimmedBase + "-" + suffix
}

func shortHash(canonical string) string {
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:5])
}

func sanitizeDNSLabelOrDefault(raw, fallback string) string {
	s := sanitizeDNSLabel(raw)
	if s == "" {
		return fallback
	}
	return s
}

func sanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteByte(c)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func truncateDNSLabel(s string, maxLen int) string {
	if len(s) <= maxLen {
		return strings.Trim(s, "-")
	}
	return strings.TrimRight(s[:maxLen], "-")
}
