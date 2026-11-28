package network

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	defaultHTTPSPort int32 = 443
	defaultHTTPPort  int32 = 80
)

var (
	ruleIDRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)

	blockedCIDRPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("::/128"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("::ffff:0.0.0.0/104"),
		netip.MustParsePrefix("::ffff:127.0.0.0/104"),
		netip.MustParsePrefix("::ffff:169.254.0.0/112"),
	}
)

// ValidateHost enforces C-01 and ADR-013 hostname rules for Docker Sandboxes:
// lowercase RFC 1123 DNS hostname or leftmost single-label wildcard (*.example.com).
//
// Rejects bare "*", TLD-only wildcards (*.com), multi-label wildcards (**.domain),
// IP/CIDR literals, embedded :port, URLs, leading '-', control characters, and
// invalid DNS labels. Multi-label wildcards and IP/CIDR literals return
// backend.ErrCapabilityUnsupported (wrapping intent.ErrCapability) so callers
// fail closed consistently with NT-12.
func ValidateHost(field, host string) error {
	if host == "" {
		return validationErr(field, "host is required", "specify a lowercase RFC 1123 DNS hostname or *.example.com wildcard")
	}
	if hasControlChars(host) {
		return validationErr(field, fmt.Sprintf("host %q contains control characters (C-01)", host), "remove control characters from hostname")
	}
	if strings.TrimSpace(host) != host {
		return validationErr(field, fmt.Sprintf("host %q must not contain leading or trailing whitespace", host), "trim whitespace from hostname")
	}
	if strings.HasPrefix(host, "-") {
		return validationErr(field, fmt.Sprintf("host %q must not start with '-' (C-01)", host), "provide a valid RFC 1123 DNS hostname")
	}
	if host == "*" {
		return validationErr(field, `bare wildcard "*" is forbidden (C-01)`, "specify explicit FQDNs or leftmost single-label wildcards (*.example.com)")
	}
	if strings.Contains(host, "**") {
		return capabilityErr(
			field,
			fmt.Sprintf("multi-label wildcard %q is unsupported (only exact DNS or leftmost single-label *.domain is supported)", host),
			"replace multi-label wildcard hosts with exact FQDNs or single-label *.example.com rules",
		)
	}
	if _, _, err := net.ParseCIDR(host); err == nil {
		return capabilityErr(
			field,
			fmt.Sprintf("CIDR literal %q is unsupported in network host rules", host),
			"use DNS hostnames in spec.network.allow",
		)
	}
	if net.ParseIP(host) != nil {
		return capabilityErr(
			field,
			fmt.Sprintf("IP literal %q is unsupported in network host rules", host),
			"use DNS hostnames in spec.network.allow",
		)
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#@") {
		return validationErr(field, fmt.Sprintf("host %q must be a DNS hostname, not a URL or path", host), "provide only the DNS hostname without scheme, path, or query")
	}
	if strings.Contains(host, ":") {
		return validationErr(field, fmt.Sprintf("host %q must not contain embedded :port or IPv6 literal", host), "specify port in the rule port field rather than embedding :port in host")
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return validationErr(field, fmt.Sprintf("host %q must not have a leading or trailing dot", host), "remove leading or trailing dots from hostname")
	}
	if strings.ContainsAny(host, "?[] \t") {
		return validationErr(field, fmt.Sprintf("host %q contains forbidden glob or whitespace characters", host), "use a clean RFC 1123 DNS hostname or *.example.com wildcard")
	}
	if len(host) > 253 {
		return validationErr(field, fmt.Sprintf("host %q exceeds maximum DNS length of 253 characters", host), "use a valid DNS hostname <= 253 characters")
	}

	isWildcard := false
	dnsName := host
	if strings.HasPrefix(host, "*.") {
		isWildcard = true
		dnsName = strings.TrimPrefix(host, "*.")
	}
	if strings.Contains(dnsName, "*") {
		return capabilityErr(
			field,
			fmt.Sprintf("wildcard * is only permitted as a single leftmost label (*.example.com); got %q", host),
			"use exact hostnames or single-label *.example.com wildcards",
		)
	}

	labels := strings.Split(dnsName, ".")
	if isWildcard && len(labels) < 2 {
		return validationErr(field, fmt.Sprintf("TLD-only wildcard %q is forbidden (C-01); require at least two labels after *.", host), "narrow the wildcard to a specific domain such as *.example.com")
	}
	for _, label := range labels {
		if err := validateRFC1123Label(field, host, label); err != nil {
			return err
		}
	}
	if isAllDigits(labels[len(labels)-1]) {
		return validationErr(field, fmt.Sprintf("host %q has an all-numeric top-level label", host), "use a valid DNS hostname, not a numeric address")
	}
	return nil
}

func validateRFC1123Label(field, host, label string) error {
	if len(label) == 0 {
		return validationErr(field, fmt.Sprintf("host %q contains an empty DNS label", host), "remove consecutive dots from hostname")
	}
	if len(label) > 63 {
		return validationErr(field, fmt.Sprintf("host %q contains a DNS label exceeding 63 characters", host), "shorten DNS labels to <= 63 characters")
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isHyphen := c == '-'
		if c >= 'A' && c <= 'Z' {
			return validationErr(field, fmt.Sprintf("host %q must be lowercase RFC 1123 DNS", host), "use lowercase ASCII letters in hostnames")
		}
		if !isLower && !isDigit && !isHyphen {
			return validationErr(field, fmt.Sprintf("host %q contains invalid DNS character %q", host, c), "use only lowercase letters, digits, hyphens, and dots")
		}
		if isHyphen && (i == 0 || i == len(label)-1) {
			return validationErr(field, fmt.Sprintf("host %q label %q must not start or end with '-'", host, label), "use valid RFC 1123 DNS labels")
		}
	}
	return nil
}

// ValidateCIDR validates an opted-in CIDR prefix and blocks host loopback and
// link-local cloud metadata ranges (C-01, C-09).
func ValidateCIDR(field, raw string) (string, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || hasControlChars(raw) || strings.HasPrefix(raw, "-") {
		return "", validationErr(field, fmt.Sprintf("invalid CIDR %q (C-01)", raw), "provide a clean CIDR prefix such as 203.0.113.0/24")
	}
	pfx, err := netip.ParsePrefix(raw)
	if err != nil {
		return "", validationErr(field, fmt.Sprintf("invalid CIDR %q: %v", raw, err), "provide a valid IPv4 or IPv6 CIDR prefix")
	}
	masked := pfx.Masked()
	if masked.Bits() == 0 {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: catch-all CIDR %q is forbidden under default-deny posture", field, raw),
			"specify narrow destination prefixes instead of 0.0.0.0/0 or ::/0",
			backend.ErrPolicyViolation,
		)
	}
	for _, blocked := range blockedCIDRPrefixes {
		if blocked.Overlaps(masked) {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s: CIDR %q overlaps forbidden loopback/metadata/unspecified range %s (C-09)", field, raw, blocked),
				"remove loopback (127.0.0.0/8, ::1/128), unspecified (0.0.0.0/8, ::/128), link-local/metadata (169.254.0.0/16, fe80::/10), and IPv4-mapped IPv6 equivalents",
				backend.ErrPolicyViolation,
			)
		}
	}
	for _, blocked := range privateCIDRPrefixes {
		if blocked.Overlaps(masked) {
			return "", backend.NewError(
				intent.TargetLocal,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s: CIDR %q overlaps forbidden private/host-gateway range %s (ADR-015)", field, raw, blocked),
				"remove RFC1918 (10/8, 172.16/12, 192.168/16) and Docker Desktop host-gateway (192.168.65.0/24) CIDRs",
				backend.ErrPolicyViolation,
			)
		}
	}
	if addr := masked.Addr(); addr.Is4In6() && masked.Bits() >= 96 {
		unmapped := netip.PrefixFrom(addr.Unmap(), masked.Bits()-96).Masked()
		for _, blocked := range blockedCIDRPrefixes {
			if blocked.Overlaps(unmapped) {
				return "", backend.NewError(
					intent.TargetLocal,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("%s: IPv4-mapped CIDR %q overlaps forbidden range %s (C-09)", field, raw, blocked),
					"remove IPv4-mapped loopback, unspecified, and link-local/metadata CIDRs",
					backend.ErrPolicyViolation,
				)
			}
		}
	}
	return masked.String(), nil
}

// ValidateHTTPMethod validates an uppercase ASCII HTTP method token (C-01).
func ValidateHTTPMethod(field, method string) (string, error) {
	if method == "" || strings.TrimSpace(method) != method || hasControlChars(method) || strings.HasPrefix(method, "-") {
		return "", validationErr(field, fmt.Sprintf("invalid HTTP method %q (C-01)", method), "use uppercase ASCII HTTP methods such as GET, POST, or ANY")
	}
	for i := 0; i < len(method); i++ {
		if method[i] < 'A' || method[i] > 'Z' {
			return "", validationErr(field, fmt.Sprintf("invalid HTTP method %q (must be uppercase ASCII letters)", method), "use uppercase ASCII HTTP methods such as GET, POST, or ANY")
		}
	}
	return method, nil
}

// ValidateHTTPPath validates an HTTP path pattern for sbx L7 rules (C-01).
func ValidateHTTPPath(field, path string) (string, error) {
	if path == "" || !strings.HasPrefix(path, "/") || hasControlChars(path) || strings.ContainsAny(path, " \t\r\n") {
		return "", validationErr(field, fmt.Sprintf("invalid HTTP path %q (must start with '/' and contain no whitespace or control chars)", path), "specify a clean HTTP path beginning with '/'")
	}
	return path, nil
}

// ValidateRuleID validates an sbx policy rule identifier against a strict
// allowlist regex before passing it to sbx policy rm --id (C-01).
func ValidateRuleID(id string) error {
	if !ruleIDRegex.MatchString(id) {
		return validationErr("rule.id", fmt.Sprintf("invalid sbx rule ID %q: must match %s (C-01)", id, ruleIDRegex.String()), "ensure sbx policy ls returns clean rule identifiers")
	}
	return nil
}

func (b *Backend) validateAndCompile(desired *intent.OpenClawIntent) (compiledPolicy, error) {
	if desired == nil {
		return compiledPolicy{}, validationErr("intent", "desired intent must not be nil", "provide a normalized OpenClawIntent")
	}
	if desired.Runtime.Target != "" && desired.Runtime.Target != intent.TargetLocal {
		return compiledPolicy{}, capabilityErr(
			"spec.runtime.target",
			fmt.Sprintf("docker network policy backend only supports target %q, got %q", intent.TargetLocal, desired.Runtime.Target),
			"route kubernetes workloads to the production Kubernetes network policy backend",
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return compiledPolicy{}, err
	}

	// Mandatory default-deny invariant (ADR-013, NT-12).
	if strings.ToLower(strings.TrimSpace(desired.Network.Default)) != "deny" {
		return compiledPolicy{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("spec.network.default must be \"deny\" (default-deny invariant); got %q", desired.Network.Default),
			"set spec.network.default to 'deny' and declare explicit allow rules",
			backend.ErrPolicyViolation,
		)
	}

	// Enforce C-09 strict inner-Host parity gate before compiling or mutating sbx.
	if err := b.checkParityRequirement(); err != nil {
		return compiledPolicy{}, err
	}

	// Validate C-02: direct model provider upstream egress is forbidden while gateway mediation is active.
	c02Warnings, err := validateDirectModelEgressC02(desired)
	if err != nil {
		return compiledPolicy{}, err
	}

	// Validate non-portable extensions fail-closed unless explicitly opted in.
	ext := desired.Network.Extensions
	if ext != nil {
		if len(ext.Deny) > 0 && !b.cfg.EnableExplicitDeny {
			return compiledPolicy{}, capabilityErr(
				"spec.network.extensions.deny",
				"explicit deny rules are disabled on this local network backend (portable intersection mode)",
				"remove spec.network.extensions.deny or enable explicit deny support on the local backend",
			)
		}
		if len(ext.HTTPConstraints) > 0 && !b.cfg.EnableHTTPConstraints {
			return compiledPolicy{}, capabilityErr(
				"spec.network.extensions.httpConstraints",
				"HTTP method/path constraints are unsupported on this backend configuration",
				"remove spec.network.extensions.httpConstraints for portable deployment across backends",
			)
		}
		if len(ext.CIDRs) > 0 && !b.cfg.EnableCIDRs {
			return compiledPolicy{}, capabilityErr(
				"spec.network.extensions.cidrs",
				"CIDR egress rules are unsupported on this backend configuration",
				"remove spec.network.extensions.cidrs and declare DNS hostnames in spec.network.allow",
			)
		}
		if ext.AllowWebSocketOnHTTP {
			if b.cfg.HTTPSInspection == HTTPSInspectionL7MITM {
				return compiledPolicy{}, capabilityErr(
					"spec.network.extensions.allowWebSocketOnHTTP",
					"WebSocket upgrades over http/https are unsupported under L7 TLS MITM mode",
					"set allowWebSocketOnHTTP to false and declare WebSocket endpoints with protocol: \"tls\" and an explicit port",
				)
			}
			return compiledPolicy{}, capabilityErr(
				"spec.network.extensions.allowWebSocketOnHTTP",
				"WebSocket upgrades over http/https are unsupported (non-portable and incompatible with MITM credential/L7 rules)",
				"set allowWebSocketOnHTTP to false and declare WebSocket endpoints with protocol: \"tls\" and an explicit port",
			)
		}
	}

	// Index opted-in HTTP constraints by host (if enabled).
	constraintsByHost := make(map[string][]intent.NetworkHTTPConstraintIntent)
	if ext != nil && len(ext.HTTPConstraints) > 0 {
		for i, c := range ext.HTTPConstraints {
			field := fmt.Sprintf("spec.network.extensions.httpConstraints[%d]", i)
			if err := ValidateHost(field+".host", c.Host); err != nil {
				return compiledPolicy{}, err
			}
			if len(c.Methods) == 0 && len(c.Paths) == 0 {
				return compiledPolicy{}, validationErr(field, "at least one method or path must be specified", "provide HTTP methods and/or paths")
			}
			methods := make([]string, 0, len(c.Methods))
			for j, m := range c.Methods {
				vm, err := ValidateHTTPMethod(fmt.Sprintf("%s.methods[%d]", field, j), m)
				if err != nil {
					return compiledPolicy{}, err
				}
				methods = append(methods, vm)
			}
			paths := make([]string, 0, len(c.Paths))
			for j, p := range c.Paths {
				vp, err := ValidateHTTPPath(fmt.Sprintf("%s.paths[%d]", field, j), p)
				if err != nil {
					return compiledPolicy{}, err
				}
				paths = append(paths, vp)
			}
			constraintsByHost[c.Host] = append(constraintsByHost[c.Host], intent.NetworkHTTPConstraintIntent{
				Host:    c.Host,
				Methods: methods,
				Paths:   paths,
			})
		}
	}

	// Compile allow rules with mandatory explicit <host>:<port> (C-01 / ADR-013).
	ruleMap := make(map[sbxRuleKey]sbxRuleSpec)
	seenAllowLogical := make(map[string]struct{})
	seenHTTPAllowedHosts := make(map[string]struct{})
	seenAllowResources := make(map[string]struct{})
	hasHTTPOrHTTPS := false
	hasTLS := false
	var resolveNames []string

	for i, raw := range desired.Network.Allow {
		field := fmt.Sprintf("spec.network.allow[%d]", i)
		if raw.PortExplicit && raw.Port == 0 {
			return compiledPolicy{}, validationErr(field+".port", "port 0 out of range [1, 65535]", "specify a valid TCP port in range 1..65535")
		}
		host, port, proto, err := validateAndNormalizeRule(field, raw.Host, raw.Port, raw.Protocol)
		if err != nil {
			return compiledPolicy{}, err
		}
		if isHostAliasDomain(host) {
			return compiledPolicy{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s: host %q reaches the sandbox host; host ports are never user-allowable", field, host),
				"remove the rule; the browser broker allow rule is derived from the tools manager",
				backend.ErrPolicyViolation,
			)
		}
		resolveNames = append(resolveNames, rebindingCheckName(host))
		resource := formatExplicitHostPort(host, port)
		logicalKey := fmt.Sprintf("%s|%d|%s", host, port, proto)
		seenAllowLogical[logicalKey] = struct{}{}
		seenAllowResources[resource] = struct{}{}

		if proto == "http" || proto == "https" {
			hasHTTPOrHTTPS = true
			seenHTTPAllowedHosts[host] = struct{}{}
		}
		if proto == "tls" {
			hasTLS = true
		}

		// Protocol tls is opaque TLS passthrough — NEVER attach L7 HTTP constraints or MITM flags.
		if proto == "tls" {
			if _, hasConstraint := constraintsByHost[host]; hasConstraint {
				return compiledPolicy{}, capabilityErr(
					field,
					fmt.Sprintf("HTTP constraints cannot be attached to opaque protocol \"tls\" host %q", host),
					"use protocol \"https\" for HTTP-over-TLS constraints or remove httpConstraints for tls passthrough hosts",
				)
			}
			key := sbxRuleKey{Decision: "allow", Resource: resource}
			ruleMap[key] = sbxRuleSpec{Key: key, Protocol: proto}
			continue
		}

		// Apply explicit HTTP constraints when enabled and declared for this host.
		if hostConstraints := constraintsByHost[host]; len(hostConstraints) > 0 {
			for _, hc := range hostConstraints {
				methods := hc.Methods
				if len(methods) == 0 {
					methods = []string{"ANY"}
				}
				paths := hc.Paths
				if len(paths) == 0 {
					paths = []string{"/**"}
				}
				for _, m := range methods {
					for _, p := range paths {
						key := sbxRuleKey{
							Decision: "allow",
							Resource: resource,
							Method:   m,
							Path:     p,
						}
						ruleMap[key] = sbxRuleSpec{Key: key, Protocol: proto}
					}
				}
			}
			continue
		}

		// Standard portable http/https rule: apply configured HTTPSInspectionMode (C-09).
		key := sbxRuleKey{Decision: "allow", Resource: resource}
		if b.cfg.HTTPSInspection == HTTPSInspectionL7MITM {
			key.Method = "ANY"
			key.Path = "/**"
		}
		ruleMap[key] = sbxRuleSpec{Key: key, Protocol: proto}
	}

	// Browser broker: one exact host-side allow rule, only when tools.browser is on.
	// With no source configured, no rule is emitted (the broker stays denied) and a warning is
	// reported; a configured source that errors or returns an invalid endpoint fails closed.
	brokerRules := 0
	var brokerWarning string
	if desired.Tools.Browser {
		if b.cfg.BrowserBrokerEndpointFunc == nil {
			brokerWarning = "tools.browser is enabled but no browser broker endpoint source is configured; host broker egress stays denied"
		} else {
			key, err := b.compileBrokerRule(backend.WorkloadRefFromIntent(desired))
			if err != nil {
				return compiledPolicy{}, err
			}
			ruleMap[key] = sbxRuleSpec{Key: key, Protocol: "http"}
			brokerRules = 1
		}
	}

	// Ensure every opted-in HTTP constraint matched an http/https allow rule (never silently drop).
	for host := range constraintsByHost {
		if _, ok := seenHTTPAllowedHosts[host]; !ok {
			return compiledPolicy{}, validationErr(
				"spec.network.extensions.httpConstraints",
				fmt.Sprintf("HTTP constraint host %q does not match any http/https rule in spec.network.allow", host),
				"declare an http or https allow rule for the constrained host or remove the unused constraint",
			)
		}
	}

	// Compile opted-in explicit deny rules (always explicit <host>:<port>).
	seenDenyLogical := make(map[string]struct{})
	if ext != nil && len(ext.Deny) > 0 {
		for i, raw := range ext.Deny {
			field := fmt.Sprintf("spec.network.extensions.deny[%d]", i)
			if raw.PortExplicit && raw.Port == 0 {
				return compiledPolicy{}, validationErr(field+".port", "port 0 out of range [1, 65535]", "specify a valid TCP port in range 1..65535")
			}
			host, port, proto, err := validateAndNormalizeRule(field, raw.Host, raw.Port, raw.Protocol)
			if err != nil {
				return compiledPolicy{}, err
			}
			resource := formatExplicitHostPort(host, port)
			if _, collides := seenAllowResources[resource]; collides {
				return compiledPolicy{}, backend.NewError(
					intent.TargetLocal,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodeConflict,
					fmt.Sprintf("%s: explicit deny rule for %q conflicts with same-scope allow rule in spec.network.allow (W0-P03)", field, resource),
					"remove the conflicting allow rule or narrow wildcard allow with a more specific deny rule",
					backend.ErrConflict,
				)
			}
			seenDenyLogical[fmt.Sprintf("%s|%d|%s", host, port, proto)] = struct{}{}
			key := sbxRuleKey{Decision: "deny", Resource: resource}
			ruleMap[key] = sbxRuleSpec{Key: key, Protocol: proto}
		}
	}

	// Compile opted-in CIDR allow rules (loopback/metadata blocked).
	cidrCount := 0
	if ext != nil && len(ext.CIDRs) > 0 {
		seenCIDRs := make(map[string]struct{}, len(ext.CIDRs))
		for i, rawCIDR := range ext.CIDRs {
			field := fmt.Sprintf("spec.network.extensions.cidrs[%d]", i)
			cidr, err := ValidateCIDR(field, rawCIDR)
			if err != nil {
				return compiledPolicy{}, err
			}
			if _, dup := seenCIDRs[cidr]; dup {
				continue
			}
			seenCIDRs[cidr] = struct{}{}
			cidrCount++
			key := sbxRuleKey{Decision: "allow", Resource: cidr}
			ruleMap[key] = sbxRuleSpec{Key: key, Protocol: "cidr"}
		}
	}

	// Sort compiled rules deterministically.
	rules := make([]sbxRuleSpec, 0, len(ruleMap))
	for _, spec := range ruleMap {
		rules = append(rules, spec)
	}
	slices.SortFunc(rules, func(a, b sbxRuleSpec) int {
		return compareRuleKey(a.Key, b.Key)
	})

	warnings := append([]string(nil), c02Warnings...)
	if brokerWarning != "" {
		warnings = append(warnings, brokerWarning)
	}
	if hasHTTPOrHTTPS {
		switch b.cfg.HTTPSInspection {
		case HTTPSInspectionForwardBypass:
			warnings = append(warnings,
				"sbx forward-bypass mode active (InnerHostVerification=false): TLS is not decrypted on plain https rules, so inner HTTP Host headers, cleartext keep-alive requests, and shared-IP unnamed-host tunnels are not inspected; enable HTTPSInspectionL7MITM for strict inner-Host parity with production atenet-egress (C-09)",
			)
		case HTTPSInspectionL7MITM:
			warnings = append(warnings,
				"sbx L7 MITM mode active (--method ANY --path /**): inner HTTP Host headers are verified via Docker Sandboxes Proxy CA; transparent (--noproxy '*') clients are blocked by sbx (W0-P03)",
			)
		}
	}
	if hasTLS {
		warnings = append(warnings,
			"protocol: tls rules use opaque TLS passthrough (SNI/IP only; inner HTTP Host inspection and credential mediation do not apply)",
		)
	}

	return compiledPolicy{
		sandboxName:      sandboxName,
		rules:            rules,
		allowedRuleCount: len(seenAllowLogical) + cidrCount + brokerRules,
		deniedRuleCount:  len(seenDenyLogical),
		warnings:         warnings,
		resolveNames:     dedupSorted(resolveNames),
	}, nil
}

func validateAndNormalizeRule(field, rawHost string, rawPort int32, rawProto string) (host string, port int32, proto string, err error) {
	if err := ValidateHost(field+".host", rawHost); err != nil {
		return "", 0, "", err
	}

	proto = strings.ToLower(strings.TrimSpace(rawProto))
	if proto == "" {
		proto = "https"
	}
	switch proto {
	case "https", "http", "tls":
	case "udp":
		return "", 0, "", capabilityErr(
			field+".protocol",
			"UDP egress is disabled by default in sbx v0.54.0 and unsupported by portable policy (ADR-013)",
			"remove udp rules and use https, http, or tls",
		)
	case "tcp":
		return "", 0, "", capabilityErr(
			field+".protocol",
			"raw TCP protocol is unsupported by portable policy (ADR-013)",
			"use https, http, or tls with an explicit port",
		)
	default:
		return "", 0, "", capabilityErr(
			field+".protocol",
			fmt.Sprintf("unsupported protocol %q (allowed: https, http, tls)", rawProto),
			"set protocol to https, http, or tls",
		)
	}

	port = rawPort
	if port == 0 {
		switch proto {
		case "https":
			port = defaultHTTPSPort
		case "http":
			port = defaultHTTPPort
		case "tls":
			return "", 0, "", validationErr(
				field+".port",
				`explicit port is required when protocol is "tls" (ADR-013)`,
				"set an explicit TCP port in range 1..65535 for protocol: tls",
			)
		}
	}
	if port < 1 || port > 65535 {
		return "", 0, "", validationErr(
			field+".port",
			fmt.Sprintf("port %d out of range [1, 65535]", port),
			"specify a valid TCP port in range 1..65535",
		)
	}

	return rawHost, port, proto, nil
}

// validateDirectModelEgressC02 enforces Security Condition C-02:
// when gateway mediation is active for any model provider, spec.network.allow
// must not match or wildcard-cover that provider's direct upstream host unless
// unsafeAllowDirectEgress is explicitly enabled (and isolation != strict).
func validateDirectModelEgressC02(desired *intent.OpenClawIntent) ([]string, error) {
	gatewayActive := desired.Model.Gateway.Required || len(desired.Model.GatewayCredentials) > 0
	if !gatewayActive {
		for _, cred := range desired.Credentials {
			if cred.Expose == intent.CredentialExposeGateway {
				gatewayActive = true
				break
			}
		}
	}
	if !gatewayActive {
		return nil, nil
	}

	if desired.Model.Gateway.UnsafeAllowDirectEgress {
		if desired.Isolation.Level == intent.IsolationStrict {
			return nil, backend.NewError(
				intent.TargetLocal,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodePolicyViolation,
				"model.gateway.unsafeAllowDirectEgress=true is forbidden under isolation.level=strict (C-02)",
				"set unsafeAllowDirectEgress=false or use isolation.level=sandboxed",
				backend.ErrPolicyViolation,
			)
		}
		return []string{"unsafeAllowDirectEgress=true is active: direct egress to model provider upstreams is not blocked (C-02 escape hatch)"}, nil
	}

	providers := collectActiveModelProviders(desired.Model)

	var customHost string
	if rawURL := strings.TrimSpace(desired.Model.BaseURL); rawURL != "" {
		if parsed, err := url.Parse(rawURL); err == nil {
			customHost = strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
		}
	}
	if slices.Contains(providers, intent.ModelProviderCustom) && customHost == "" {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"model.baseURL must contain a valid non-empty hostname when custom model provider uses gateway mediation (C-02)",
			"configure a valid https:// model.baseURL so direct provider egress bypass can be enforced fail-closed",
			intent.ErrValidation,
		)
	}

	for _, rule := range desired.Network.Allow {
		for _, prov := range providers {
			if covered, upstream := hostCoversModelUpstream(rule.Host, prov, customHost); covered {
				return nil, backend.NewError(
					intent.TargetLocal,
					backend.ComponentNetworkPolicy,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf(
						"spec.network.allow host %q covers active gateway-mediated model provider %q upstream %q (C-02)",
						rule.Host, prov, upstream,
					),
					fmt.Sprintf("remove %q from spec.network.allow so model traffic routes exclusively through the model gateway", rule.Host),
					backend.ErrPolicyViolation,
				)
			}
		}
	}
	return nil, nil
}

func collectActiveModelProviders(m intent.ModelIntent) []intent.ModelProvider {
	seen := make(map[intent.ModelProvider]struct{}, 1+len(m.Fallbacks))
	var out []intent.ModelProvider
	add := func(p intent.ModelProvider) {
		if p == "" {
			return
		}
		if _, ok := seen[p]; ok {
			return
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	add(m.Provider)
	for _, fb := range m.Fallbacks {
		add(fb.Provider)
	}
	return out
}

func hostCoversModelUpstream(rawRuleHost string, provider intent.ModelProvider, customHost string) (bool, string) {
	ruleHost := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawRuleHost)), ".")
	if ruleHost == "" {
		return false, ""
	}
	switch provider {
	case intent.ModelProviderAnthropic:
		return hostCoversConcrete(ruleHost, "api.anthropic.com"), "api.anthropic.com"
	case intent.ModelProviderOpenAI:
		return hostCoversConcrete(ruleHost, "api.openai.com"), "api.openai.com"
	case intent.ModelProviderGemini:
		return hostCoversConcrete(ruleHost, "generativelanguage.googleapis.com"), "generativelanguage.googleapis.com"
	case intent.ModelProviderVertex:
		return hostCoversVertexUpstream(ruleHost), "*-aiplatform.googleapis.com"
	case intent.ModelProviderCustom:
		if customHost == "" {
			return false, ""
		}
		return hostCoversConcrete(ruleHost, customHost), customHost
	default:
		return false, ""
	}
}

func hostCoversConcrete(ruleHost, target string) bool {
	if ruleHost == "*" || ruleHost == "**" || ruleHost == target {
		return true
	}
	if strings.HasPrefix(ruleHost, "*.") {
		domain := strings.TrimPrefix(ruleHost, "*.")
		return domain != "" && strings.HasSuffix(target, "."+domain)
	}
	if strings.HasPrefix(ruleHost, "**.") {
		domain := strings.TrimPrefix(ruleHost, "**.")
		return domain != "" && (target == domain || strings.HasSuffix(target, "."+domain))
	}
	return false
}

func hostCoversVertexUpstream(ruleHost string) bool {
	const vertexSuffix = "-aiplatform.googleapis.com"
	if ruleHost == "*" || ruleHost == "**" || ruleHost == "aiplatform.googleapis.com" || ruleHost == "*"+vertexSuffix || ruleHost == "*aiplatform.googleapis.com" {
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

func validationErr(field, message, remediation string) error {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodePolicyViolation,
		fmt.Sprintf("%s: %s", field, message),
		remediation,
		intent.ErrValidation,
	)
}

func capabilityErr(field, message, remediation string) error {
	return backend.NewError(
		intent.TargetLocal,
		backend.ComponentNetworkPolicy,
		backend.ErrorCodeCapabilityUnsupported,
		fmt.Sprintf("%s: %s", field, message),
		remediation,
		backend.ErrCapabilityUnsupported,
	)
}

// isHostAliasDomain reports names that route to the sandbox host or loopback rather than
// the internet: Docker/Podman host aliases (any *.internal), localhost variants, and
// well-known public DNS names that resolve to loopback (rebinding helpers).
func isHostAliasDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimPrefix(host, "*.")), ".")
	if isInetAtonNumericHost(h) {
		return true
	}
	switch h {
	case "internal", "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback":
		return true
	}
	for _, suffix := range []string{".internal", ".localhost", ".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me"} {
		if strings.HasSuffix(h, suffix) {
			return true
		}
	}
	return h == "localtest.me" || h == "lvh.me"
}

var (
	hexLabelRe     = regexp.MustCompile(`^0x[0-9a-f]*$`)
	numericLabelRe = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)$`)
)

// isInetAtonNumericHost reports hosts that libc inet_aton/getaddrinfo may parse as an IPv4
// address (hex/octal/short forms such as 0x7f000001, 127.0.0.0x1, 0x7f.0x1) even though
// net.ParseIP does not. Any hex label, or all labels numeric-like, is treated as an IP literal.
func isInetAtonNumericHost(h string) bool {
	labels := strings.Split(h, ".")
	allNumeric := true
	for _, l := range labels {
		if hexLabelRe.MatchString(l) {
			return true
		}
		if !numericLabelRe.MatchString(l) {
			allNumeric = false
		}
	}
	return allNumeric
}

// compileBrokerRule resolves the per-workload broker endpoint and returns the single exact
// internal "localhost:<port>" allow rule (BrowserBrokerRuleHost; the sbx proxy evaluates
// host.docker.internal as localhost). It bypasses the user-rule denylist on purpose and is
// the only path that can emit a localhost rule. It fails closed on a source error,
// or any endpoint other than http://host.docker.internal:<port> (port 1..65535, not 9222,
// no leading zero, path, query, fragment or userinfo). The rule never carries method/path
// flags so WebSocket upgrades to the broker are not forced through L7 MITM.
func (b *Backend) compileBrokerRule(ref backend.WorkloadRef) (sbxRuleKey, error) {
	const field = "tools.browser.brokerEndpoint"
	raw, err := b.cfg.BrowserBrokerEndpointFunc(ref)
	if err != nil {
		return sbxRuleKey{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			field+": browser broker endpoint unavailable",
			"reconcile tools before applying network policy",
			backend.ErrPolicyViolation,
		)
	}
	port, err := ParseBrowserBrokerEndpoint(raw)
	if err != nil {
		return sbxRuleKey{}, validationErr(field, err.Error(), "the endpoint must be http://"+BrowserBrokerHost+":<port>")
	}
	return sbxRuleKey{Decision: "allow", Resource: formatExplicitHostPort(BrowserBrokerRuleHost, port)}, nil
}

// ParseBrowserBrokerEndpoint strictly parses http://host.docker.internal:<port> and returns the port.
func ParseBrowserBrokerEndpoint(raw string) (int32, error) {
	prefix := "http://" + BrowserBrokerHost + ":"
	if raw == "" || hasControlChars(raw) || !strings.HasPrefix(raw, prefix) {
		return 0, fmt.Errorf("browser broker endpoint must be exactly %s<port>", prefix)
	}
	ps := strings.TrimPrefix(raw, prefix)
	if ps == "" || len(ps) > 5 || !isAllDigits(ps) || ps[0] == '0' {
		return 0, fmt.Errorf("browser broker endpoint port must be a decimal 1..65535 with no path, query or leading zero")
	}
	n, err := strconv.Atoi(ps)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("browser broker endpoint port out of range")
	}
	if n == 9222 {
		return 0, fmt.Errorf("browser broker endpoint must not target raw CDP port 9222")
	}
	return int32(n), nil
}
