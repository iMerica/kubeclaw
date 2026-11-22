package schema

import (
	"fmt"
	"net"
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

const (
	// DefaultActionDeny is the only permitted default egress posture.
	DefaultActionDeny = "deny"

	// ProtocolHTTPS represents HTTP-over-TLS egress (default port 443).
	ProtocolHTTPS = "https"
	// ProtocolHTTP represents cleartext HTTP egress (default port 80).
	ProtocolHTTP = "http"
	// ProtocolTLS represents opaque TLS egress (explicit port required; no credential mediation).
	ProtocolTLS = "tls"

	defaultHTTPSPort int32 = 443
	defaultHTTPPort  int32 = 80
)

// NormalizedNetworkPolicy is the validated, defaulted representation of
// v1alpha1.NetworkSpec ready for downstream policy compilation and cross-checks.
type NormalizedNetworkPolicy struct {
	Default    string
	Allow      []NormalizedAllowRule
	Extensions *NormalizedExtensions
}

// NormalizedAllowRule is a validated portable egress allow rule with explicit
// protocol and TCP port.
type NormalizedAllowRule struct {
	Host     string
	Port     int32
	Protocol string
}

// NormalizedDenyRule is a validated non-portable explicit deny rule.
type NormalizedDenyRule struct {
	Host     string
	Port     int32
	Protocol string
}

// NormalizedHTTPConstraint is a validated non-portable L7 HTTP method/path constraint.
type NormalizedHTTPConstraint struct {
	Host    string
	Methods []string
	Paths   []string
}

// NormalizedExtensions holds validated non-portable network extensions.
// Always nil for Kubernetes and portable targets.
type NormalizedExtensions struct {
	Deny                 []NormalizedDenyRule
	HTTPConstraints      []NormalizedHTTPConstraint
	CIDRs                []string
	AllowWebSocketOnHTTP bool
}

// ValidateAndNormalize validates spec against portable security invariants (C-01)
// and target capabilities, returning a normalized policy with explicit defaults.
//
// An empty target defaults to TargetPortable (strictest / fail-closed).
// Schema and security-invariant violations return *ValidationError (wrapping ErrValidation).
// Non-portable Extensions on kubernetes or portable targets return *CapabilityError
// (wrapping ErrCapability).
func ValidateAndNormalize(spec v1alpha1.NetworkSpec, target v1alpha1.RuntimeTarget) (NormalizedNetworkPolicy, error) {
	if target == "" {
		target = TargetPortable
	}
	switch target {
	case v1alpha1.RuntimeTargetLocal, v1alpha1.RuntimeTargetKubernetes, TargetPortable:
	default:
		return NormalizedNetworkPolicy{}, &ValidationError{
			Field:   "spec.runtime.target",
			Message: fmt.Sprintf("unsupported runtime target %q (expected %q, %q, or %q)", target, v1alpha1.RuntimeTargetLocal, v1alpha1.RuntimeTargetKubernetes, TargetPortable),
		}
	}

	def := spec.Default
	if def == "" {
		def = DefaultActionDeny
	}
	if def != DefaultActionDeny {
		return NormalizedNetworkPolicy{}, &ValidationError{
			Field:   "spec.network.default",
			Message: fmt.Sprintf("must be %q (default-deny invariant); got %q", DefaultActionDeny, spec.Default),
		}
	}

	allow := make([]NormalizedAllowRule, 0, len(spec.Allow))
	for i, r := range spec.Allow {
		field := fmt.Sprintf("spec.network.allow[%d]", i)
		nr, err := normalizeAllowRule(field, r.Host, r.Port, r.Protocol)
		if err != nil {
			return NormalizedNetworkPolicy{}, err
		}
		allow = append(allow, nr)
	}

	norm := NormalizedNetworkPolicy{
		Default: DefaultActionDeny,
		Allow:   allow,
	}

	if hasExtensions(spec.Extensions) {
		if target == v1alpha1.RuntimeTargetKubernetes || target == TargetPortable {
			return NormalizedNetworkPolicy{}, extensionCapabilityError(target, spec.Extensions)
		}
		ext, err := normalizeExtensions(spec.Extensions)
		if err != nil {
			return NormalizedNetworkPolicy{}, err
		}
		norm.Extensions = ext
	}

	return norm, nil
}

// HostCoveredByHTTPAllow reports whether host is permitted by at least one
// normalized allow rule with protocol "http" or "https" (never "tls").
//
// Matching follows the portable single-label wildcard semantics:
//   - Exact rule "api.github.com" covers "api.github.com".
//   - Wildcard rule "*.github.com" covers "*.github.com" and single-label
//     subdomains such as "api.github.com", but does NOT cover the apex
//     ("github.com") or multi-label subdomains ("a.b.github.com").
func HostCoveredByHTTPAllow(host string, rules []NormalizedAllowRule) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" {
		return false
	}
	for _, r := range rules {
		if r.Protocol != ProtocolHTTP && r.Protocol != ProtocolHTTPS {
			continue
		}
		if hostMatchesPattern(h, r.Host) {
			return true
		}
	}
	return false
}

func hostMatchesPattern(host, pattern string) bool {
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
	if prefix == "" || strings.Contains(prefix, ".") || strings.Contains(prefix, "*") {
		return false
	}
	return true
}

func normalizeAllowRule(field, host string, port *int32, protocol string) (NormalizedAllowRule, error) {
	if err := validatePortableHost(field+".host", host); err != nil {
		return NormalizedAllowRule{}, err
	}

	proto := protocol
	if proto == "" {
		proto = ProtocolHTTPS
	}
	switch proto {
	case ProtocolHTTPS, ProtocolHTTP, ProtocolTLS:
	default:
		return NormalizedAllowRule{}, &ValidationError{
			Field:   field + ".protocol",
			Message: fmt.Sprintf("unsupported protocol %q (allowed: https, http, tls)", protocol),
		}
	}

	var resolvedPort int32
	if port == nil {
		switch proto {
		case ProtocolHTTPS:
			resolvedPort = defaultHTTPSPort
		case ProtocolHTTP:
			resolvedPort = defaultHTTPPort
		case ProtocolTLS:
			return NormalizedAllowRule{}, &ValidationError{
				Field:   field + ".port",
				Message: `port is required when protocol is "tls"`,
			}
		}
	} else {
		if *port < 1 || *port > 65535 {
			return NormalizedAllowRule{}, &ValidationError{
				Field:   field + ".port",
				Message: fmt.Sprintf("port %d out of range [1, 65535]", *port),
			}
		}
		resolvedPort = *port
	}

	return NormalizedAllowRule{
		Host:     host,
		Port:     resolvedPort,
		Protocol: proto,
	}, nil
}

// validatePortableHost enforces C-01: lowercase RFC 1123 DNS hostname or
// leftmost single-label wildcard (*.example.com). Rejects bare "*", TLD-only
// wildcards (*.com), multi-label wildcards (**.example.com), IP/CIDR literals,
// embedded :port, URLs, trailing/leading dots, uppercase, and invalid labels.
func validatePortableHost(field, host string) error {
	if host == "" {
		return &ValidationError{Field: field, Message: "host is required"}
	}
	if strings.TrimSpace(host) != host {
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q must not contain leading or trailing whitespace", host)}
	}
	if host == "*" {
		return &ValidationError{Field: field, Message: `bare wildcard "*" is forbidden (C-01)`}
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, "/?#@") {
		if _, _, err := net.ParseCIDR(host); err == nil {
			return &ValidationError{Field: field, Message: fmt.Sprintf("CIDR literal %q is forbidden in portable allow host (C-01)", host)}
		}
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q must be a DNS hostname, not a URL or path", host)}
	}
	if strings.Contains(host, ":") {
		if net.ParseIP(host) != nil {
			return &ValidationError{Field: field, Message: fmt.Sprintf("IP literal %q is forbidden in portable allow host (C-01)", host)}
		}
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q must not contain embedded :port or IPv6 literal", host)}
	}
	if net.ParseIP(host) != nil {
		return &ValidationError{Field: field, Message: fmt.Sprintf("IP literal %q is forbidden in portable allow host (C-01)", host)}
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q must not have a leading or trailing dot", host)}
	}
	if strings.Contains(host, "**") {
		return &ValidationError{Field: field, Message: fmt.Sprintf("multi-label wildcard %q is forbidden in portable allow host (C-01)", host)}
	}
	if strings.ContainsAny(host, "?[]") {
		return &ValidationError{Field: field, Message: fmt.Sprintf("glob characters are forbidden in host %q", host)}
	}
	if len(host) > 253 {
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q exceeds maximum DNS length of 253 characters", host)}
	}

	isWildcard := false
	dnsName := host
	if strings.HasPrefix(host, "*.") {
		isWildcard = true
		dnsName = strings.TrimPrefix(host, "*.")
	}
	if strings.Contains(dnsName, "*") {
		return &ValidationError{Field: field, Message: fmt.Sprintf("wildcard * is only permitted as a single leftmost label (*.example.com); got %q", host)}
	}

	labels := strings.Split(dnsName, ".")
	if isWildcard && len(labels) < 2 {
		return &ValidationError{Field: field, Message: fmt.Sprintf("TLD-only wildcard %q is forbidden (C-01); require at least two labels after *.", host)}
	}

	for _, label := range labels {
		if err := validateRFC1123Label(field, host, label); err != nil {
			return err
		}
	}

	// Reject all-numeric final label (catches malformed IPv4 lookalikes like 999.999.999.999).
	if isAllDigits(labels[len(labels)-1]) {
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q has an all-numeric top-level label", host)}
	}

	return nil
}

func validateRFC1123Label(field, host, label string) error {
	if len(label) == 0 {
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q contains an empty DNS label", host)}
	}
	if len(label) > 63 {
		return &ValidationError{Field: field, Message: fmt.Sprintf("host %q contains a label exceeding 63 characters", host)}
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isHyphen := c == '-'
		if c >= 'A' && c <= 'Z' {
			return &ValidationError{Field: field, Message: fmt.Sprintf("host %q must be lowercase RFC 1123 DNS", host)}
		}
		if !isLower && !isDigit && !isHyphen {
			return &ValidationError{Field: field, Message: fmt.Sprintf("host %q contains invalid DNS character %q", host, c)}
		}
		if isHyphen && (i == 0 || i == len(label)-1) {
			return &ValidationError{Field: field, Message: fmt.Sprintf("host %q label %q must not start or end with a hyphen", host, label)}
		}
	}
	return nil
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

func hasExtensions(ext *v1alpha1.NetworkExtensions) bool {
	if ext == nil {
		return false
	}
	return len(ext.Deny) > 0 ||
		len(ext.HTTPConstraints) > 0 ||
		len(ext.CIDRs) > 0 ||
		ext.AllowWebSocketOnHTTP
}

func extensionCapabilityError(target v1alpha1.RuntimeTarget, ext *v1alpha1.NetworkExtensions) error {
	switch {
	case len(ext.Deny) > 0:
		return &CapabilityError{
			Target:  target,
			Field:   "spec.network.extensions.deny",
			Message: "explicit deny rules are non-portable and unsupported on this target",
		}
	case len(ext.HTTPConstraints) > 0:
		return &CapabilityError{
			Target:  target,
			Field:   "spec.network.extensions.httpConstraints",
			Message: "HTTP method/path constraints are non-portable and unsupported on this target",
		}
	case len(ext.CIDRs) > 0:
		return &CapabilityError{
			Target:  target,
			Field:   "spec.network.extensions.cidrs",
			Message: "CIDR egress rules are non-portable and unsupported on this target",
		}
	case ext.AllowWebSocketOnHTTP:
		return &CapabilityError{
			Target:  target,
			Field:   "spec.network.extensions.allowWebSocketOnHTTP",
			Message: `WebSocket upgrades over http/https are non-portable and unsupported on this target (use protocol: "tls")`,
		}
	default:
		return &CapabilityError{
			Target:  target,
			Field:   "spec.network.extensions",
			Message: "network extensions are non-portable and unsupported on this target",
		}
	}
}

func normalizeExtensions(ext *v1alpha1.NetworkExtensions) (*NormalizedExtensions, error) {
	out := &NormalizedExtensions{
		AllowWebSocketOnHTTP: ext.AllowWebSocketOnHTTP,
	}

	if len(ext.Deny) > 0 {
		out.Deny = make([]NormalizedDenyRule, 0, len(ext.Deny))
		for i, d := range ext.Deny {
			field := fmt.Sprintf("spec.network.extensions.deny[%d]", i)
			nr, err := normalizeAllowRule(field, d.Host, d.Port, d.Protocol)
			if err != nil {
				return nil, err
			}
			out.Deny = append(out.Deny, NormalizedDenyRule{
				Host:     nr.Host,
				Port:     nr.Port,
				Protocol: nr.Protocol,
			})
		}
	}

	if len(ext.HTTPConstraints) > 0 {
		out.HTTPConstraints = make([]NormalizedHTTPConstraint, 0, len(ext.HTTPConstraints))
		for i, c := range ext.HTTPConstraints {
			field := fmt.Sprintf("spec.network.extensions.httpConstraints[%d]", i)
			if err := validatePortableHost(field+".host", c.Host); err != nil {
				return nil, err
			}
			if len(c.Methods) == 0 && len(c.Paths) == 0 {
				return nil, &ValidationError{
					Field:   field,
					Message: "at least one method or path must be specified",
				}
			}
			methods := make([]string, 0, len(c.Methods))
			for j, m := range c.Methods {
				if !isValidHTTPMethod(m) {
					return nil, &ValidationError{
						Field:   fmt.Sprintf("%s.methods[%d]", field, j),
						Message: fmt.Sprintf("invalid HTTP method %q (must be uppercase ASCII letters)", m),
					}
				}
				methods = append(methods, m)
			}
			paths := make([]string, 0, len(c.Paths))
			for j, p := range c.Paths {
				if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, " \t\r\n") {
					return nil, &ValidationError{
						Field:   fmt.Sprintf("%s.paths[%d]", field, j),
						Message: fmt.Sprintf("invalid HTTP path %q (must start with '/' and contain no whitespace)", p),
					}
				}
				paths = append(paths, p)
			}
			out.HTTPConstraints = append(out.HTTPConstraints, NormalizedHTTPConstraint{
				Host:    c.Host,
				Methods: methods,
				Paths:   paths,
			})
		}
	}

	if len(ext.CIDRs) > 0 {
		out.CIDRs = make([]string, 0, len(ext.CIDRs))
		for i, cidr := range ext.CIDRs {
			if _, _, err := net.ParseCIDR(cidr); err != nil {
				return nil, &ValidationError{
					Field:   fmt.Sprintf("spec.network.extensions.cidrs[%d]", i),
					Message: fmt.Sprintf("invalid CIDR %q: %v", cidr, err),
				}
			}
			out.CIDRs = append(out.CIDRs, cidr)
		}
	}

	return out, nil
}

func isValidHTTPMethod(m string) bool {
	if m == "" {
		return false
	}
	for i := 0; i < len(m); i++ {
		if m[i] < 'A' || m[i] > 'Z' {
			return false
		}
	}
	return true
}
