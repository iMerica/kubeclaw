package telemetry

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// HeaderSecretRef binds an outbound OTLP header to a Kubernetes SecretKeyRef.
// Literal token values are intentionally absent from this type.
type HeaderSecretRef struct {
	HeaderName string
	SecretName string
	SecretKey  string
	// Prefix is an optional non-secret scheme prefix such as "Bearer ".
	Prefix string
}

// ForwardConfig defines optional OTLP forwarding from the cluster collector to an
// operator-configured telemetry backend. Storage UIs (ClickStack/HyperDX) are never required.
type ForwardConfig struct {
	Enabled  bool
	Endpoint string
	Protocol string
	// AllowPlaintextNonCluster permits http:// to a non-cluster backend (explicit opt-in).
	AllowPlaintextNonCluster bool
	// InsecureSkipVerify exists only so that callers requesting it are rejected (ADR-014).
	InsecureSkipVerify bool
	// Headers are Secret-backed export headers (never literal tokens).
	Headers []HeaderSecretRef
	// BackendNamespace and BackendPodLabels scope NetworkPolicy egress to an in-cluster backend.
	// Required when Endpoint is cluster-local.
	BackendNamespace string
	BackendPodLabels map[string]string
	// BackendCIDRs identifies the allowed addresses for an external backend.
	BackendCIDRs []string
}

// ValidationOptions controls fail-closed endpoint and secret checks.
type ValidationOptions struct {
	// AllowPlaintextNonClusterHTTP permits http:// to non-cluster hosts (explicit opt-in).
	AllowPlaintextNonClusterHTTP bool
	// ClusterServiceAliases lists exact short host names ("<svc>" or "<svc>.<ns>") that the
	// operator asserts are in-cluster Services. Only "<svc>.<ns>.svc[.cluster.local]" names
	// are cluster-local without an alias. Validate with ValidateClusterServiceAliases.
	ClusterServiceAliases []string
	// ExtraSecretCanaries lists literal values that must never appear in telemetry output.
	ExtraSecretCanaries []string
}

// ParsedEndpoint contains validated components of an OTLP endpoint URL.
type ParsedEndpoint struct {
	Raw          string
	Scheme       string
	Host         string
	Port         int32
	Path         string
	ClusterLocal bool
	Plaintext    bool
}

var (
	rfc1123LabelRegex = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	rfc1035LabelRegex = regexp.MustCompile(`^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	// numericHostLabel matches labels that WHATWG/inet_aton parsers treat as IPv4 parts
	// (decimal, octal with leading zero, or 0x hex). A host whose last label is numeric
	// is an IPv4 host to browsers, Go, and libc alike, so non-canonical forms are rejected.
	numericHostLabel  = regexp.MustCompile(`^(?:0x[0-9a-f]*|[0-9]+)$`)
	rfc7230TokenRegex = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
	envVarNameRegex   = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	// collectorHeaderEnvNameRegex restricts collector env to KubeClaw header variables so that
	// process-affecting names (HTTPS_PROXY, GODEBUG, SSL_CERT_FILE, GRPC_*) cannot be set even
	// when Secret-backed and referenced by a header.
	collectorHeaderEnvNameRegex = regexp.MustCompile(`^KUBECLAW_OTLP_HEADER_[A-Z0-9_]+$`)
	sha256HexRegex              = regexp.MustCompile(`^[a-f0-9]{64}$`)
	k8sNameRegex                = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)
	secretKeyRegex              = regexp.MustCompile(`^[-._a-zA-Z0-9]{1,253}$`)

	// allowedHeaderPrefixes is the closed set of auth-scheme prefixes. A free-form prefix
	// could smuggle a literal credential next to the Secret reference.
	allowedHeaderPrefixes = []string{"Bearer ", "Basic ", "ApiKey ", "Api-Key ", "Token ", "Splunk "}

	// Secret and placeholder token patterns prohibited from endpoints, attributes,
	// ConfigMaps, and emitted telemetry signals.
	sensitiveValuePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bBearer[ \t]+[A-Za-z0-9._\-=/+~]{6,}`),
		regexp.MustCompile(`(?i)\bBasic[ \t]+[A-Za-z0-9+/=]{6,}`),
		regexp.MustCompile(`sk-(?:ant|proj|live|test|svcacct|admin)-[A-Za-z0-9_\-]{6,}`),
		regexp.MustCompile(`sk-[A-Za-z0-9]{12,}`),
		regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{12,}`),
		regexp.MustCompile(`tskey-(?:auth|api|client)-[A-Za-z0-9_\-]{6,}`),
		regexp.MustCompile(`xox[baprs]-[A-Za-z0-9\-]{8,}`),
		regexp.MustCompile(`AIza[0-9A-Za-z\-_]{16,}`),
		regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{12,}`),
		regexp.MustCompile(`kc-ph-[A-Za-z0-9_\-]{4,}`),
		regexp.MustCompile(`glpat-[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}`),
		regexp.MustCompile(`(?i)ate-secret://[^\s"',]+`),
		regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*`),
		regexp.MustCompile(`(?i)(?:OPENCLAW_GATEWAY_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*[^\s"',]+`),
		regexp.MustCompile(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----`),
	}

	// Single key segments (split on '.', '_', '-') that mark an attribute key as sensitive.
	sensitiveKeySegments = map[string]struct{}{
		"authorization": {}, "auth": {}, "token": {}, "secret": {}, "secrets": {},
		"password": {}, "passwd": {}, "pwd": {}, "credential": {}, "credentials": {},
		"cookie": {}, "placeholder": {}, "bearer": {}, "apikey": {}, "jwt": {},
	}
	// Compact (separator-stripped) substrings that mark a key as sensitive.
	sensitiveKeyCompact = []string{"apikey", "privatekey", "sessionkey", "accesskey", "secretkey", "clientsecret", "authtoken"}

	// Stable KubeClaw attribute keys whose names contain sensitive-looking words but
	// whose values are non-secret identifiers. Values are still scanned for secret material.
	stableNonSecretKeys = map[string]struct{}{
		AttrCredentialName:         {},
		AttrCredentialExposeMode:   {},
		AttrCredentialOutcome:      {},
		AttrCredentialHost:         {},
		AttrGenAIUsageInputTokens:  {},
		AttrGenAIUsageOutputTokens: {},
	}
)

// ValidateEndpoint checks that rawEndpoint is a safe, well-formed OTLP URL:
//   - non-empty, no whitespace, control characters, or backslashes
//   - scheme must be "http" or "https"
//   - userinfo, query parameters, and fragments are rejected
//   - loopback, link-local (including cloud metadata), unspecified, and multicast hosts are rejected
//   - plaintext http to non-cluster hosts is rejected unless explicitly allowed
func ValidateEndpoint(rawEndpoint string, opts ValidationOptions) (ParsedEndpoint, error) {
	trimmed := strings.TrimSpace(rawEndpoint)
	if trimmed == "" {
		return ParsedEndpoint{}, policyErr(
			"OTLP telemetry endpoint must not be empty when telemetry is enabled",
			"set the endpoint to a cluster OTel collector Service or an https:// OTLP endpoint",
		)
	}
	if trimmed != rawEndpoint || strings.ContainsAny(trimmed, " \t\r\n\\") || hasControlChars(trimmed) {
		return ParsedEndpoint{}, policyErr(
			"OTLP telemetry endpoint must not contain whitespace, backslashes, or control characters",
			"provide a clean http:// or https:// OTLP endpoint URL",
		)
	}
	if err := ValidateNoSecretLeaks(trimmed, opts.ExtraSecretCanaries...); err != nil {
		return ParsedEndpoint{}, err
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ParsedEndpoint{}, policyErr(
			"invalid OTLP telemetry endpoint URL",
			"provide a valid http:// or https:// OTLP endpoint URL",
		)
	}
	if err := ValidateNoSecretLeaks(parsed.Path, opts.ExtraSecretCanaries...); err != nil {
		return ParsedEndpoint{}, err
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ParsedEndpoint{}, policyErr(
			fmt.Sprintf("unsupported OTLP endpoint scheme %q (must be http or https)", parsed.Scheme),
			"use https:// for external OTLP endpoints or http:// for cluster-internal collector endpoints",
		)
	}
	if parsed.User != nil || strings.Contains(parsed.Host, "@") {
		return ParsedEndpoint{}, policyErr(
			"OTLP endpoint must not contain embedded userinfo credentials",
			"remove user:pass@ from the endpoint URL and reference credentials via HeaderSecretRef",
		)
	}
	if parsed.Opaque != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || strings.ContainsAny(trimmed, "?#") {
		return ParsedEndpoint{}, policyErr(
			"OTLP endpoint must not contain query parameters or URL fragments",
			"specify only scheme, host, port, and optional path",
		)
	}

	rawHost := strings.ToLower(parsed.Hostname())
	host := strings.TrimSuffix(rawHost, ".")
	if host == "" {
		return ParsedEndpoint{}, policyErr(
			"OTLP endpoint is missing a host",
			"include a valid Service DNS name or hostname in the endpoint",
		)
	}
	if strings.Contains(host, "%") {
		return ParsedEndpoint{}, policyErr(
			"OTLP endpoint host must not contain percent-encoding or IPv6 zone identifiers",
			"use a plain DNS name or IP literal",
		)
	}
	if rawHost != host && !isFullServiceDNSName(host) {
		// "ai." or "collector." are absolute public names; only the fully qualified
		// "<svc>.<ns>.svc.cluster.local." may carry a trailing dot.
		return ParsedEndpoint{}, policyErr(
			"OTLP endpoint host must not end with '.' (absolute names are only allowed as <svc>.<ns>.svc.cluster.local.)",
			"remove the trailing dot",
		)
	}

	if strings.Contains(host, ":") || isCanonicalIPv4(host) {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return ParsedEndpoint{}, policyErr("OTLP endpoint IP literal is invalid", "use a canonical IP literal")
		}
		if err := checkEndpointAddr(addr); err != nil {
			return ParsedEndpoint{}, err
		}
	} else {
		labels := strings.Split(host, ".")
		if !validateDNSLabels(labels) {
			return ParsedEndpoint{}, policyErr(
				fmt.Sprintf("OTLP endpoint host %q is not a valid DNS name", host),
				"use an RFC 1123 DNS name",
			)
		}
		if numericHostLabel.MatchString(labels[len(labels)-1]) {
			return ParsedEndpoint{}, policyErr(
				fmt.Sprintf("OTLP endpoint host %q is a non-canonical numeric IPv4 form (decimal, octal, hex, or shortened)", host),
				"use a DNS name or a canonical dotted-quad IPv4 literal",
			)
		}
		if host == "localhost" || strings.HasSuffix(host, ".localhost") {
			return ParsedEndpoint{}, policyErr(
				"OTLP endpoint must not target localhost",
				"point the exporter at a collector Service DNS name",
			)
		}
	}

	var port int32
	if rawPort := parsed.Port(); rawPort != "" {
		n, err := strconv.Atoi(rawPort)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != rawPort {
			return ParsedEndpoint{}, policyErr(
				fmt.Sprintf("OTLP endpoint has invalid TCP port %q", rawPort),
				"use a TCP port between 1 and 65535 (e.g. 4317 or 4318)",
			)
		}
		port = int32(n)
	} else if scheme == "https" {
		port = 443
	} else {
		port = 80
	}

	clusterLocal := IsClusterLocalHost(rawHost, opts.ClusterServiceAliases)
	plaintext := scheme == "http"
	if plaintext && !clusterLocal && !opts.AllowPlaintextNonClusterHTTP {
		return ParsedEndpoint{}, policyErr(
			fmt.Sprintf("plaintext http OTLP endpoint targeting non-cluster host %q is forbidden", host),
			"use https:// for non-cluster OTLP endpoints or explicitly opt in with AllowPlaintextNonClusterHTTP",
		)
	}

	return ParsedEndpoint{
		Raw:          trimmed,
		Scheme:       scheme,
		Host:         host,
		Port:         port,
		Path:         parsed.Path,
		ClusterLocal: clusterLocal,
		Plaintext:    plaintext,
	}, nil
}

// IsClusterLocalHost reports whether host is a Kubernetes cluster-internal Service
// DNS name: "<svc>.<ns>.svc", "<svc>.<ns>.svc.cluster.local", or its absolute form with a
// trailing dot, where svc is an RFC 1035 label and ns an RFC 1123 label. Short names
// ("<svc>", "<svc>.<ns>") are cluster-local only when listed exactly in aliases, because
// resolver search-path fallthrough can send them to public DNS (for example "ai").
// IP literals, numeric hosts, and localhost are never cluster-local.
func IsClusterLocalHost(host string, aliases []string) bool {
	raw := strings.ToLower(strings.TrimSpace(host))
	h := strings.TrimSuffix(raw, ".")
	if h == "" || hasControlChars(h) || strings.ContainsAny(h, ":%") || isCanonicalIPv4(h) {
		return false
	}
	if raw != h {
		return isFullServiceDNSName(h)
	}
	if isFullServiceDNSName(h) || isShortSvcDNSName(h) {
		return true
	}
	return slices.Contains(aliases, h)
}

func isServiceLabels(labels []string) bool {
	return len(labels) >= 3 && rfc1035LabelRegex.MatchString(labels[0]) && rfc1123LabelRegex.MatchString(labels[1]) && labels[2] == "svc"
}

func isShortSvcDNSName(h string) bool {
	labels := strings.Split(h, ".")
	return len(labels) == 3 && isServiceLabels(labels)
}

func isFullServiceDNSName(h string) bool {
	labels := strings.Split(h, ".")
	return len(labels) == 5 && isServiceLabels(labels) && labels[3] == "cluster" && labels[4] == "local"
}

func isCanonicalIPv4(h string) bool {
	a, err := netip.ParseAddr(h)
	return err == nil && a.Is4()
}

// endpointForbiddenPrefixes are never valid OTLP destinations, over http or https:
// loopback, link-local/metadata, unspecified, multicast, reserved, and every IPv6
// compatibility/translation range that can embed one of them.
var endpointForbiddenPrefixes = func() []netip.Prefix {
	raw := []string{
		"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
		"::/96", "::ffff:0:0/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16",
		"fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(raw))
	for _, r := range raw {
		out = append(out, netip.MustParsePrefix(r))
	}
	return out
}()

func checkEndpointAddr(addr netip.Addr) error {
	candidates := []netip.Addr{addr}
	if addr.Is4In6() {
		candidates = append(candidates, addr.Unmap())
	}
	for _, a := range candidates {
		for _, p := range endpointForbiddenPrefixes {
			if p.Contains(a) {
				return policyErr(
					fmt.Sprintf("OTLP endpoint address %s is in forbidden range %s (loopback, link-local/metadata, reserved, multicast, or IPv6 translation)", addr, p),
					"point the exporter at a collector Service DNS name or a routable backend",
				)
			}
		}
	}
	return nil
}

// reservedAliasSuffixes are special-use or ambiguous names that are not ICANN TLDs
// but must never be treated as an in-cluster Service alias.
var reservedAliasSuffixes = map[string]struct{}{
	"local": {}, "localhost": {}, "internal": {}, "home": {}, "corp": {}, "lan": {},
	"svc": {}, "arpa": {}, "example": {}, "invalid": {}, "test": {}, "onion": {},
}

// isICANNTLD reports whether label is a top-level domain in the ICANN section of the
// Public Suffix List (golang.org/x/net/publicsuffix), e.g. com, zip, google, xn--p1ai.
func isICANNTLD(label string) bool {
	suffix, icann := publicsuffix.PublicSuffix(label)
	return icann && suffix == label
}

// ValidateClusterServiceAliases checks operator-supplied short Service aliases.
// Each alias is "<svc>" or "<svc>.<ns>" (svc RFC 1035, ns RFC 1123). Its last label must
// not be an ICANN TLD from the Public Suffix List, a two-letter label, a reserved
// special-use name, or numeric, and the alias itself must not be a public suffix.
func ValidateClusterServiceAliases(aliases []string) error {
	for i, a := range aliases {
		labels := strings.Split(a, ".")
		bad := a == "" || len(labels) > 2 || !rfc1035LabelRegex.MatchString(labels[0])
		if !bad && len(labels) == 2 && !rfc1123LabelRegex.MatchString(labels[1]) {
			bad = true
		}
		last := labels[len(labels)-1]
		if _, reserved := reservedAliasSuffixes[last]; reserved || isICANNTLD(last) || len(last) <= 2 || numericHostLabel.MatchString(last) {
			bad = true
		}
		if suffix, _ := publicsuffix.PublicSuffix(a); suffix == a && strings.Contains(a, ".") {
			bad = true
		}
		if bad {
			return policyErr(
				fmt.Sprintf("ClusterServiceAliases[%d] %q must be <svc> or <svc>.<ns> and must not end in a public TLD", i, a),
				"prefer fully qualified <svc>.<ns>.svc.cluster.local endpoints",
			)
		}
	}
	return nil
}

func validateDNSLabels(labels []string) bool {
	if len(labels) == 0 {
		return false
	}
	for _, lbl := range labels {
		if !rfc1123LabelRegex.MatchString(lbl) {
			return false
		}
	}
	return true
}

// ValidateProtocol normalizes and validates the OTLP transport protocol.
func ValidateProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	switch p {
	case "", ProtocolGRPC:
		return ProtocolGRPC, nil
	case ProtocolHTTP, ProtocolHTTPProtobuf:
		return ProtocolHTTPProtobuf, nil
	default:
		return "", backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentTelemetry,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("unsupported OTLP protocol %q (supported: grpc, http, http/protobuf)", raw),
			"use 'grpc' (port 4317) or 'http/protobuf' (port 4318)",
			backend.ErrCapabilityUnsupported,
		)
	}
}

// ValidateConfig validates a backend.TelemetryConfig fail-closed. When telemetry is
// disabled and no endpoint is set, the returned ParsedEndpoint is empty.
func ValidateConfig(cfg backend.TelemetryConfig, opts ValidationOptions) (ParsedEndpoint, string, error) {
	proto, err := ValidateProtocol(cfg.Protocol)
	if err != nil {
		return ParsedEndpoint{}, "", err
	}
	if err := validateServiceName(cfg.ServiceName, opts.ExtraSecretCanaries...); err != nil {
		return ParsedEndpoint{}, "", err
	}
	if err := validateResourceAttributes(cfg.ResourceAttrs, opts.ExtraSecretCanaries...); err != nil {
		return ParsedEndpoint{}, "", err
	}
	if !cfg.Enabled && cfg.Endpoint == "" {
		return ParsedEndpoint{}, proto, nil
	}
	parsed, err := ValidateEndpoint(cfg.Endpoint, opts)
	if err != nil {
		return ParsedEndpoint{}, "", err
	}
	return parsed, proto, nil
}

// ValidateForwardConfig validates optional OTLP forwarding configuration fail-closed.
func ValidateForwardConfig(cfg ForwardConfig, opts ValidationOptions) (ParsedEndpoint, string, error) {
	if cfg.InsecureSkipVerify {
		return ParsedEndpoint{}, "", policyErr(
			"insecure_skip_verify is forbidden on OTLP forward exporters",
			"remove insecure_skip_verify and rely on verified TLS",
		)
	}
	if !cfg.Enabled {
		return ParsedEndpoint{}, "", nil
	}
	fwdOpts := opts
	fwdOpts.AllowPlaintextNonClusterHTTP = cfg.AllowPlaintextNonCluster || opts.AllowPlaintextNonClusterHTTP
	parsed, err := ValidateEndpoint(cfg.Endpoint, fwdOpts)
	if err != nil {
		return ParsedEndpoint{}, "", err
	}
	proto, err := ValidateProtocol(cfg.Protocol)
	if err != nil {
		return ParsedEndpoint{}, "", err
	}
	if err := ValidateHeaderSecretRefs(cfg.Headers, opts.ExtraSecretCanaries...); err != nil {
		return ParsedEndpoint{}, "", err
	}
	if err := ValidateClusterServiceAliases(opts.ClusterServiceAliases); err != nil {
		return ParsedEndpoint{}, "", err
	}
	if parsed.ClusterLocal {
		ns := strings.TrimSpace(cfg.BackendNamespace)
		if ns == "" || !rfc1123LabelRegex.MatchString(ns) || len(cfg.BackendPodLabels) == 0 {
			return ParsedEndpoint{}, "", policyErr(
				"in-cluster OTLP forward backend requires BackendNamespace and non-empty BackendPodLabels for NetworkPolicy egress",
				"set ForwardConfig.BackendNamespace and BackendPodLabels to select the backend pods",
			)
		}
		for k, v := range cfg.BackendPodLabels {
			if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				return ParsedEndpoint{}, "", policyErr(
					"ForwardConfig.BackendPodLabels must not contain empty keys or values",
					"provide concrete label selectors for the backend pods",
				)
			}
		}
		if len(cfg.BackendCIDRs) > 0 {
			return ParsedEndpoint{}, "", policyErr(
				"ForwardConfig.BackendCIDRs is not allowed for an in-cluster backend",
				"use BackendNamespace and BackendPodLabels for in-cluster backends",
			)
		}
	} else {
		if len(cfg.BackendCIDRs) == 0 {
			return ParsedEndpoint{}, "", policyErr("external OTLP forwarding requires backend CIDRs", "set ForwardConfig.BackendCIDRs to the backend address ranges")
		}
		for i, raw := range cfg.BackendCIDRs {
			p, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				return ParsedEndpoint{}, "", policyErr(
					fmt.Sprintf("ForwardConfig.BackendCIDRs[%d] %q is not a valid CIDR", i, raw),
					"provide valid CIDR prefixes",
				)
			}
			if err := checkPrefixBreadth(p.Masked(), fmt.Sprintf("ForwardConfig.BackendCIDRs[%d]", i)); err != nil {
				return ParsedEndpoint{}, "", err
			}
			if err := checkPrefixNotForbidden(p.Masked(), nil, fmt.Sprintf("ForwardConfig.BackendCIDRs[%d]", i)); err != nil {
				return ParsedEndpoint{}, "", err
			}
		}
	}
	return parsed, proto, nil
}

// ValidateHeaderSecretRefs validates Secret-backed header definitions (no literal tokens).
func ValidateHeaderSecretRefs(refs []HeaderSecretRef, extraCanaries ...string) error {
	seen := make(map[string]struct{}, len(refs))
	for i, ref := range refs {
		hdr := ref.HeaderName
		if hdr == "" || !rfc7230TokenRegex.MatchString(hdr) {
			return policyErr(
				fmt.Sprintf("headers[%d].headerName is not a valid RFC 7230 HTTP header name", i),
				"use a valid HTTP header name such as Authorization or X-OTLP-Key",
			)
		}
		envName := headerEnvVarName(hdr)
		if _, dup := seen[envName]; dup {
			return policyErr(
				"OTLP headers must map to distinct environment variable names",
				"use distinct header names after normalizing case and punctuation",
			)
		}
		seen[envName] = struct{}{}

		if !k8sNameRegex.MatchString(ref.SecretName) || len(ref.SecretName) > 253 {
			return policyErr(
				fmt.Sprintf("headers[%d].secretName must be a valid Kubernetes Secret name", i),
				"provide a SecretKeyRef name rather than a literal token",
			)
		}
		if !secretKeyRegex.MatchString(ref.SecretKey) {
			return policyErr(
				fmt.Sprintf("headers[%d].secretKey must be a valid Kubernetes Secret data key", i),
				"provide a SecretKeyRef key rather than a literal token",
			)
		}
		if ref.Prefix != "" && !slices.Contains(allowedHeaderPrefixes, ref.Prefix) {
			return policyErr(
				fmt.Sprintf("headers[%d].prefix must be a short auth scheme such as 'Bearer ' (never a literal token)", i),
				"use one of: Bearer, Basic, ApiKey, Api-Key, Token, Splunk (with trailing space); keep the credential in the Secret",
			)
		}
		for _, s := range []string{ref.SecretName, ref.SecretKey, ref.Prefix} {
			if err := ValidateNoSecretLeaks(s, extraCanaries...); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateServiceName(name string, extraCanaries ...string) error {
	if name == "" {
		return nil
	}
	if hasControlChars(name) || strings.ContainsAny(name, " \t\r\n,=") || len(name) > 255 {
		return policyErr(
			"TelemetryConfig.ServiceName must not contain whitespace, ',', '=', or control characters",
			"use a DNS-safe service name such as openclaw",
		)
	}
	return ValidateNoSecretLeaks(name, extraCanaries...)
}

func validateResourceAttributes(attrs map[string]string, extraCanaries ...string) error {
	for k, v := range attrs {
		if !isPrintableASCIIKey(k) || strings.ContainsAny(k, "=,%") || len(k) > 255 {
			return policyErr(
				"invalid telemetry resource attribute key",
				"use non-empty attribute keys without whitespace, '=', ',', or '%'",
			)
		}
		if IsSensitiveKey(k) {
			return policyErr(
				fmt.Sprintf("sensitive telemetry resource attribute key %q is forbidden", k),
				"never place credentials, tokens, or placeholders in telemetry resource attributes",
			)
		}
		if err := ValidateNoSecretLeaks(k, extraCanaries...); err != nil {
			return err
		}
		if hasControlChars(v) || len(v) > 1024 {
			return policyErr(
				fmt.Sprintf("telemetry resource attribute %q contains control characters or exceeds 1024 bytes", k),
				"remove control characters from attribute values",
			)
		}
		if err := ValidateNoSecretLeaks(v, extraCanaries...); err != nil {
			return err
		}
	}
	return nil
}

// ValidateNoSecretLeaks fails closed if text contains any recognizable secret token,
// credential URI, private key, placeholder token (kc-ph-*), or explicit canary string.
// The error never echoes the offending text.
func ValidateNoSecretLeaks(text string, extraCanaries ...string) error {
	if ContainsSensitiveMaterial(text, extraCanaries...) {
		return policyErr(
			"sensitive secret material or credential placeholder detected in telemetry configuration",
			"remove literal tokens and placeholders; use Kubernetes SecretKeyRef references only",
		)
	}
	return nil
}

// ContainsSensitiveMaterial reports whether text matches any known secret pattern,
// placeholder pattern, or provided canary string.
func ContainsSensitiveMaterial(text string, extraCanaries ...string) bool {
	if text == "" {
		return false
	}
	for _, re := range sensitiveValuePatterns {
		if re.MatchString(text) {
			return true
		}
	}
	for _, canary := range extraCanaries {
		if canary != "" && strings.Contains(text, canary) {
			return true
		}
	}
	return false
}

// SanitizeString replaces any inline secret tokens, placeholders, or canary strings
// in text with RedactedMarker.
func SanitizeString(text string, extraCanaries ...string) string {
	if text == "" {
		return ""
	}
	out := stripControlChars(text)
	for _, canary := range extraCanaries {
		if canary != "" {
			out = strings.ReplaceAll(out, canary, RedactedMarker)
		}
	}
	for _, re := range sensitiveValuePatterns {
		out = re.ReplaceAllString(out, RedactedMarker)
	}
	return out
}

// SanitizeAttributes returns a cloned attribute map where sensitive keys have their
// values replaced by RedactedMarker and values containing secret/placeholder material
// are redacted entirely.
func SanitizeAttributes(attrs map[string]string, extraCanaries ...string) map[string]string {
	if len(attrs) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(attrs))
	for k, v := range attrs {
		if !isPrintableASCIIKey(k) || ContainsSensitiveMaterial(k, extraCanaries...) {
			// Non-ASCII or invisible characters (e.g. zero-width spaces) could spoof
			// reserved keys such as openclaw.policy.decision; drop the attribute.
			continue
		}
		v = stripControlChars(v)
		if IsSensitiveKey(k) || ContainsSensitiveMaterial(v, extraCanaries...) {
			out[k] = RedactedMarker
			continue
		}
		out[k] = v
	}
	return out
}

// ValidatePinnedImage enforces C-10 image pinning for the collector image:
// the official OTelCollectorRepository (optionally docker.io-qualified), an explicit
// non-latest tag, and an immutable @sha256:<64-hex> digest.
func ValidatePinnedImage(image string) error {
	if image == "" || strings.ContainsAny(image, " \t\r\n") {
		return policyErr(
			"C-10 violation: telemetry collector image must be non-empty without whitespace",
			"use "+OTelCollectorImage,
		)
	}
	ref, digest, ok := strings.Cut(image, "@")
	if !ok || !strings.HasPrefix(digest, "sha256:") || !sha256HexRegex.MatchString(strings.TrimPrefix(digest, "sha256:")) {
		return policyErr(
			fmt.Sprintf("C-10 violation: telemetry collector image %q is missing an @sha256:<64-hex> digest", image),
			"pin image@sha256:<64-hex> (see OTelCollectorImage)",
		)
	}
	lastSlash := strings.LastIndex(ref, "/")
	colon := strings.LastIndex(ref, ":")
	if colon <= lastSlash {
		return policyErr(
			fmt.Sprintf("C-10 violation: telemetry collector image %q must carry an explicit release tag", image),
			"use repository:<version>@sha256:<digest>",
		)
	}
	repo, tag := ref[:colon], ref[colon+1:]
	if strings.EqualFold(tag, "latest") || tag == "" {
		return policyErr(
			fmt.Sprintf("C-10 violation: telemetry collector image %q must not use :latest", image),
			"pin a specific release version and immutable @sha256: digest",
		)
	}
	repo = strings.TrimPrefix(repo, "docker.io/")
	if repo != OTelCollectorRepository {
		return policyErr(
			fmt.Sprintf("C-10 violation: telemetry collector image repository %q is not the official %s", repo, OTelCollectorRepository),
			"use the official OpenTelemetry Collector Contrib release image",
		)
	}
	return nil
}

// IsSensitiveKey reports whether an attribute, env, or header key name indicates
// secret material. Stable KubeClaw keys such as openclaw.credential.name and
// gen_ai.usage.input_tokens are exempt (their values are still scanned).
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	if _, ok := stableNonSecretKeys[lower]; ok {
		return false
	}
	segments := strings.FieldsFunc(lower, func(r rune) bool { return r == '.' || r == '_' || r == '-' || r == '/' })
	for _, seg := range segments {
		if _, ok := sensitiveKeySegments[seg]; ok {
			return true
		}
	}
	compact := strings.Join(segments, "")
	for _, tok := range sensitiveKeyCompact {
		if strings.Contains(compact, tok) {
			return true
		}
	}
	return false
}

// isPrintableASCIIKey reports whether k is non-empty printable ASCII without spaces.
func isPrintableASCIIKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] <= 0x20 || k[i] >= 0x7f {
			return false
		}
	}
	return true
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func stripControlChars(s string) string {
	if !hasControlChars(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x20 && s[i] != 0x7f {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func policyErr(msg, remediation string) error {
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentTelemetry,
		backend.ErrorCodePolicyViolation,
		msg,
		remediation,
		intent.ErrValidation,
	)
}
