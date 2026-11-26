package telemetry

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// HeaderSecretRef binds an outbound OTLP HTTP/gRPC header to a Kubernetes SecretKeyRef.
// Literal token values are intentionally absent from this type to prevent secret leakage.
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
	Enabled                    bool
	Endpoint                   string
	Protocol                   string
	AllowPlaintextNonCluster   bool
	InsecureSkipVerify         bool
	Headers                    []HeaderSecretRef
	BackendNamespace           string
	BackendPodLabels           map[string]string
	TLSCAFile                  string
	TLSCertFile                string
	TLSKeyFile                 string
}

// ValidationOptions controls fail-closed endpoint, secret, and C-10 digest checks.
type ValidationOptions struct {
	AllowPlaintextNonClusterHTTP bool
	AllowPendingDigestPin        bool
	ExtraSecretCanaries          []string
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
	rfc7230TokenRegex = regexp.MustCompile(`^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$`)
	envVarNameRegex   = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	sha256HexRegex    = regexp.MustCompile(`^[a-f0-9]{64}$`)

	// Secret and placeholder token patterns prohibited from endpoints, attributes,
	// ConfigMaps, and emitted telemetry signals.
	sensitiveValuePatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-=/+]{6,}`),
		regexp.MustCompile(`(?i)\bBasic\s+[A-Za-z0-9+/=]{6,}`),
		regexp.MustCompile(`\bsk-(?:ant|proj|live|test|svcacct)-[A-Za-z0-9_\-]{6,}`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9]{12,}`),
		regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{12,}`),
		regexp.MustCompile(`\btskey-(?:auth|api|client)-[A-Za-z0-9_\-]{6,}`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{8,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{16,}`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{12,}`),
		regexp.MustCompile(`\bkc-ph-[A-Za-z0-9_\-]{4,}`),
		regexp.MustCompile(`(?i)ate-secret://[^\s"']+`),
		regexp.MustCompile(`(?i)(?:OPENCLAW_GATEWAY_TOKEN|ANTHROPIC_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*[^\s"']+`),
		regexp.MustCompile(`-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----`),
	}

	sensitiveKeyTokens = []string{
		"authorization",
		"proxy-authorization",
		"x-api-key",
		"api-key",
		"api_key",
		"apikey",
		"token",
		"secret",
		"password",
		"passwd",
		"credential",
		"private_key",
		"private-key",
		"cookie",
		"set-cookie",
		"session_key",
		"session-key",
		"placeholder",
	}

	// Known public TLDs so two-label "<svc>.<ns>" Kubernetes cluster DNS names
	// (e.g. otel-collector.observability) are recognized without mistakenly treating
	// external domains (e.g. otel.example.com, ingest.datadoghq.io) as cluster-local.
	knownPublicTLDs = map[string]struct{}{
		"com": {}, "net": {}, "org": {}, "io": {}, "dev": {}, "app": {}, "ai": {},
		"co": {}, "edu": {}, "gov": {}, "mil": {}, "int": {}, "info": {}, "biz": {},
		"name": {}, "pro": {}, "cloud": {}, "xyz": {}, "tech": {}, "online": {},
		"site": {}, "me": {}, "tv": {}, "cc": {}, "gg": {}, "sh": {}, "ly": {},
		"to": {}, "so": {}, "fm": {}, "ws": {}, "im": {}, "sh2": {}, "asia": {},
		"eu": {}, "tel": {}, "mobi": {}, "jobs": {}, "travel": {}, "museum": {},
	}
)

// ValidateEndpoint checks that rawEndpoint is a safe, well-formed OTLP HTTP/HTTPS URL:
// - non-empty, no whitespace or control characters
// - scheme must be "http" or "https"
// - userinfo (user:pass@host) is unconditionally rejected
// - query parameters and fragments are unconditionally rejected
// - plaintext "http" to non-cluster hosts is rejected unless allowPlaintextNonCluster is true
func ValidateEndpoint(rawEndpoint string, allowPlaintextNonCluster bool) (ParsedEndpoint, error) {
	trimmed := strings.TrimSpace(rawEndpoint)
	if trimmed == "" {
		return ParsedEndpoint{}, policyErr(
			"OTLP telemetry endpoint must not be empty when telemetry is enabled",
			"set TelemetryConfig.Endpoint to a cluster OTel collector or https:// OTLP endpoint",
		)
	}
	if strings.ContainsAny(trimmed, " \t\r\n") || hasControlChars(trimmed) {
		return ParsedEndpoint{}, policyErr(
			"OTLP telemetry endpoint must not contain whitespace or control characters",
			"provide a clean http:// or https:// OTLP endpoint URL",
		)
	}
	if err := ValidateNoSecretLeaks(trimmed); err != nil {
		return ParsedEndpoint{}, err
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return ParsedEndpoint{}, policyErr(
			fmt.Sprintf("invalid OTLP telemetry endpoint %q: %v", rawEndpoint, err),
			"provide a valid http:// or https:// OTLP endpoint URL",
		)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return ParsedEndpoint{}, policyErr(
			fmt.Sprintf("unsupported OTLP endpoint scheme %q (must be http or https)", parsed.Scheme),
			"use https:// for external OTLP endpoints or http:// for cluster-internal collector endpoints",
		)
	}
	if parsed.User != nil {
		return ParsedEndpoint{}, policyErr(
			"OTLP endpoint must not contain embedded userinfo credentials",
			"remove user:pass@ from the endpoint URL and reference credentials via SecretKeyRef",
		)
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return ParsedEndpoint{}, policyErr(
			"OTLP endpoint must not contain query parameters or URL fragments",
			"specify only scheme, host, port, and optional path",
		)
	}

	host := strings.TrimSpace(parsed.Hostname())
	if host == "" {
		return ParsedEndpoint{}, policyErr(
			fmt.Sprintf("OTLP endpoint %q is missing a host", rawEndpoint),
			"include a valid service DNS name or hostname in TelemetryConfig.Endpoint",
		)
	}

	var port int32
	if rawPort := parsed.Port(); rawPort != "" {
		n, err := strconv.Atoi(rawPort)
		if err != nil || n < 1 || n > 65535 {
			return ParsedEndpoint{}, policyErr(
				fmt.Sprintf("OTLP endpoint %q has invalid TCP port %q", rawEndpoint, rawPort),
				"use a TCP port between 1 and 65535 (e.g. 4317 or 4318)",
			)
		}
		port = int32(n)
	} else if scheme == "https" {
		port = 443
	} else {
		port = DefaultOTLPGRPCPort
	}

	clusterLocal := IsClusterLocalHost(host)
	plaintext := scheme == "http"
	if plaintext && !clusterLocal && !allowPlaintextNonCluster {
		return ParsedEndpoint{}, policyErr(
			fmt.Sprintf("plaintext http OTLP endpoint %q targeting non-cluster host %q is forbidden", rawEndpoint, host),
			"use https:// for non-cluster OTLP endpoints or explicitly opt in with AllowPlaintextNonClusterHTTP",
		)
	}

	return ParsedEndpoint{
		Raw:          trimmed,
		Scheme:       scheme,
		Host:         strings.ToLower(strings.TrimSuffix(host, ".")),
		Port:         port,
		Path:         parsed.Path,
		ClusterLocal: clusterLocal,
		Plaintext:    plaintext,
	}, nil
}

// IsClusterLocalHost reports whether host represents a Kubernetes cluster-internal
// service DNS name rather than an external host, loopback address, or raw IP literal.
func IsClusterLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || hasControlChars(h) {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	if strings.HasSuffix(h, ".svc.cluster.local") || strings.HasSuffix(h, ".svc") || strings.HasSuffix(h, ".cluster.local") {
		labels := strings.Split(h, ".")
		return validateDNSLabels(labels)
	}

	labels := strings.Split(h, ".")
	if !validateDNSLabels(labels) {
		return false
	}
	if len(labels) == 1 {
		// Single-label Kubernetes service name within namespace (e.g. "otel").
		return true
	}
	if len(labels) == 2 {
		// Two-label "<service>.<namespace>" Kubernetes service name (e.g. "otel-collector.observability"),
		// rejecting standard two-letter ccTLDs and known public TLDs.
		tld := labels[1]
		if len(tld) == 2 {
			return false
		}
		if _, isPublic := knownPublicTLDs[tld]; isPublic {
			return false
		}
		return true
	}
	return false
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

// ValidateConfig validates a backend.TelemetryConfig fail-closed.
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

	if !cfg.Enabled {
		if strings.TrimSpace(cfg.Endpoint) != "" {
			parsed, err := ValidateEndpoint(cfg.Endpoint, opts.AllowPlaintextNonClusterHTTP)
			if err != nil {
				return ParsedEndpoint{}, "", err
			}
			return parsed, proto, nil
		}
		return ParsedEndpoint{}, proto, nil
	}

	parsed, err := ValidateEndpoint(cfg.Endpoint, opts.AllowPlaintextNonClusterHTTP)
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
			"remove insecure_skip_verify and configure valid TLS verification or CA certificates",
		)
	}
	if !cfg.Enabled {
		return ParsedEndpoint{}, "", nil
	}
	parsed, err := ValidateEndpoint(cfg.Endpoint, cfg.AllowPlaintextNonCluster || opts.AllowPlaintextNonClusterHTTP)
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
	return parsed, proto, nil
}

// ValidateHeaderSecretRefs validates Secret-backed header definitions (no literal tokens).
func ValidateHeaderSecretRefs(refs []HeaderSecretRef, extraCanaries ...string) error {
	seen := make(map[string]struct{}, len(refs))
	for i, ref := range refs {
		hdr := strings.TrimSpace(ref.HeaderName)
		if hdr == "" || !rfc7230TokenRegex.MatchString(hdr) {
			return policyErr(
				fmt.Sprintf("headers[%d].headerName %q is not a valid RFC 7230 HTTP header name", i, ref.HeaderName),
				"use a valid HTTP header name such as Authorization or X-OTLP-Key",
			)
		}
		lowerHdr := strings.ToLower(hdr)
		if _, dup := seen[lowerHdr]; dup {
			return policyErr(
				fmt.Sprintf("duplicate OTLP forward header %q", hdr),
				"declare each OTLP header at most once",
			)
		}
		seen[lowerHdr] = struct{}{}

		if strings.TrimSpace(ref.SecretName) == "" || strings.ContainsAny(ref.SecretName, " \t\r\n/") {
			return policyErr(
				fmt.Sprintf("headers[%d].secretName %q must be a valid Kubernetes Secret name", i, ref.SecretName),
				"provide a SecretKeyRef name rather than a literal token",
			)
		}
		if strings.TrimSpace(ref.SecretKey) == "" || strings.ContainsAny(ref.SecretKey, " \t\r\n") {
			return policyErr(
				fmt.Sprintf("headers[%d].secretKey %q must be a valid Kubernetes Secret key", i, ref.SecretKey),
				"provide a SecretKeyRef key rather than a literal token",
			)
		}
		if hasControlChars(ref.Prefix) || strings.ContainsAny(ref.Prefix, "\r\n") {
			return policyErr(
				fmt.Sprintf("headers[%d].prefix contains forbidden control or newline characters", i),
				"use a clean prefix such as 'Bearer '",
			)
		}
		if err := ValidateNoSecretLeaks(ref.Prefix, extraCanaries...); err != nil {
			return err
		}
	}
	return nil
}

func validateServiceName(name string, extraCanaries ...string) error {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil
	}
	if hasControlChars(trimmed) || strings.ContainsAny(trimmed, " \t\r\n") {
		return policyErr(
			"TelemetryConfig.ServiceName must not contain whitespace or control characters",
			"use a DNS-safe service name such as openclaw",
		)
	}
	return ValidateNoSecretLeaks(trimmed, extraCanaries...)
}

func validateResourceAttributes(attrs map[string]string, extraCanaries ...string) error {
	for k, v := range attrs {
		key := strings.TrimSpace(k)
		if key == "" || hasControlChars(key) || strings.ContainsAny(key, " \t\r\n=") {
			return policyErr(
				fmt.Sprintf("invalid telemetry resource attribute key %q", k),
				"use non-empty attribute keys without whitespace or '='",
			)
		}
		if isSensitiveKey(key) {
			return policyErr(
				fmt.Sprintf("sensitive telemetry resource attribute key %q is forbidden", k),
				"never place credentials, tokens, or placeholders in telemetry resource attributes",
			)
		}
		if hasControlChars(v) || strings.ContainsAny(v, "\r\n") {
			return policyErr(
				fmt.Sprintf("telemetry resource attribute %q contains control or newline characters", k),
				"remove control characters from attribute values",
			)
		}
		if err := ValidateNoSecretLeaks(v, extraCanaries...); err != nil {
			return fmt.Errorf("%w (attribute %q)", err, k)
		}
	}
	return nil
}

// ValidateNoSecretLeaks fails closed if text contains any recognizable secret token,
// credential URI, private key, placeholder token (kc-ph-*), or explicit canary string.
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
	out := text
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

// SanitizeAttributes returns a cloned attribute map with all sensitive keys and
// secret/placeholder values redacted to RedactedMarker.
func SanitizeAttributes(attrs map[string]string, extraCanaries ...string) map[string]string {
	if len(attrs) == 0 {
		return nil
	}
	out := make(map[string]string, len(attrs))
	for k, v := range attrs {
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		if isSensitiveKey(key) || ContainsSensitiveMaterial(v, extraCanaries...) {
			out[key] = RedactedMarker
			continue
		}
		out[key] = SanitizeString(v, extraCanaries...)
	}
	return out
}

// ValidatePinnedImage enforces C-10 image pinning rules:
// - non-empty, no whitespace
// - never :latest
// - must carry @sha256:<64-hex> unless allowPendingPin is true AND image matches
//   the exact documented release OTelCollectorUnpinnedImage awaiting online digest verification.
func ValidatePinnedImage(image string, allowPendingPin bool) error {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n") {
		return policyErr(
			fmt.Sprintf("C-10 violation: telemetry collector image %q must be non-empty without whitespace", image),
			"pin an official otel/opentelemetry-collector-contrib release image with @sha256:",
		)
	}
	if strings.Contains(strings.ToLower(trimmed), ":latest") {
		return policyErr(
			fmt.Sprintf("C-10 violation: telemetry collector image %q must not use :latest tag", trimmed),
			"pin a specific release version and immutable @sha256: digest",
		)
	}
	if allowPendingPin && trimmed == OTelCollectorUnpinnedImage {
		return nil
	}
	parts := strings.Split(trimmed, "@sha256:")
	if len(parts) != 2 || !sha256HexRegex.MatchString(parts[1]) {
		return policyErr(
			fmt.Sprintf("C-10 violation: telemetry collector image %q is missing a verified @sha256:<64-hex> digest", trimmed),
			"verify the upstream manifest digest and pin image@sha256:<64-hex> before release",
		)
	}
	return nil
}

func isSensitiveKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	for _, tok := range sensitiveKeyTokens {
		if lower == tok || strings.Contains(lower, tok) {
			return true
		}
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
