package credentials

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

var (
	// ErrValidation indicates an invalid credential specification, malformed identifier,
	// or security-posture violation.
	ErrValidation = errors.New("credential validation error")

	// ErrCapability indicates a requested credential feature cannot be enforced portably
	// across supported backends (fail-closed per ADR-009 and ADR-013).
	ErrCapability = errors.New("unsupported credential capability")
)

// ValidationError reports a schema, syntax, or security-posture failure on a specific field.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("credential validation error (%s): %s", e.Field, e.Message)
}

func (e *ValidationError) Unwrap() error {
	return ErrValidation
}

// CapabilityError reports a fail-closed backend capability rejection on a specific field.
type CapabilityError struct {
	Field   string
	Message string
}

func (e *CapabilityError) Error() string {
	return fmt.Sprintf("credential capability error (%s): %s", e.Field, e.Message)
}

func (e *CapabilityError) Unwrap() error {
	return ErrCapability
}

// NormalizedCredential is the validated, backend-neutral representation of a declared credential.
type NormalizedCredential struct {
	// Name is the logical credential identifier (map key in spec.credentials).
	Name string

	// Provider is the normalized abstract secret store provider.
	Provider string

	// SecretName is the referenced secret name.
	SecretName string

	// SecretKey is the referenced key within the secret.
	SecretKey string

	// Expose is the normalized exposure mode (mediated, gateway, or env).
	Expose v1alpha1.CredentialExposeMode

	// Env is the sandbox environment variable name (placeholder for mediated, direct for env).
	Env string

	// Hosts is the deduplicated, sorted list of destination host patterns (mediated only).
	Hosts []string

	// Inject describes outbound HTTP header injection (mediated only).
	Inject *NormalizedInjection

	// UnsafeAllowEnv records whether explicit unsafe env opt-in was enabled.
	UnsafeAllowEnv bool

	// IncompatibleWithMemorySnapshot is true when the credential is exposed directly in env
	// and therefore must not be combined with memory snapshots (C-03).
	IncompatibleWithMemorySnapshot bool
}

// NormalizedInjection is the validated HTTP header injection configuration.
type NormalizedInjection struct {
	Location string
	Header   string
	Prefix   string
}

var (
	// credNameRe enforces strict lowercase DNS-label identifiers for logical credential names (C-01).
	credNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	// secretIdentRe enforces strict, shell-safe secret names and keys without slashes or whitespace (C-01).
	secretIdentRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)

	// envVarRe enforces strict POSIX environment variable names (C-01).
	envVarRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

	// rfc7230HeaderRe enforces RFC 7230 tchar tokens for HTTP header field names (C-01).
	rfc7230HeaderRe = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")

	// dnsLabelRe enforces lowercase RFC 1123 DNS labels.
	dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	validProviders = map[string]bool{
		"default":   true,
		"env":       true,
		"vault":     true,
		"aws":       true,
		"gcp":       true,
		"1password": true,
	}
)

// HasUnsafeEnv returns true if any normalized credential uses unsafe direct env exposure.
func HasUnsafeEnv(creds []NormalizedCredential) bool {
	for _, c := range creds {
		if c.Expose == v1alpha1.CredentialExposeEnv {
			return true
		}
	}
	return false
}

// ValidateCredentials validates and normalizes all declared credentials against the
// active network allowlist and isolation posture. It fails closed on any syntax,
// capability, or security-posture violation (ADR-009, ADR-013, C-01, C-03).
func ValidateCredentials(
	creds map[string]v1alpha1.CredentialSpec,
	network v1alpha1.NetworkSpec,
	isolation v1alpha1.IsolationLevel,
) ([]NormalizedCredential, error) {
	if len(creds) == 0 {
		return nil, nil
	}

	names := make([]string, 0, len(creds))
	for name := range creds {
		names = append(names, name)
	}
	sort.Strings(names)

	seenEnv := make(map[string]string, len(names))
	result := make([]NormalizedCredential, 0, len(names))

	for _, name := range names {
		spec := creds[name]
		baseField := fmt.Sprintf("spec.credentials[%q]", name)

		if !credNameRe.MatchString(name) {
			return nil, &ValidationError{
				Field:   baseField,
				Message: fmt.Sprintf("invalid credential name %q: must match %s", name, credNameRe.String()),
			}
		}

		// Validate abstract secret reference (never inline plaintext).
		if spec.Source.SecretRef == nil {
			return nil, &ValidationError{
				Field:   baseField + ".source.secretRef",
				Message: "secretRef is required",
			}
		}
		if err := validateSecretIdentifier(baseField+".source.secretRef.name", spec.Source.SecretRef.Name); err != nil {
			return nil, err
		}
		if err := validateSecretIdentifier(baseField+".source.secretRef.key", spec.Source.SecretRef.Key); err != nil {
			return nil, err
		}

		provider := spec.Source.Provider
		if provider == "" {
			provider = "default"
		}
		if !validProviders[provider] {
			return nil, &ValidationError{
				Field:   baseField + ".source.provider",
				Message: fmt.Sprintf("invalid secret provider %q: must be one of default, env, vault, aws, gcp, 1password", provider),
			}
		}

		expose := spec.Expose
		if expose == "" {
			expose = v1alpha1.CredentialExposeMediated
		}

		norm := NormalizedCredential{
			Name:       name,
			Provider:   provider,
			SecretName: spec.Source.SecretRef.Name,
			SecretKey:  spec.Source.SecretRef.Key,
			Expose:     expose,
		}

		switch expose {
		case v1alpha1.CredentialExposeMediated:
			if spec.UnsafeAllowEnv {
				return nil, &ValidationError{
					Field:   baseField + ".unsafeAllowEnv",
					Message: `unsafeAllowEnv is only permitted when expose is "env"`,
				}
			}
			if err := validateEnvVar(baseField+".env", spec.Env, name, seenEnv); err != nil {
				return nil, err
			}
			norm.Env = spec.Env

			inj, err := validateInjection(baseField+".inject", spec.Inject)
			if err != nil {
				return nil, err
			}
			norm.Inject = inj

			hosts, err := validateMediatedHosts(baseField+".hosts", spec.Hosts, network.Allow)
			if err != nil {
				return nil, err
			}
			norm.Hosts = hosts

		case v1alpha1.CredentialExposeGateway:
			if spec.UnsafeAllowEnv {
				return nil, &ValidationError{
					Field:   baseField + ".unsafeAllowEnv",
					Message: `unsafeAllowEnv is only permitted when expose is "env"`,
				}
			}
			if spec.Env != "" {
				return nil, &ValidationError{
					Field:   baseField + ".env",
					Message: `env must not be set when expose is "gateway"`,
				}
			}
			if len(spec.Hosts) > 0 {
				return nil, &ValidationError{
					Field:   baseField + ".hosts",
					Message: `hosts must not be set when expose is "gateway"`,
				}
			}
			if spec.Inject != nil {
				return nil, &ValidationError{
					Field:   baseField + ".inject",
					Message: `inject must not be set when expose is "gateway"`,
				}
			}

		case v1alpha1.CredentialExposeEnv:
			if !spec.UnsafeAllowEnv {
				return nil, &ValidationError{
					Field:   baseField + ".unsafeAllowEnv",
					Message: `expose "env" is disabled by default and requires explicit unsafeAllowEnv: true opt-in`,
				}
			}
			if isolation == v1alpha1.IsolationLevelStrict {
				return nil, &ValidationError{
					Field:   baseField + ".expose",
					Message: `expose "env" is forbidden when isolation.level is "strict"`,
				}
			}
			if err := validateEnvVar(baseField+".env", spec.Env, name, seenEnv); err != nil {
				return nil, err
			}
			if len(spec.Hosts) > 0 {
				return nil, &ValidationError{
					Field:   baseField + ".hosts",
					Message: `hosts must not be set when expose is "env"`,
				}
			}
			if spec.Inject != nil {
				return nil, &ValidationError{
					Field:   baseField + ".inject",
					Message: `inject must not be set when expose is "env"`,
				}
			}
			norm.Env = spec.Env
			norm.UnsafeAllowEnv = true
			norm.IncompatibleWithMemorySnapshot = true

		default:
			return nil, &ValidationError{
				Field:   baseField + ".expose",
				Message: fmt.Sprintf("invalid expose mode %q: must be one of mediated, gateway, env", expose),
			}
		}

		result = append(result, norm)
	}

	return result, nil
}

func validateSecretIdentifier(field, val string) error {
	if val == "" {
		return &ValidationError{
			Field:   field,
			Message: "value is required",
		}
	}
	if strings.Contains(val, "..") || !secretIdentRe.MatchString(val) {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("invalid secret identifier %q: must match %s without path traversal", val, secretIdentRe.String()),
		}
	}
	return nil
}

func validateEnvVar(field, val, credName string, seen map[string]string) error {
	if val == "" {
		return &ValidationError{
			Field:   field,
			Message: "env is required",
		}
	}
	if !envVarRe.MatchString(val) {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("invalid env var name %q: must match %s", val, envVarRe.String()),
		}
	}
	if prev, exists := seen[val]; exists {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("duplicate env var %q already bound by credential %q", val, prev),
		}
	}
	seen[val] = credName
	return nil
}

func validateInjection(field string, inj *v1alpha1.CredentialInjection) (*NormalizedInjection, error) {
	if inj == nil {
		return nil, &ValidationError{
			Field:   field,
			Message: `inject is required when expose is "mediated"`,
		}
	}

	loc := inj.Location
	if loc == "" {
		loc = "header"
	}
	if loc != "header" {
		return nil, &CapabilityError{
			Field:   field + ".location",
			Message: fmt.Sprintf(`mediated credential injection supports only location "header", not %q`, loc),
		}
	}

	if inj.Header == "" {
		return nil, &ValidationError{
			Field:   field + ".header",
			Message: "header name is required",
		}
	}
	if !rfc7230HeaderRe.MatchString(inj.Header) {
		return nil, &ValidationError{
			Field:   field + ".header",
			Message: fmt.Sprintf("invalid RFC 7230 HTTP header name %q", inj.Header),
		}
	}

	if err := validateHeaderPrefix(field+".prefix", inj.Prefix); err != nil {
		return nil, err
	}

	return &NormalizedInjection{
		Location: loc,
		Header:   inj.Header,
		Prefix:   inj.Prefix,
	}, nil
}

func validateHeaderPrefix(field, prefix string) error {
	for i := 0; i < len(prefix); i++ {
		b := prefix[i]
		if b < 0x20 || b > 0x7e {
			return &ValidationError{
				Field:   field,
				Message: fmt.Sprintf("header prefix contains forbidden control or non-ASCII byte 0x%02x at offset %d", b, i),
			}
		}
	}
	return nil
}

func validateMediatedHosts(field string, hosts []string, allow []v1alpha1.NetworkAllowRule) ([]string, error) {
	if len(hosts) == 0 {
		return nil, &ValidationError{
			Field:   field,
			Message: `at least one host is required when expose is "mediated"`,
		}
	}

	seen := make(map[string]bool, len(hosts))
	normalized := make([]string, 0, len(hosts))

	for i, h := range hosts {
		hostField := fmt.Sprintf("%s[%d]", field, i)
		if err := validateHostPattern(hostField, h); err != nil {
			return nil, err
		}

		coveredHTTP, coveredTLS := checkHostCoverage(h, allow)
		if !coveredHTTP {
			if coveredTLS {
				return nil, &CapabilityError{
					Field:   hostField,
					Message: fmt.Sprintf("credential host %q is only covered by a protocol \"tls\" rule; mediated credentials require an http or https rule in spec.network.allow", h),
				}
			}
			return nil, &CapabilityError{
				Field:   hostField,
				Message: fmt.Sprintf("credential host %q is not covered by any http or https rule in spec.network.allow (refusing implicit egress widening)", h),
			}
		}

		if !seen[h] {
			seen[h] = true
			normalized = append(normalized, h)
		}
	}

	sort.Strings(normalized)
	return normalized, nil
}

func validateHostPattern(field, host string) error {
	if host == "" {
		return &ValidationError{
			Field:   field,
			Message: "host must not be empty",
		}
	}
	if len(host) > 253 {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("host %q exceeds 253 characters", host),
		}
	}
	if host == "*" {
		return &ValidationError{
			Field:   field,
			Message: `bare wildcard "*" is forbidden`,
		}
	}
	if strings.Contains(host, "**") {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("multi-label wildcard %q is not permitted", host),
		}
	}
	if strings.ContainsAny(host, ":/ \t\r\n") || strings.HasSuffix(host, ".") {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("host %q must be a bare lowercase DNS hostname or leftmost single-label wildcard without scheme, port, whitespace, or trailing dot", host),
		}
	}
	if net.ParseIP(host) != nil {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("IP literal %q is not permitted as a credential host", host),
		}
	}
	if _, _, err := net.ParseCIDR(host); err == nil {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("CIDR literal %q is not permitted as a credential host", host),
		}
	}

	check := host
	isWildcard := false
	if strings.HasPrefix(host, "*.") {
		isWildcard = true
		check = strings.TrimPrefix(host, "*.")
	}
	if strings.Contains(check, "*") {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("wildcard * is only permitted as the complete leftmost label in %q", host),
		}
	}

	labels := strings.Split(check, ".")
	if isWildcard && len(labels) < 2 {
		return &ValidationError{
			Field:   field,
			Message: fmt.Sprintf("TLD-only wildcard %q is forbidden", host),
		}
	}
	for _, label := range labels {
		if !dnsLabelRe.MatchString(label) {
			return &ValidationError{
				Field:   field,
				Message: fmt.Sprintf("invalid DNS label %q in host %q", label, host),
			}
		}
	}
	return nil
}

// checkHostCoverage returns (coveredByHTTPorHTTPS, coveredByTLS) for a validated credential host.
func checkHostCoverage(credHost string, allow []v1alpha1.NetworkAllowRule) (bool, bool) {
	var coveredHTTP, coveredTLS bool
	for _, rule := range allow {
		if !isValidAllowRuleHost(rule.Host) {
			continue
		}
		if !ruleHostCovers(rule.Host, credHost) {
			continue
		}
		proto := rule.Protocol
		if proto == "" {
			proto = "https"
		}
		switch proto {
		case "http", "https":
			coveredHTTP = true
		case "tls":
			coveredTLS = true
		}
	}
	return coveredHTTP, coveredTLS
}

func isValidAllowRuleHost(host string) bool {
	return validateHostPattern("rule.host", host) == nil
}

// ruleHostCovers reports whether a validated network.allow rule host covers a validated credential host.
// Bare "*" is never accepted. A single-label wildcard "*.example.com" covers "*.example.com"
// and single-label subdomains "api.example.com", but not the apex "example.com" or nested "a.b.example.com".
func ruleHostCovers(ruleHost, credHost string) bool {
	if ruleHost == credHost {
		return true
	}
	if strings.HasPrefix(ruleHost, "*.") && !strings.HasPrefix(credHost, "*.") {
		suffix := strings.TrimPrefix(ruleHost, "*") // ".example.com"
		if strings.HasSuffix(credHost, suffix) {
			left := strings.TrimSuffix(credHost, suffix)
			return left != "" && !strings.Contains(left, ".")
		}
	}
	return false
}
