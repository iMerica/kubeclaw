package credential

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var (
	// credNameRe enforces strict lowercase DNS-label identifiers for logical credential names (C-01).
	credNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	// secretIdentRe enforces strict, shell-safe secret names and keys without slashes or traversal (C-01).
	secretIdentRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)

	// envVarRe enforces strict POSIX environment variable names (C-01).
	envVarRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

	// rfc7230HeaderRe enforces RFC 7230 tchar tokens for HTTP header field names (C-01).
	rfc7230HeaderRe = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")

	// dnsLabelRe enforces lowercase RFC 1123 DNS labels.
	dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	// placeholderRe validates custom secret placeholders parsed from untrusted sbx output (C-01).
	placeholderRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,254}$`)

	validProviders = map[string]bool{
		"default":   true,
		"env":       true,
		"vault":     true,
		"aws":       true,
		"gcp":       true,
		"1password": true,
	}
)

type validatedPlan struct {
	ref         backend.WorkloadRef
	sandboxName string
	creds       []intent.CredentialIntent
	gatewayCnt  int
	unsafeEnv   bool
	warnings    []string
}

func validateWorkloadIntent(desired *intent.OpenClawIntent) (validatedPlan, error) {
	if desired == nil {
		return validatedPlan{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != "" && desired.Runtime.Target != intent.TargetLocal {
		return validatedPlan{}, backend.NewError(
			desired.Runtime.Target,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("docker credential backend only supports target %q, got %q", intent.TargetLocal, desired.Runtime.Target),
			"route kubernetes workloads to the production Kubernetes backend",
			backend.ErrCapabilityUnsupported,
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	sandboxName, err := dockerruntime.SandboxNameForRef(ref)
	if err != nil {
		return validatedPlan{}, err
	}

	if desired.Network.Default != "" && !strings.EqualFold(strings.TrimSpace(desired.Network.Default), "deny") {
		return validatedPlan{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("network.default must be \"deny\", got %q", desired.Network.Default),
			"set spec.network.default to 'deny'",
			backend.ErrPolicyViolation,
		)
	}

	if desired.Isolation.Level != "" &&
		desired.Isolation.Level != intent.IsolationSandboxed &&
		desired.Isolation.Level != intent.IsolationStrict {
		return validatedPlan{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid isolation level %q (expected %q or %q)", desired.Isolation.Level, intent.IsolationSandboxed, intent.IsolationStrict),
			"set spec.isolation.level to 'sandboxed' or 'strict'",
			intent.ErrValidation,
		)
	}

	sortedCreds := slices.Clone(desired.Credentials)
	slices.SortFunc(sortedCreds, func(a, b intent.CredentialIntent) int {
		return strings.Compare(a.Name, b.Name)
	})

	seenNames := make(map[string]struct{}, len(sortedCreds))
	seenEnv := make(map[string]string, len(sortedCreds))
	normalized := make([]intent.CredentialIntent, 0, len(sortedCreds))
	gatewayCnt := 0
	unsafeEnv := false
	var warnings []string

	for _, cred := range sortedCreds {
		baseField := fmt.Sprintf("spec.credentials[%q]", cred.Name)
		if !credNameRe.MatchString(cred.Name) {
			return validatedPlan{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid credential name %q: must match %s", cred.Name, credNameRe.String()),
				"use a lowercase DNS-label identifier for credential names",
				intent.ErrValidation,
			)
		}
		if _, dup := seenNames[cred.Name]; dup {
			return validatedPlan{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("duplicate credential name %q", cred.Name),
				"assign unique names to each declared credential",
				intent.ErrValidation,
			)
		}
		seenNames[cred.Name] = struct{}{}
		if isReservedEnvName(cred.Name) || isReservedEnvName(cred.Env) {
			return validatedPlan{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("credential %q uses the reserved name %s", cred.Name, ReservedBrokerTokenEnv),
				"choose a different credential name and env; this name is owned by the browser tools manager",
				intent.ErrValidation,
			)
		}

		if err := validateSecretIdentifier(baseField+".secretName", cred.SecretName); err != nil {
			return validatedPlan{}, err
		}
		if err := validateSecretIdentifier(baseField+".secretKey", cred.SecretKey); err != nil {
			return validatedPlan{}, err
		}

		provider := strings.ToLower(strings.TrimSpace(cred.Provider))
		if provider == "" {
			provider = "default"
		}
		if !validProviders[provider] {
			return validatedPlan{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("unsupported credential provider %q for credential %q", cred.Provider, cred.Name),
				"use one of default, env, vault, aws, gcp, 1password",
				backend.ErrCapabilityUnsupported,
			)
		}

		expose := cred.Expose
		if expose == "" {
			expose = intent.CredentialExposeMediated
		}

		norm := cred
		norm.Provider = provider
		norm.Expose = expose

		switch expose {
		case intent.CredentialExposeMediated:
			if cred.UnsafeAllowEnv {
				return validatedPlan{}, backend.NewError(
					intent.TargetLocal,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q sets unsafeAllowEnv=true with expose=mediated", cred.Name),
					"set unsafeAllowEnv=false when expose is 'mediated'",
					intent.ErrValidation,
				)
			}
			if err := validateEnvVar(baseField+".env", cred.Env, cred.Name, seenEnv); err != nil {
				return validatedPlan{}, err
			}
			inj, err := validateInjection(baseField+".inject", cred.Inject)
			if err != nil {
				return validatedPlan{}, err
			}
			hosts, err := validateMediatedHosts(baseField+".hosts", cred.Hosts, desired.Network.Allow)
			if err != nil {
				return validatedPlan{}, err
			}
			norm.Inject = inj
			norm.Hosts = hosts

		case intent.CredentialExposeGateway:
			if cred.UnsafeAllowEnv {
				return validatedPlan{}, backend.NewError(
					intent.TargetLocal,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q sets unsafeAllowEnv=true with expose=gateway", cred.Name),
					"remove unsafeAllowEnv when expose is 'gateway'",
					intent.ErrValidation,
				)
			}
			if cred.Env != "" || len(cred.Hosts) > 0 || cred.Inject != nil {
				return validatedPlan{}, backend.NewError(
					intent.TargetLocal,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q with expose=gateway must not set env, hosts, or inject", cred.Name),
					"remove env, hosts, and inject from gateway credentials",
					intent.ErrValidation,
				)
			}
			gatewayCnt++

		case intent.CredentialExposeEnv:
			if !cred.UnsafeAllowEnv {
				return validatedPlan{}, backend.NewError(
					intent.TargetLocal,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q uses expose=env without explicit unsafeAllowEnv=true opt-in (C-03)", cred.Name),
					"switch to expose='mediated' or explicitly set unsafeAllowEnv=true under sandboxed isolation",
					backend.ErrPolicyViolation,
				)
			}
			if desired.Isolation.Level == intent.IsolationStrict {
				return validatedPlan{}, backend.NewError(
					intent.TargetLocal,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q cannot use expose=env under isolation.level=strict (C-03)", cred.Name),
					"switch credentials to expose='mediated' or 'gateway', or set isolation.level='sandboxed'",
					backend.ErrPolicyViolation,
				)
			}
			if err := validateEnvVar(baseField+".env", cred.Env, cred.Name, seenEnv); err != nil {
				return validatedPlan{}, err
			}
			if len(cred.Hosts) > 0 || cred.Inject != nil {
				return validatedPlan{}, backend.NewError(
					intent.TargetLocal,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q with expose=env must not set hosts or inject", cred.Name),
					"remove hosts and inject from env credentials",
					intent.ErrValidation,
				)
			}
			norm.IncompatibleWithMemorySnapshot = true
			unsafeEnv = true
			warnings = append(warnings, fmt.Sprintf("credential %q uses unsafe expose=env (%s)", cred.Name, cred.Env))

		default:
			return validatedPlan{}, backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("unsupported credential expose mode %q for credential %q", expose, cred.Name),
				"use expose='mediated', 'gateway', or explicitly opted-in 'env'",
				backend.ErrCapabilityUnsupported,
			)
		}

		normalized = append(normalized, norm)
	}

	return validatedPlan{
		ref:         ref,
		sandboxName: sandboxName,
		creds:       normalized,
		gatewayCnt:  gatewayCnt,
		unsafeEnv:   unsafeEnv,
		warnings:    warnings,
	}, nil
}

func validateSecretIdentifier(field, val string) error {
	if val == "" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s is required", field),
			fmt.Sprintf("set a valid non-empty identifier for %s", field),
			intent.ErrValidation,
		)
	}
	if strings.Contains(val, "..") || !secretIdentRe.MatchString(val) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must match %s without path traversal (C-01)", field, val, secretIdentRe.String()),
			fmt.Sprintf("use alphanumeric, dot, underscore, or hyphen characters for %s", field),
			intent.ErrValidation,
		)
	}
	return nil
}

func validateEnvVar(field, val, credName string, seen map[string]string) error {
	if val == "" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s is required", field),
			"provide a POSIX environment variable name",
			intent.ErrValidation,
		)
	}
	if !envVarRe.MatchString(val) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must match POSIX %s (C-01)", field, val, envVarRe.String()),
			"use uppercase POSIX identifier characters (A-Z, 0-9, _)",
			intent.ErrValidation,
		)
	}
	if prev, exists := seen[val]; exists {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("duplicate env var %q already bound by credential %q", val, prev),
			"assign distinct env variable names to each credential",
			intent.ErrValidation,
		)
	}
	seen[val] = credName
	return nil
}

func validateInjection(field string, inj *intent.CredentialInjectionIntent) (*intent.CredentialInjectionIntent, error) {
	if inj == nil {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s is required when expose is \"mediated\"", field),
			"configure inject.location='header' and inject.header",
			intent.ErrValidation,
		)
	}

	loc := strings.ToLower(strings.TrimSpace(inj.Location))
	if loc == "" {
		loc = "header"
	}
	if loc != "header" {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("mediated credential injection supports only location \"header\", not %q (ADR-009)", loc),
			"set inject.location to 'header' (query and body injection are unsupported)",
			backend.ErrCapabilityUnsupported,
		)
	}

	if inj.Header == "" {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s.header is required", field),
			"specify an RFC 7230 HTTP header name",
			intent.ErrValidation,
		)
	}
	if !rfc7230HeaderRe.MatchString(inj.Header) {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid RFC 7230 HTTP header name %q in %s.header (C-01)", inj.Header, field),
			"use only RFC 7230 token characters for HTTP header names",
			intent.ErrValidation,
		)
	}

	for i := 0; i < len(inj.Prefix); i++ {
		b := inj.Prefix[i]
		if b < 0x20 || b > 0x7e {
			return nil, backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s.prefix contains forbidden control or non-ASCII byte 0x%02x at offset %d (C-01)", field, b, i),
				"use printable ASCII characters only in inject.prefix",
				intent.ErrValidation,
			)
		}
	}

	return &intent.CredentialInjectionIntent{
		Location: loc,
		Header:   inj.Header,
		Prefix:   inj.Prefix,
	}, nil
}

func validateMediatedHosts(field string, hosts []string, allow []intent.NetworkAllowRuleIntent) ([]string, error) {
	if len(hosts) == 0 {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s requires at least one destination host when expose is \"mediated\"", field),
			"specify one or more allowed http/https hosts",
			intent.ErrValidation,
		)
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
				return nil, backend.NewError(
					intent.TargetLocal,
					backend.ComponentCredentials,
					backend.ErrorCodeCapabilityUnsupported,
					fmt.Sprintf("credential host %q is only covered by a protocol \"tls\" rule; mediated credentials require an http or https rule in network.allow (ADR-009)", h),
					"change the network.allow rule protocol to 'https' or 'http' for mediated header injection",
					backend.ErrCapabilityUnsupported,
				)
			}
			return nil, backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("credential host %q is not covered by any http or https rule in network.allow (refusing implicit egress widening, ADR-009)", h),
				fmt.Sprintf("add an explicit http or https allow rule covering %q in spec.network.allow", h),
				backend.ErrCapabilityUnsupported,
			)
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
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must not be empty", field),
			"provide a lowercase DNS hostname or single-label wildcard",
			intent.ErrValidation,
		)
	}
	if len(host) > 253 {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s %q exceeds 253 characters", field, host),
			"use a valid DNS hostname",
			intent.ErrValidation,
		)
	}
	if host == "*" {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("bare wildcard \"*\" is forbidden in %s (C-01)", field),
			"specify an explicit hostname or leftmost single-label wildcard",
			intent.ErrValidation,
		)
	}
	if strings.Contains(host, "**") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("multi-label wildcard %q is not supported portably in %s", host, field),
			"use an exact hostname or single-label wildcard (*.example.com)",
			backend.ErrCapabilityUnsupported,
		)
	}
	if strings.ContainsAny(host, ":/ \t\r\n") || strings.HasSuffix(host, ".") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("host %q in %s must be a bare lowercase DNS hostname or leftmost single-label wildcard", host, field),
			"remove scheme, port, whitespace, and trailing dot",
			intent.ErrValidation,
		)
	}
	if net.ParseIP(host) != nil {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("IP literal %q is forbidden as a credential host in %s", host, field),
			"use a DNS hostname covered by spec.network.allow",
			intent.ErrValidation,
		)
	}
	if _, _, err := net.ParseCIDR(host); err == nil {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("CIDR literal %q is forbidden as a credential host in %s", host, field),
			"use a DNS hostname covered by spec.network.allow",
			intent.ErrValidation,
		)
	}

	check := host
	isWildcard := false
	if strings.HasPrefix(host, "*.") {
		isWildcard = true
		check = strings.TrimPrefix(host, "*.")
	}
	if strings.Contains(check, "*") {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("wildcard * is only permitted as the complete leftmost label in %q", host),
			"use '*.domain.tld' format",
			intent.ErrValidation,
		)
	}

	labels := strings.Split(check, ".")
	if isWildcard && len(labels) < 2 {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("TLD-only wildcard %q is forbidden in %s (C-01)", host, field),
			"include at least two domain labels after '*.'",
			intent.ErrValidation,
		)
	}
	for _, label := range labels {
		if !dnsLabelRe.MatchString(label) {
			return backend.NewError(
				intent.TargetLocal,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid DNS label %q in host %q (%s)", label, host, field),
				"use lowercase RFC 1123 DNS labels",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

func checkHostCoverage(credHost string, allow []intent.NetworkAllowRuleIntent) (bool, bool) {
	var coveredHTTP, coveredTLS bool
	for _, rule := range allow {
		if validateHostPattern("network.allow.host", rule.Host) != nil {
			continue
		}
		if !ruleHostCovers(rule.Host, credHost) {
			continue
		}
		proto := strings.ToLower(strings.TrimSpace(rule.Protocol))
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

func ruleHostCovers(ruleHost, credHost string) bool {
	if ruleHost == credHost {
		return true
	}
	if strings.HasPrefix(ruleHost, "*.") && !strings.HasPrefix(credHost, "*.") {
		suffix := strings.TrimPrefix(ruleHost, "*")
		if strings.HasSuffix(credHost, suffix) {
			left := strings.TrimSuffix(credHost, suffix)
			return left != "" && !strings.Contains(left, ".")
		}
	}
	return false
}

func validatePlaceholder(ph string) error {
	if !placeholderRe.MatchString(ph) {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid secret placeholder identifier %q (C-01)", ph),
			"verify sbx secret ls output format",
			intent.ErrValidation,
		)
	}
	return nil
}

// ReservedBrokerTokenEnv is the sandbox-scoped custom secret env owned by the browser tools
// manager (tools.BrokerTokenEnv). Credential intents may never claim it, and BindCredentials
// never prunes a listed secret bound to exactly this env.
const ReservedBrokerTokenEnv = "KUBECLAW_BROWSER_BROKER_TOKEN"

// isReservedEnvName matches the reserved name in any case so intents cannot shadow it.
func isReservedEnvName(v string) bool {
	return v != "" && strings.EqualFold(strings.TrimSpace(v), ReservedBrokerTokenEnv)
}
