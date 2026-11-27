package credential

import (
	"fmt"
	"net"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

var (
	// credNameRe enforces strict lowercase DNS-label identifiers for logical credential names (C-01).
	credNameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	// dnsLabelRe enforces lowercase RFC 1123 DNS labels (used for host labels and K8s namespaces).
	dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	// secretKeyRe enforces Kubernetes Secret data key syntax without path traversal (C-01).
	secretKeyRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,252}$`)

	// envVarRe enforces strict POSIX environment variable names (C-01).
	envVarRe = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)

	// rfc7230HeaderRe enforces RFC 7230 tchar tokens for HTTP header field names (C-01).
	rfc7230HeaderRe = regexp.MustCompile("^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")

	// placeholderValueRe validates generated kc-ph-* non-secret placeholder tokens.
	placeholderValueRe = regexp.MustCompile(`^kc-ph-[a-zA-Z0-9_-]{8,128}$`)

	validProviders = map[string]bool{
		"default":   true,
		"env":       true,
		"vault":     true,
		"aws":       true,
		"gcp":       true,
		"1password": true,
	}

	// forbiddenInjectHeaders lists HTTP framing/routing headers that must never be
	// overwritten by credential injection to prevent request smuggling or host spoofing.
	forbiddenInjectHeaders = map[string]bool{
		"host":              true,
		"content-length":    true,
		"transfer-encoding": true,
		"connection":        true,
		"upgrade":           true,
		"proxy-connection":  true,
		"te":                true,
	}

	// forbiddenActorSecretEnvFragments identifies reserved gateway/device auth env var names
	// that must NEVER be placed in Actor env or snapshots (C-04 / NT-09).
	forbiddenActorEnvExact = map[string]bool{
		"OPENCLAW_GATEWAY_TOKEN": true,
	}

	// plaintextSecretPatterns detects common durable API keys / tokens / private keys
	// that must never appear in generated manifests, status messages, logs, or Actor env (C-04 / C-05).
	plaintextSecretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`\bsk-(?:live|test)-[A-Za-z0-9_\-]{8,}`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{20,}`),
		regexp.MustCompile(`\bya29\.[0-9A-Za-z_\-]{12,}`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
		regexp.MustCompile(`(?i)\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	}
)

type validatedPlan struct {
	ref                 backend.WorkloadRef
	atespace            string
	actor               string
	tenantSecretNS      string
	gatewayNS           string
	creds               []intent.CredentialIntent
	mediatedCreds       []intent.CredentialIntent
	gatewayCreds        []intent.CredentialIntent
	unsafeEnvCreds      []intent.CredentialIntent
	allowRules          []intent.NetworkAllowRuleIntent
	unsafeEnv           bool
	warnings            []string
	forbiddenNamespaces map[string]bool
}

func buildForbiddenNamespaceSet(cfg Config) map[string]bool {
	set := make(map[string]bool, len(DefaultForbiddenNamespaces)+len(cfg.ForbiddenNamespaces)+3)
	for _, ns := range DefaultForbiddenNamespaces {
		set[strings.ToLower(strings.TrimSpace(ns))] = true
	}
	if ns := strings.ToLower(strings.TrimSpace(cfg.GatewayNamespace)); ns != "" {
		set[ns] = true
	}
	if ns := strings.ToLower(strings.TrimSpace(cfg.SubstrateNamespace)); ns != "" {
		set[ns] = true
	}
	if ns := strings.ToLower(strings.TrimSpace(cfg.ControllerNamespace)); ns != "" {
		set[ns] = true
	}
	for _, ns := range cfg.ForbiddenNamespaces {
		if trimmed := strings.ToLower(strings.TrimSpace(ns)); trimmed != "" {
			set[trimmed] = true
		}
	}
	return set
}

// mergeForbiddenNamespaces returns a fresh set that ALWAYS contains DefaultForbiddenNamespaces,
// every true entry of base, and every non-empty extra namespace (C-05). Callers can never
// shrink the default-forbidden set by passing a nil or partial map.
func mergeForbiddenNamespaces(base map[string]bool, extra ...string) map[string]bool {
	set := make(map[string]bool, len(DefaultForbiddenNamespaces)+len(base)+len(extra))
	for _, ns := range DefaultForbiddenNamespaces {
		set[strings.ToLower(strings.TrimSpace(ns))] = true
	}
	for ns, forbidden := range base {
		if n := strings.ToLower(strings.TrimSpace(ns)); forbidden && n != "" {
			set[n] = true
		}
	}
	for _, ns := range extra {
		if n := strings.ToLower(strings.TrimSpace(ns)); n != "" {
			set[n] = true
		}
	}
	return set
}

// validateWorkloadRefParts requires the canonical (trimmed, "" -> "default") namespace to be
// an RFC 1123 DNS label and the trimmed name to be an RFC 1123 DNS subdomain. This blocks
// refs such as {tenant-a, "b/c"} vs {"tenant-a/b", "c"} from aliasing tracking keys.
func validateWorkloadRefParts(ref backend.WorkloadRef) error {
	ns, name := canonicalRefParts(ref)
	if err := ValidateNamespaceName("workload namespace", ns); err != nil {
		return err
	}
	return validateK8sSecretName("workload name", name)
}

func validateWorkloadIntent(desired *intent.OpenClawIntent, cfg Config) (validatedPlan, error) {
	if desired == nil {
		return validatedPlan{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	if desired.Runtime.Target != "" && desired.Runtime.Target != intent.TargetKubernetes {
		return validatedPlan{}, backend.NewError(
			desired.Runtime.Target,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("kubernetes credential backend only supports target %q, got %q", intent.TargetKubernetes, desired.Runtime.Target),
			"route local workloads to the Docker Sandbox backend",
			backend.ErrCapabilityUnsupported,
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return validatedPlan{}, err
	}
	if err := validateWorkloadRefParts(ref); err != nil {
		return validatedPlan{}, err
	}

	if desired.Network.Default != "" && !strings.EqualFold(strings.TrimSpace(desired.Network.Default), "deny") {
		return validatedPlan{}, backend.NewError(
			intent.TargetKubernetes,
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
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid isolation level %q (expected %q or %q)", desired.Isolation.Level, intent.IsolationSandboxed, intent.IsolationStrict),
			"set spec.isolation.level to 'sandboxed' or 'strict'",
			intent.ErrValidation,
		)
	}

	forbiddenNS := buildForbiddenNamespaceSet(cfg)

	// Resolve tenant secret namespace (C-05: dedicated per-tenant namespace required).
	workloadNS := strings.TrimSpace(desired.Namespace)
	tenantSecretNS := workloadNS
	if cfg.SecretNamespaceForWorkload != nil {
		tenantSecretNS = strings.TrimSpace(cfg.SecretNamespaceForWorkload(ref))
	}

	// C-05: Workloads with credentials must never reside in the isolated model-gateway
	// or control-plane namespaces.
	if len(desired.Credentials) > 0 && workloadNS != "" {
		lowerWL := strings.ToLower(workloadNS)
		if strings.EqualFold(lowerWL, strings.TrimSpace(cfg.GatewayNamespace)) ||
			(lowerWL != "default" && forbiddenNS[lowerWL]) {
			return validatedPlan{}, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-05 violation: workload namespace %q is a forbidden model-gateway or control-plane namespace", workloadNS),
				"deploy OpenClaw workloads in a dedicated tenant namespace separate from model-gateway and control-plane namespaces",
				backend.ErrPolicyViolation,
			)
		}
	}

	// Validate workload namespace itself is not a forbidden gateway/control-plane namespace
	// when any non-gateway credential is declared, and validate tenantSecretNS strictly.
	sortedCreds := slices.Clone(desired.Credentials)
	slices.SortFunc(sortedCreds, func(a, b intent.CredentialIntent) int {
		return strings.Compare(a.Name, b.Name)
	})

	seenNames := make(map[string]struct{}, len(sortedCreds))
	seenEnv := make(map[string]string, len(sortedCreds))
	normalized := make([]intent.CredentialIntent, 0, len(sortedCreds))
	var mediatedCreds []intent.CredentialIntent
	var gatewayCreds []intent.CredentialIntent
	var unsafeEnvCreds []intent.CredentialIntent
	var warnings []string

	for _, cred := range sortedCreds {
		baseField := fmt.Sprintf("spec.credentials[%q]", cred.Name)
		if !credNameRe.MatchString(cred.Name) {
			return validatedPlan{}, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid credential name %q: must match %s (C-01)", cred.Name, credNameRe.String()),
				"use a lowercase RFC 1123 DNS-label identifier for credential names",
				intent.ErrValidation,
			)
		}
		if _, dup := seenNames[cred.Name]; dup {
			return validatedPlan{}, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("duplicate credential name %q", cred.Name),
				"assign unique names to each declared credential",
				intent.ErrValidation,
			)
		}
		seenNames[cred.Name] = struct{}{}

		if err := validateK8sSecretName(baseField+".secretName", cred.SecretName); err != nil {
			return validatedPlan{}, err
		}
		if err := validateK8sSecretKey(baseField+".secretKey", cred.SecretKey); err != nil {
			return validatedPlan{}, err
		}

		provider := strings.ToLower(strings.TrimSpace(cred.Provider))
		if provider == "" {
			provider = "default"
		}
		if !validProviders[provider] {
			return validatedPlan{}, backend.NewError(
				intent.TargetKubernetes,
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
			if err := validateTenantSecretNamespace(tenantSecretNS, forbiddenNS, cfg.GatewayNamespace); err != nil {
				return validatedPlan{}, err
			}
			if cred.UnsafeAllowEnv {
				return validatedPlan{}, backend.NewError(
					intent.TargetKubernetes,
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
			mediatedCreds = append(mediatedCreds, norm)

		case intent.CredentialExposeGateway:
			if cred.UnsafeAllowEnv {
				return validatedPlan{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q sets unsafeAllowEnv=true with expose=gateway", cred.Name),
					"remove unsafeAllowEnv when expose is 'gateway'",
					intent.ErrValidation,
				)
			}
			if cred.Env != "" || len(cred.Hosts) > 0 || cred.Inject != nil {
				return validatedPlan{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q with expose=gateway must not set env, hosts, or inject", cred.Name),
					"remove env, hosts, and inject from gateway credentials; gateway keys are mounted strictly in the isolated Model Gateway namespace",
					intent.ErrValidation,
				)
			}
			gatewayCreds = append(gatewayCreds, norm)

		case intent.CredentialExposeEnv:
			if err := validateTenantSecretNamespace(tenantSecretNS, forbiddenNS, cfg.GatewayNamespace); err != nil {
				return validatedPlan{}, err
			}
			if !cred.UnsafeAllowEnv {
				return validatedPlan{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q uses expose=env without explicit unsafeAllowEnv=true opt-in (C-03)", cred.Name),
					"switch to expose='mediated' or explicitly set unsafeAllowEnv=true under sandboxed isolation with snapshots disabled",
					backend.ErrPolicyViolation,
				)
			}
			if desired.Isolation.Level == intent.IsolationStrict {
				return validatedPlan{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q cannot use expose=env under isolation.level=strict (C-03)", cred.Name),
					"switch credentials to expose='mediated' or 'gateway', or set isolation.level='sandboxed'",
					backend.ErrPolicyViolation,
				)
			}
			if isMemoryOrGoldenSnapshotActive(desired, cfg) {
				return validatedPlan{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodeCapabilityUnsupported,
					fmt.Sprintf("credential %q cannot use expose=env unless snapshotFidelity is explicitly SNAPSHOT_FIDELITY_NONE with memory/golden snapshots and idleSuspend disabled (C-03)", cred.Name),
					"migrate credentials to expose='mediated' or explicitly set SNAPSHOT_FIDELITY_NONE and disable golden snapshots and idleSuspend",
					backend.ErrCapabilityUnsupported,
				)
			}
			if err := validateEnvVar(baseField+".env", cred.Env, cred.Name, seenEnv); err != nil {
				return validatedPlan{}, err
			}
			if len(cred.Hosts) > 0 || cred.Inject != nil {
				return validatedPlan{}, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("credential %q with expose=env must not set hosts or inject", cred.Name),
					"remove hosts and inject from env credentials",
					intent.ErrValidation,
				)
			}
			norm.IncompatibleWithMemorySnapshot = true
			unsafeEnvCreds = append(unsafeEnvCreds, norm)
			warnings = append(warnings, fmt.Sprintf("credential %q uses unsafe expose=env (%s); memory and golden snapshots must remain disabled (C-03)", cred.Name, cred.Env))

		default:
			return validatedPlan{}, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("unsupported credential expose mode %q for credential %q", expose, cred.Name),
				"use expose='mediated', 'gateway', or explicitly opted-in 'env'",
				backend.ErrCapabilityUnsupported,
			)
		}

		normalized = append(normalized, norm)
	}

	// Validate allow rules needed for EgressPolicy compilation (reject bare "*" / invalid ports / invalid protocols).
	normAllow, err := validateAndNormalizeAllowRules(desired.Network.Allow)
	if err != nil {
		return validatedPlan{}, err
	}

	return validatedPlan{
		ref:                 ref,
		atespace:            AtespaceNameForRef(ref),
		actor:               ActorNameForRef(ref),
		tenantSecretNS:      tenantSecretNS,
		gatewayNS:           cfg.GatewayNamespace,
		creds:               normalized,
		mediatedCreds:       mediatedCreds,
		gatewayCreds:        gatewayCreds,
		unsafeEnvCreds:      unsafeEnvCreds,
		allowRules:          normAllow,
		unsafeEnv:           len(unsafeEnvCreds) > 0,
		warnings:            warnings,
		forbiddenNamespaces: forbiddenNS,
	}, nil
}

// isMemoryOrGoldenSnapshotActive reports whether expose: env must be rejected because
// Actor state may be snapshotted (C-03). It fails closed: only an explicit
// SNAPSHOT_FIDELITY_NONE with memory/golden snapshots and idleSuspend disabled is safe.
// "", SNAPSHOT_FIDELITY_UNSPECIFIED (Substrate defaults to MEMORY + golden), VOLUMES,
// ROOTFS, MEMORY, and unknown values all count as active.
func isMemoryOrGoldenSnapshotActive(desired *intent.OpenClawIntent, cfg Config) bool {
	if cfg.MemorySnapshotsEnabled || cfg.GoldenSnapshotsEnabled {
		return true
	}
	if !strings.EqualFold(strings.TrimSpace(cfg.SnapshotFidelity), SnapshotFidelityNone) {
		return true
	}
	if desired == nil || desired.Scale.IdleSuspend {
		return true
	}
	return false
}

// ValidateNamespaceName checks that ns is a valid RFC 1123 Kubernetes namespace label.
func ValidateNamespaceName(field, ns string) error {
	if ns == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must not be empty", field),
			"provide a dedicated RFC 1123 Kubernetes namespace name",
			intent.ErrValidation,
		)
	}
	if !dnsLabelRe.MatchString(ns) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must be a lowercase RFC 1123 DNS label (C-01)", field, ns),
			"use lowercase alphanumeric characters and interior hyphens (max 63 chars)",
			intent.ErrValidation,
		)
	}
	return nil
}

func validateTenantSecretNamespace(ns string, forbidden map[string]bool, gatewayNS string) error {
	if err := ValidateNamespaceName("secretRef namespace", ns); err != nil {
		return err
	}
	lower := strings.ToLower(ns)
	if lower == "default" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			"C-05 violation: shared Kubernetes namespace \"default\" is forbidden for credential grants; k8s-credential-provider-namespace-policy is namespace-granular and requires a dedicated tenant secret namespace",
			"deploy workloads and mediated Secrets in a dedicated per-tenant namespace (not 'default')",
			backend.ErrPolicyViolation,
		)
	}
	if strings.EqualFold(lower, strings.TrimSpace(gatewayNS)) || forbidden[lower] ||
		slices.Contains(DefaultForbiddenNamespaces, lower) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-05/NT-08 violation: forbidden SecretRef namespace %q cannot be authorized for agent credential mediation (model-gateway and control-plane namespaces are strictly isolated)", ns),
			"move agent Secrets into a dedicated per-tenant secret namespace never shared with model-gateway or control-plane components",
			backend.ErrPolicyViolation,
		)
	}
	return nil
}

// validateK8sSecretName validates a Kubernetes Secret metadata.name (RFC 1123 DNS subdomain, no path traversal).
func validateK8sSecretName(field, name string) error {
	if name == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s is required", field),
			fmt.Sprintf("set a valid Kubernetes Secret name for %s", field),
			intent.ErrValidation,
		)
	}
	if len(name) > 253 || strings.Contains(name, "..") || strings.ContainsAny(name, "/\\ \t\r\n") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must be a valid RFC 1123 DNS subdomain without path traversal (C-01)", field, name),
			"use lowercase alphanumeric characters, hyphens, and interior dots (max 253 chars)",
			intent.ErrValidation,
		)
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabelRe.MatchString(label) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid %s %q: label %q is not a valid RFC 1123 DNS label (C-01)", field, name, label),
				"use lowercase alphanumeric characters and interior hyphens in Kubernetes Secret names",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

// validateK8sSecretKey validates a Kubernetes Secret data key without slashes or traversal (C-01).
func validateK8sSecretKey(field, key string) error {
	if key == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s is required", field),
			fmt.Sprintf("set a valid Kubernetes Secret data key for %s", field),
			intent.ErrValidation,
		)
	}
	if strings.Contains(key, "..") || !secretKeyRe.MatchString(key) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must match %s without path traversal (C-01)", field, key, secretKeyRe.String()),
			"use alphanumeric, dot, underscore, or hyphen characters without '..' or '/'",
			intent.ErrValidation,
		)
	}
	return nil
}

func validateEnvVar(field, val, credName string, seen map[string]string) error {
	if val == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s is required", field),
			"provide a POSIX environment variable name",
			intent.ErrValidation,
		)
	}
	if !envVarRe.MatchString(val) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid %s %q: must match POSIX %s (C-01)", field, val, envVarRe.String()),
			"use uppercase POSIX identifier characters (A-Z, 0-9, _)",
			intent.ErrValidation,
		)
	}
	if upperVal := strings.ToUpper(val); forbiddenActorEnvExact[upperVal] || strings.Contains(upperVal, "OPENCLAW_GATEWAY_TOKEN") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-04 violation: env var %q is reserved and forbidden in Actor credential bindings (never bake OPENCLAW_GATEWAY_TOKEN into Actor env or snapshots)", val),
			"remove OPENCLAW_GATEWAY_TOKEN from spec.credentials; per-actor gateway auth is managed outside Actor env/snapshots",
			backend.ErrPolicyViolation,
		)
	}
	if prev, exists := seen[val]; exists {
		return backend.NewError(
			intent.TargetKubernetes,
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
			intent.TargetKubernetes,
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
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("mediated credential injection supports only location \"header\", not %q (ADR-009: ateapi/v1 HttpRuleEffects only supports replaceHeaders)", loc),
			"set inject.location to 'header' (query and body injection are unsupported)",
			backend.ErrCapabilityUnsupported,
		)
	}

	if inj.Header == "" {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s.header is required", field),
			"specify an RFC 7230 HTTP header name",
			intent.ErrValidation,
		)
	}
	if !rfc7230HeaderRe.MatchString(inj.Header) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid RFC 7230 HTTP header name %q in %s.header (C-01)", inj.Header, field),
			"use only RFC 7230 token characters for HTTP header names",
			intent.ErrValidation,
		)
	}
	if forbiddenInjectHeaders[strings.ToLower(inj.Header)] {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("forbidden HTTP framing/routing header %q in %s.header (C-01)", inj.Header, field),
			"inject credentials into authentication headers such as Authorization or X-API-Key",
			backend.ErrPolicyViolation,
		)
	}

	for i := 0; i < len(inj.Prefix); i++ {
		b := inj.Prefix[i]
		if b < 0x20 || b > 0x7e {
			return nil, backend.NewError(
				intent.TargetKubernetes,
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
			intent.TargetKubernetes,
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
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodeCapabilityUnsupported,
					fmt.Sprintf("credential host %q is only covered by a protocol \"tls\" rule; mediated credentials require an http or https rule in network.allow (ADR-009: tlsPassthrough cannot apply replaceHeaders)", h),
					"change the network.allow rule protocol to 'https' or 'http' for mediated header injection",
					backend.ErrCapabilityUnsupported,
				)
			}
			return nil, backend.NewError(
				intent.TargetKubernetes,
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

func validateAndNormalizeAllowRules(allow []intent.NetworkAllowRuleIntent) ([]intent.NetworkAllowRuleIntent, error) {
	out := make([]intent.NetworkAllowRuleIntent, 0, len(allow))
	seenHostPort := make(map[string]string, len(allow))
	for i, r := range allow {
		field := fmt.Sprintf("spec.network.allow[%d]", i)
		if err := validateHostPattern(field+".host", r.Host); err != nil {
			return nil, err
		}
		proto := strings.ToLower(strings.TrimSpace(r.Protocol))
		if proto == "" {
			proto = "https"
		}
		switch proto {
		case "http", "https", "tls":
		default:
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodeCapabilityUnsupported,
				fmt.Sprintf("unsupported protocol %q in %s (Agent Substrate ateapi/v1 supports only http, https, and tls)", r.Protocol, field),
				"use protocol 'https', 'http', or 'tls'",
				backend.ErrCapabilityUnsupported,
			)
		}
		port := r.Port
		if port == 0 && r.PortExplicit {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s.port 0 was set explicitly and is out of range [1, 65535]", field),
				"omit the port to use the protocol default, or specify a port between 1 and 65535",
				intent.ErrValidation,
			)
		}
		if port == 0 {
			switch proto {
			case "https":
				port = 443
			case "http":
				port = 80
			default:
				return nil, backend.NewError(
					intent.TargetKubernetes,
					backend.ComponentCredentials,
					backend.ErrorCodePolicyViolation,
					fmt.Sprintf("%s.port is required for protocol \"tls\"", field),
					"specify an explicit port for protocol 'tls'",
					intent.ErrValidation,
				)
			}
		}
		if port < 1 || port > 65535 {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s.port %d out of range [1, 65535]", field, port),
				"specify a port between 1 and 65535",
				intent.ErrValidation,
			)
		}
		// Reject any duplicate host:port (identical or protocol-conflicting), matching the
		// network backend and ateapi admission.
		hpKey := fmt.Sprintf("%s:%d", r.Host, port)
		if prevProto, dup := seenHostPort[hpKey]; dup {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("%s duplicates host:port %q (already declared with protocol %q)", field, hpKey, prevProto),
				"remove duplicate host:port entries from spec.network.allow",
				intent.ErrValidation,
			)
		}
		seenHostPort[hpKey] = proto
		norm := r
		norm.Protocol = proto
		norm.Port = port
		out = append(out, norm)
	}
	return out, nil
}

func validateHostPattern(field, host string) error {
	if host == "" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s must not be empty", field),
			"provide a lowercase DNS hostname or single-label wildcard",
			intent.ErrValidation,
		)
	}
	if len(host) > 253 {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s %q exceeds 253 characters", field, host),
			"use a valid DNS hostname",
			intent.ErrValidation,
		)
	}
	if host == "*" {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("bare wildcard \"*\" is forbidden in %s (C-01)", field),
			"specify an explicit hostname or leftmost single-label wildcard",
			intent.ErrValidation,
		)
	}
	if strings.Contains(host, "**") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("multi-label wildcard %q is not supported by Agent Substrate ateapi/v1 in %s", host, field),
			"use an exact hostname or single-label wildcard (*.example.com)",
			backend.ErrCapabilityUnsupported,
		)
	}
	if strings.ContainsAny(host, ":/ \t\r\n?[]") || strings.HasSuffix(host, ".") {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("host %q in %s must be a bare lowercase DNS hostname or leftmost single-label wildcard", host, field),
			"remove scheme, port, glob, whitespace, and trailing dot",
			intent.ErrValidation,
		)
	}
	if net.ParseIP(host) != nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("IP literal %q is forbidden in %s (Agent Substrate ateapi/v1 rejects IP literals)", host, field),
			"use a DNS hostname covered by spec.network.allow",
			intent.ErrValidation,
		)
	}
	if _, _, err := net.ParseCIDR(host); err == nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("CIDR literal %q is forbidden in %s (Agent Substrate ateapi/v1 rejects CIDR literals)", host, field),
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
			intent.TargetKubernetes,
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
			intent.TargetKubernetes,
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
				intent.TargetKubernetes,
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

// ValidateNoSecretLeaks scans generated manifests, status text, errors, or snapshot artifacts
// for common plaintext secret prefixes and optional explicit canary values (C-04 / C-05 / NT-08).
func ValidateNoSecretLeaks(artifactName, content string, canaries ...string) error {
	for _, pat := range plaintextSecretPatterns {
		if pat.MatchString(content) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/C-05 violation: detected plaintext secret pattern in %s", artifactName),
				"never embed plaintext secret values in manifests, logs, status, errors, or Actor snapshots",
				backend.ErrPolicyViolation,
			)
		}
	}
	for _, canary := range canaries {
		c := strings.TrimSpace(canary)
		if c != "" && strings.Contains(content, c) {
			return backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("C-04/C-05 violation: detected leaked secret canary in %s", artifactName),
				"ensure secret values remain strictly in Kubernetes Secrets resolved by k8s-credential-provider or Model Gateway",
				backend.ErrPolicyViolation,
			)
		}
	}
	return nil
}
