package compiler

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Option configures a Compiler instance.
type Option func(*Compiler)

// WithTelemetry sets the default backend-neutral OpenTelemetry export
// configuration attached to compiled plans.
func WithTelemetry(cfg backend.TelemetryConfig) Option {
	return func(c *Compiler) {
		c.Telemetry = cloneTelemetryConfig(cfg)
	}
}

// Compiler compiles a normalized OpenClawIntent into a deterministic,
// backend-neutral CompiledPlan without performing any cluster, container,
// filesystem, or network side effects.
type Compiler struct {
	Telemetry backend.TelemetryConfig
}

// NewCompiler returns a Compiler configured with opts.
func NewCompiler(opts ...Option) *Compiler {
	c := &Compiler{}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// Compile validates in fail-closed and produces a deterministic, backend-neutral
// apply plan with canonical stage ordering:
// Storage -> NetworkPolicy -> Credentials -> ModelGateway -> Runtime -> Telemetry.
func (c *Compiler) Compile(in *intent.OpenClawIntent) (*CompiledPlan, error) {
	if err := validateIntent(in); err != nil {
		return nil, err
	}

	ref := backend.WorkloadRefFromIntent(in)
	telemetryCfg := c.resolveTelemetryConfig(ref)
	req := extractRequirements(in, telemetryCfg)
	snapshotSafe := !req.HasUnsafeEnvCredentials && !req.IncompatibleWithMemorySnapshot

	storageSpec := buildStorageSpec(in.Persistence)
	networkSpec := buildNetworkPolicySpec(in.Network)
	credSpec := buildCredentialsSpec(in.Credentials, snapshotSafe)
	modelSpec := buildModelGatewaySpec(in.Model)
	runtimeSpec := buildRuntimeSpec(in)
	telemetrySpec := &TelemetryOperationSpec{Config: telemetryCfg}

	ops := []Operation{
		{
			ID:        "ensure-storage",
			Order:     1,
			Kind:      OperationEnsureStorage,
			Component: backend.ComponentStorage,
			Ref:       ref,
			Spec:      OperationSpec{Storage: storageSpec},
		},
		{
			ID:        "apply-network-policy",
			Order:     2,
			Kind:      OperationApplyNetworkPolicy,
			Component: backend.ComponentNetworkPolicy,
			Ref:       ref,
			Spec:      OperationSpec{NetworkPolicy: networkSpec},
		},
		{
			ID:        "bind-credentials",
			Order:     3,
			Kind:      OperationBindCredentials,
			Component: backend.ComponentCredentials,
			Ref:       ref,
			Spec:      OperationSpec{Credentials: credSpec},
			DependsOn: []string{"apply-network-policy"},
		},
		{
			ID:        "reconcile-model-gateway",
			Order:     4,
			Kind:      OperationReconcileModelGateway,
			Component: backend.ComponentModelGateway,
			Ref:       ref,
			Spec:      OperationSpec{ModelGateway: modelSpec},
			DependsOn: []string{"apply-network-policy", "bind-credentials"},
		},
		{
			ID:        "ensure-runtime",
			Order:     5,
			Kind:      OperationEnsureRuntime,
			Component: backend.ComponentRuntime,
			Ref:       ref,
			Spec:      OperationSpec{Runtime: runtimeSpec},
			DependsOn: []string{"ensure-storage", "apply-network-policy", "bind-credentials", "reconcile-model-gateway"},
		},
		{
			ID:        "configure-telemetry",
			Order:     6,
			Kind:      OperationConfigureTelemetry,
			Component: backend.ComponentTelemetry,
			Ref:       ref,
			Spec:      OperationSpec{Telemetry: telemetrySpec},
			DependsOn: []string{"ensure-runtime"},
		},
	}

	if err := hashOperations(ops); err != nil {
		return nil, err
	}

	plan := &CompiledPlan{
		Mode:           PlanModeApply,
		Ref:            ref,
		Target:         in.Runtime.Target,
		IsolationLevel: in.Isolation.Level,
		Operations:     ops,
		TeardownOrder:  teardownOrderFor(in.Persistence),
		Requirements:   req,
		SnapshotSafe:   snapshotSafe,
	}

	digest, err := hashPlan(plan)
	if err != nil {
		return nil, err
	}
	plan.Digest = digest
	return plan, nil
}

// CompileTeardown validates in fail-closed and produces a deterministic,
// reverse-ordered teardown plan:
// Telemetry -> Runtime -> ModelGateway -> Credentials -> NetworkPolicy -> Storage
// (omitting DeleteStorage when Persistence.Enabled is true and Retention is retain).
func (c *Compiler) CompileTeardown(in *intent.OpenClawIntent) (*CompiledPlan, error) {
	if err := validateIntent(in); err != nil {
		return nil, err
	}

	ref := backend.WorkloadRefFromIntent(in)
	telemetryCfg := c.resolveTelemetryConfig(ref)
	req := extractRequirements(in, telemetryCfg)
	snapshotSafe := !req.HasUnsafeEnvCredentials && !req.IncompatibleWithMemorySnapshot
	retainStorage := shouldRetainStorage(in.Persistence)
	teardownOrder := teardownOrderFor(in.Persistence)

	ops := []Operation{
		{
			ID:        "delete-telemetry",
			Order:     1,
			Kind:      OperationDeleteTelemetry,
			Component: backend.ComponentTelemetry,
			Ref:       ref,
			Spec:      OperationSpec{Delete: &DeleteOperationSpec{}},
		},
		{
			ID:        "delete-runtime",
			Order:     2,
			Kind:      OperationDeleteRuntime,
			Component: backend.ComponentRuntime,
			Ref:       ref,
			Spec:      OperationSpec{Delete: &DeleteOperationSpec{}},
			DependsOn: []string{"delete-telemetry"},
		},
		{
			ID:        "delete-model-gateway",
			Order:     3,
			Kind:      OperationDeleteModelGateway,
			Component: backend.ComponentModelGateway,
			Ref:       ref,
			Spec:      OperationSpec{Delete: &DeleteOperationSpec{}},
			DependsOn: []string{"delete-runtime"},
		},
		{
			ID:        "unbind-credentials",
			Order:     4,
			Kind:      OperationUnbindCredentials,
			Component: backend.ComponentCredentials,
			Ref:       ref,
			Spec:      OperationSpec{Delete: &DeleteOperationSpec{}},
			DependsOn: []string{"delete-runtime", "delete-model-gateway"},
		},
		{
			ID:        "delete-network-policy",
			Order:     5,
			Kind:      OperationDeleteNetworkPolicy,
			Component: backend.ComponentNetworkPolicy,
			Ref:       ref,
			Spec:      OperationSpec{Delete: &DeleteOperationSpec{}},
			DependsOn: []string{"delete-runtime", "delete-model-gateway", "unbind-credentials"},
		},
	}

	if !retainStorage {
		ops = append(ops, Operation{
			ID:        "delete-storage",
			Order:     6,
			Kind:      OperationDeleteStorage,
			Component: backend.ComponentStorage,
			Ref:       ref,
			Spec: OperationSpec{
				Delete: &DeleteOperationSpec{
					RetainStorage:   false,
					RetentionPolicy: in.Persistence.Retention,
				},
			},
			DependsOn: []string{"delete-runtime"},
		})
	}

	if err := hashOperations(ops); err != nil {
		return nil, err
	}

	plan := &CompiledPlan{
		Mode:           PlanModeTeardown,
		Ref:            ref,
		Target:         in.Runtime.Target,
		IsolationLevel: in.Isolation.Level,
		Operations:     ops,
		TeardownOrder:  teardownOrder,
		Requirements:   req,
		SnapshotSafe:   snapshotSafe,
	}

	digest, err := hashPlan(plan)
	if err != nil {
		return nil, err
	}
	plan.Digest = digest
	return plan, nil
}

func (c *Compiler) resolveTelemetryConfig(ref backend.WorkloadRef) backend.TelemetryConfig {
	if c == nil {
		return backend.TelemetryConfig{}
	}
	cfg := cloneTelemetryConfig(c.Telemetry)
	if cfg.Enabled && strings.TrimSpace(cfg.ServiceName) == "" {
		cfg.ServiceName = ref.Name
	}
	return cfg
}

func cloneTelemetryConfig(cfg backend.TelemetryConfig) backend.TelemetryConfig {
	out := cfg
	if cfg.ResourceAttrs != nil {
		out.ResourceAttrs = maps.Clone(cfg.ResourceAttrs)
	}
	return out
}

func shouldRetainStorage(p intent.PersistenceIntent) bool {
	return p.Enabled && p.Retention == intent.RetentionRetain
}

func teardownOrderFor(p intent.PersistenceIntent) []OperationKind {
	order := []OperationKind{
		OperationDeleteTelemetry,
		OperationDeleteRuntime,
		OperationDeleteModelGateway,
		OperationUnbindCredentials,
		OperationDeleteNetworkPolicy,
	}
	if !shouldRetainStorage(p) {
		order = append(order, OperationDeleteStorage)
	}
	return order
}

func validateIntent(in *intent.OpenClawIntent) error {
	if in == nil {
		return &intent.ValidationError{
			Field:   "intent",
			Message: "intent must not be nil",
		}
	}
	if strings.TrimSpace(in.Name) == "" {
		return &intent.ValidationError{
			Field:   "name",
			Message: "workload name is required",
		}
	}
	if !backend.IsValidTarget(in.Runtime.Target) {
		return &intent.ValidationError{
			Field:   "runtime.target",
			Message: fmt.Sprintf("invalid runtime target %q (expected %q or %q)", in.Runtime.Target, intent.TargetLocal, intent.TargetKubernetes),
		}
	}
	switch in.Isolation.Level {
	case intent.IsolationSandboxed, intent.IsolationStrict:
	default:
		return &intent.ValidationError{
			Field:   "isolation.level",
			Message: fmt.Sprintf("invalid isolation level %q (expected %q or %q)", in.Isolation.Level, intent.IsolationSandboxed, intent.IsolationStrict),
		}
	}
	if in.Scale.MinReady < 0 {
		return &intent.ValidationError{
			Field:   "scale.minReady",
			Message: fmt.Sprintf("scale.minReady must be non-negative, got %d", in.Scale.MinReady),
		}
	}
	if in.Scale.MaxSessions < 0 {
		return &intent.ValidationError{
			Field:   "scale.maxSessions",
			Message: fmt.Sprintf("scale.maxSessions must be non-negative, got %d", in.Scale.MaxSessions),
		}
	}
	if strings.ToLower(strings.TrimSpace(in.Network.Default)) != "deny" {
		return &intent.ValidationError{
			Field:   "network.default",
			Message: fmt.Sprintf("network.default must be \"deny\", got %q", in.Network.Default),
		}
	}

	for i, rule := range in.Network.Allow {
		if err := validateNetworkRule(fmt.Sprintf("network.allow[%d]", i), rule.Host, rule.Port, rule.Protocol); err != nil {
			return err
		}
	}
	if in.Network.Extensions != nil {
		for i, rule := range in.Network.Extensions.Deny {
			if err := validateNetworkRule(fmt.Sprintf("network.extensions.deny[%d]", i), rule.Host, rule.Port, rule.Protocol); err != nil {
				return err
			}
		}
		for i, c := range in.Network.Extensions.HTTPConstraints {
			if strings.TrimSpace(c.Host) == "" {
				return &intent.ValidationError{
					Field:   fmt.Sprintf("network.extensions.httpConstraints[%d].host", i),
					Message: "host is required",
				}
			}
		}
		for i, cidr := range in.Network.Extensions.CIDRs {
			if strings.TrimSpace(cidr) == "" {
				return &intent.ValidationError{
					Field:   fmt.Sprintf("network.extensions.cidrs[%d]", i),
					Message: "cidr must not be empty",
				}
			}
		}
	}

	for i, cred := range in.Credentials {
		field := fmt.Sprintf("credentials[%d]", i)
		if strings.TrimSpace(cred.Name) == "" {
			return &intent.ValidationError{Field: field + ".name", Message: "credential name is required"}
		}
		if strings.TrimSpace(cred.SecretName) == "" {
			return &intent.ValidationError{Field: field + ".secretName", Message: "credential secretName is required"}
		}
		if strings.TrimSpace(cred.SecretKey) == "" {
			return &intent.ValidationError{Field: field + ".secretKey", Message: "credential secretKey is required"}
		}
		switch cred.Expose {
		case intent.CredentialExposeMediated, intent.CredentialExposeGateway:
		case intent.CredentialExposeEnv:
			if !cred.UnsafeAllowEnv {
				return &intent.ValidationError{
					Field:   field + ".unsafeAllowEnv",
					Message: "expose=env requires unsafeAllowEnv=true",
				}
			}
		default:
			return &intent.ValidationError{
				Field:   field + ".expose",
				Message: fmt.Sprintf("unsupported credential expose mode %q", cred.Expose),
			}
		}
	}

	switch in.Model.Provider {
	case intent.ModelProviderAnthropic,
		intent.ModelProviderOpenAI,
		intent.ModelProviderGemini,
		intent.ModelProviderVertex,
		intent.ModelProviderCustom:
	default:
		return &intent.ValidationError{
			Field:   "model.provider",
			Message: fmt.Sprintf("invalid model provider %q", in.Model.Provider),
		}
	}
	if strings.TrimSpace(in.Model.Model) == "" {
		return &intent.ValidationError{
			Field:   "model.model",
			Message: "model name is required",
		}
	}
	for i, fb := range in.Model.Fallbacks {
		switch fb.Provider {
		case intent.ModelProviderAnthropic,
			intent.ModelProviderOpenAI,
			intent.ModelProviderGemini,
			intent.ModelProviderVertex,
			intent.ModelProviderCustom:
		default:
			return &intent.ValidationError{
				Field:   fmt.Sprintf("model.fallbacks[%d].provider", i),
				Message: fmt.Sprintf("invalid fallback model provider %q", fb.Provider),
			}
		}
		if strings.TrimSpace(fb.Model) == "" {
			return &intent.ValidationError{
				Field:   fmt.Sprintf("model.fallbacks[%d].model", i),
				Message: "fallback model name is required",
			}
		}
	}

	if in.Persistence.SizeBytes < 0 {
		return &intent.ValidationError{
			Field:   "persistence.sizeBytes",
			Message: fmt.Sprintf("persistence.sizeBytes must be non-negative, got %d", in.Persistence.SizeBytes),
		}
	}
	if in.Persistence.Enabled {
		switch in.Persistence.Retention {
		case intent.RetentionRetain, intent.RetentionDelete:
		default:
			return &intent.ValidationError{
				Field:   "persistence.retention",
				Message: fmt.Sprintf("invalid persistence retention %q (expected %q or %q)", in.Persistence.Retention, intent.RetentionRetain, intent.RetentionDelete),
			}
		}
	} else if in.Persistence.Retention != "" {
		switch in.Persistence.Retention {
		case intent.RetentionRetain, intent.RetentionDelete:
		default:
			return &intent.ValidationError{
				Field:   "persistence.retention",
				Message: fmt.Sprintf("invalid persistence retention %q (expected %q or %q)", in.Persistence.Retention, intent.RetentionRetain, intent.RetentionDelete),
			}
		}
	}

	if in.Tools.Browser && in.Tools.BrowserPolicy != nil && in.Tools.BrowserPolicy.AllowNoSandbox {
		return &intent.ValidationError{
			Field:   "tools.browserPolicy.allowNoSandbox",
			Message: "browser sandbox cannot be disabled",
		}
	}

	return nil
}

func validateNetworkRule(field, host string, port int32, protocol string) error {
	trimmedHost := strings.TrimSpace(host)
	if trimmedHost == "" || trimmedHost != host {
		return &intent.ValidationError{
			Field:   field + ".host",
			Message: "host must be non-empty without surrounding whitespace",
		}
	}
	if trimmedHost == "*" {
		return &intent.ValidationError{
			Field:   field + ".host",
			Message: `bare wildcard "*" is forbidden`,
		}
	}
	if port < 1 || port > 65535 {
		return &intent.ValidationError{
			Field:   field + ".port",
			Message: fmt.Sprintf("port %d out of range [1, 65535]", port),
		}
	}
	if strings.TrimSpace(protocol) == "" {
		return &intent.ValidationError{
			Field:   field + ".protocol",
			Message: "protocol is required",
		}
	}
	return nil
}

func extractRequirements(in *intent.OpenClawIntent, telemetryCfg backend.TelemetryConfig) PlanRequirements {
	req := PlanRequirements{
		IsolationLevel:          in.Isolation.Level,
		RequiresDefaultDeny:     strings.EqualFold(strings.TrimSpace(in.Network.Default), "deny"),
		RequiresModelGateway:    in.Model.Gateway.Required || len(in.Model.GatewayCredentials) > 0,
		RequiresRPM:             in.Model.Limits.RequestsPerMinute != nil,
		RequiresTPM:             in.Model.Limits.TokensPerMinute != nil,
		RequiresFallbacks:       len(in.Model.Fallbacks) > 0,
		AllowsDirectModelEgress: in.Model.Gateway.UnsafeAllowDirectEgress,
		RequiresPersistence:     in.Persistence.Enabled,
		RetentionPolicy:         in.Persistence.Retention,
		RequiresShell:           in.Tools.Shell,
		RequiresGit:             in.Tools.Git,
		RequiresBrowser:         in.Tools.Browser,
		RequiresIdleSuspend:     in.Scale.IdleSuspend,
		MaxSessions:             in.Scale.MaxSessions,
		RequiresTelemetry:       telemetryCfg.Enabled,
	}

	protoSet := make(map[string]struct{})
	classifyHost := func(host string) {
		if strings.Contains(host, "**") || strings.Count(host, "*") > 1 {
			req.UsesMultiLabelWildcard = true
			return
		}
		if strings.HasPrefix(host, "*.") {
			req.UsesSingleLabelWildcard = true
			return
		}
		if strings.Contains(host, "*") {
			req.UsesMultiLabelWildcard = true
		}
	}

	for _, r := range in.Network.Allow {
		classifyHost(r.Host)
		if p := strings.ToLower(strings.TrimSpace(r.Protocol)); p != "" {
			protoSet[p] = struct{}{}
		}
	}
	if in.Network.Extensions != nil {
		if len(in.Network.Extensions.Deny) > 0 {
			req.UsesExplicitDeny = true
			for _, d := range in.Network.Extensions.Deny {
				classifyHost(d.Host)
				if p := strings.ToLower(strings.TrimSpace(d.Protocol)); p != "" {
					protoSet[p] = struct{}{}
				}
			}
		}
		if len(in.Network.Extensions.HTTPConstraints) > 0 {
			req.UsesHTTPConstraints = true
		}
		if len(in.Network.Extensions.CIDRs) > 0 {
			req.UsesCIDRs = true
		}
		if in.Network.Extensions.AllowWebSocketOnHTTP {
			req.UsesWebSocketOnHTTP = true
		}
	}
	req.Protocols = sortedKeys(protoSet)

	exposeSet := make(map[intent.CredentialExposeMode]struct{})
	injLocSet := make(map[string]struct{})
	credProvSet := make(map[string]struct{})
	for _, cred := range in.Credentials {
		if cred.Expose != "" {
			exposeSet[cred.Expose] = struct{}{}
		}
		if cred.Expose == intent.CredentialExposeGateway {
			req.RequiresModelGateway = true
		}
		if cred.Expose == intent.CredentialExposeEnv {
			req.HasUnsafeEnvCredentials = true
			req.IncompatibleWithMemorySnapshot = true
		}
		if cred.IncompatibleWithMemorySnapshot {
			req.IncompatibleWithMemorySnapshot = true
		}
		if cred.Inject != nil {
			if loc := strings.ToLower(strings.TrimSpace(cred.Inject.Location)); loc != "" {
				injLocSet[loc] = struct{}{}
			}
		}
		if prov := strings.ToLower(strings.TrimSpace(cred.Provider)); prov != "" {
			credProvSet[prov] = struct{}{}
		}
	}
	req.CredentialExposeModes = sortedTypedKeys(exposeSet)
	req.CredentialInjectionLocations = sortedKeys(injLocSet)
	req.CredentialProviders = sortedKeys(credProvSet)

	modelProvSet := make(map[intent.ModelProvider]struct{})
	if in.Model.Provider != "" {
		modelProvSet[in.Model.Provider] = struct{}{}
	}
	for _, fb := range in.Model.Fallbacks {
		if fb.Provider != "" {
			modelProvSet[fb.Provider] = struct{}{}
		}
	}
	req.ModelProviders = sortedTypedKeys(modelProvSet)

	return req
}

func buildStorageSpec(p intent.PersistenceIntent) *StorageOperationSpec {
	mountNames := sortAndDedupStrings(p.Contract.CanonicalMountNames)
	tiers := slices.Clone(p.Contract.Tiers)
	slices.SortFunc(tiers, func(a, b intent.PersistenceTierIntent) int {
		if a.Number != b.Number {
			if a.Number < b.Number {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.Tier, b.Tier); c != 0 {
			return c
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		return strings.Compare(a.MountName, b.MountName)
	})
	return &StorageOperationSpec{
		Enabled:                p.Enabled,
		Size:                   p.Size,
		SizeBytes:              p.SizeBytes,
		Retention:              p.Retention,
		ZeroSecretsInSnapshots: p.Contract.ZeroSecretsInSnapshots,
		CanonicalMountNames:    mountNames,
		WorkspaceOwnerUID:      p.Contract.WorkspaceOwnerUID,
		Tiers:                  tiers,
	}
}

func buildNetworkPolicySpec(n intent.NetworkIntent) *NetworkPolicyOperationSpec {
	allow := sortAndDedupAllowRules(n.Allow)
	var ext *intent.NetworkExtensionsIntent
	if n.Extensions != nil {
		ext = &intent.NetworkExtensionsIntent{
			Deny:                 sortAndDedupDenyRules(n.Extensions.Deny),
			HTTPConstraints:      sortHTTPConstraints(n.Extensions.HTTPConstraints),
			CIDRs:                sortAndDedupStrings(n.Extensions.CIDRs),
			AllowWebSocketOnHTTP: n.Extensions.AllowWebSocketOnHTTP,
		}
	}
	return &NetworkPolicyOperationSpec{
		Default:    strings.ToLower(strings.TrimSpace(n.Default)),
		Allow:      allow,
		Extensions: ext,
	}
}

func buildCredentialsSpec(creds []intent.CredentialIntent, snapshotSafe bool) *CredentialsOperationSpec {
	out := make([]intent.CredentialIntent, 0, len(creds))
	hasUnsafe := false
	for _, c := range creds {
		cloned := c
		cloned.Hosts = sortAndDedupStrings(c.Hosts)
		if c.Inject != nil {
			inj := *c.Inject
			cloned.Inject = &inj
		}
		if c.Expose == intent.CredentialExposeEnv {
			hasUnsafe = true
		}
		out = append(out, cloned)
	}
	slices.SortFunc(out, func(a, b intent.CredentialIntent) int {
		return strings.Compare(a.Name, b.Name)
	})
	return &CredentialsOperationSpec{
		Credentials:  out,
		HasUnsafeEnv: hasUnsafe,
		SnapshotSafe: snapshotSafe,
	}
}

func buildModelGatewaySpec(m intent.ModelIntent) *ModelGatewayOperationSpec {
	var limits intent.ModelLimitsIntent
	if m.Limits.RequestsPerMinute != nil {
		v := *m.Limits.RequestsPerMinute
		limits.RequestsPerMinute = &v
	}
	if m.Limits.TokensPerMinute != nil {
		v := *m.Limits.TokensPerMinute
		limits.TokensPerMinute = &v
	}
	return &ModelGatewayOperationSpec{
		Provider:           m.Provider,
		Model:              m.Model,
		AllowedModels:      sortAndDedupStrings(m.AllowedModels),
		Fallbacks:          slices.Clone(m.Fallbacks), // Preserve ordered fallback priority.
		Limits:             limits,
		Gateway:            m.Gateway,
		BaseURL:            m.BaseURL,
		GatewayCredentials: sortAndDedupStrings(m.GatewayCredentials),
	}
}

func buildRuntimeSpec(in *intent.OpenClawIntent) *RuntimeOperationSpec {
	tools := in.Tools
	if in.Tools.BrowserPolicy != nil {
		bp := *in.Tools.BrowserPolicy
		bp.BlockedURLSchemes = sortAndDedupStrings(bp.BlockedURLSchemes)
		bp.BlockedCIDRs = sortAndDedupStrings(bp.BlockedCIDRs)
		tools.BrowserPolicy = &bp
	}
	return &RuntimeOperationSpec{
		Target:               in.Runtime.Target,
		Isolation:            in.Isolation.Level,
		Scale:                in.Scale,
		Tools:                tools,
		PersistenceEnabled:   in.Persistence.Enabled,
		ModelGatewayRequired: in.Model.Gateway.Required,
	}
}

func sortAndDedupAllowRules(rules []intent.NetworkAllowRuleIntent) []intent.NetworkAllowRuleIntent {
	if len(rules) == 0 {
		return nil
	}
	sorted := make([]intent.NetworkAllowRuleIntent, len(rules))
	for i, r := range rules {
		r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
		sorted[i] = r
	}
	slices.SortFunc(sorted, func(a, b intent.NetworkAllowRuleIntent) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if a.Port != b.Port {
			if a.Port < b.Port {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Protocol, b.Protocol)
	})

	out := make([]intent.NetworkAllowRuleIntent, 0, len(sorted))
	for _, r := range sorted {
		if n := len(out); n > 0 && out[n-1].Host == r.Host && out[n-1].Port == r.Port && out[n-1].Protocol == r.Protocol {
			out[n-1].PortExplicit = out[n-1].PortExplicit || r.PortExplicit
			out[n-1].ProtocolExplicit = out[n-1].ProtocolExplicit || r.ProtocolExplicit
			continue
		}
		out = append(out, r)
	}
	return out
}

func sortAndDedupDenyRules(rules []intent.NetworkDenyRuleIntent) []intent.NetworkDenyRuleIntent {
	if len(rules) == 0 {
		return nil
	}
	sorted := make([]intent.NetworkDenyRuleIntent, len(rules))
	for i, r := range rules {
		r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
		sorted[i] = r
	}
	slices.SortFunc(sorted, func(a, b intent.NetworkDenyRuleIntent) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if a.Port != b.Port {
			if a.Port < b.Port {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Protocol, b.Protocol)
	})

	out := make([]intent.NetworkDenyRuleIntent, 0, len(sorted))
	for _, r := range sorted {
		if n := len(out); n > 0 && out[n-1].Host == r.Host && out[n-1].Port == r.Port && out[n-1].Protocol == r.Protocol {
			out[n-1].PortExplicit = out[n-1].PortExplicit || r.PortExplicit
			out[n-1].ProtocolExplicit = out[n-1].ProtocolExplicit || r.ProtocolExplicit
			continue
		}
		out = append(out, r)
	}
	return out
}

func sortHTTPConstraints(constraints []intent.NetworkHTTPConstraintIntent) []intent.NetworkHTTPConstraintIntent {
	if len(constraints) == 0 {
		return nil
	}
	out := make([]intent.NetworkHTTPConstraintIntent, len(constraints))
	for i, c := range constraints {
		out[i] = intent.NetworkHTTPConstraintIntent{
			Host:    c.Host,
			Methods: sortAndDedupStrings(c.Methods),
			Paths:   sortAndDedupStrings(c.Paths),
		}
	}
	slices.SortFunc(out, func(a, b intent.NetworkHTTPConstraintIntent) int {
		if c := strings.Compare(a.Host, b.Host); c != 0 {
			return c
		}
		if c := slices.Compare(a.Methods, b.Methods); c != 0 {
			return c
		}
		return slices.Compare(a.Paths, b.Paths)
	})
	return out
}

func sortAndDedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func sortedKeys(set map[string]struct{}) []string {
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func sortedTypedKeys[T ~string](set map[T]struct{}) []T {
	if len(set) == 0 {
		return nil
	}
	out := make([]T, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func hashOperations(ops []Operation) error {
	for i := range ops {
		ops[i].Hash = ""
		h, err := hashCanonicalJSON(ops[i])
		if err != nil {
			return fmt.Errorf("hash operation %s: %w", ops[i].ID, err)
		}
		ops[i].Hash = h
	}
	return nil
}

func hashPlan(plan *CompiledPlan) (string, error) {
	copyPlan := *plan
	copyPlan.Digest = ""
	h, err := hashCanonicalJSON(copyPlan)
	if err != nil {
		return "", fmt.Errorf("hash compiled plan: %w", err)
	}
	return h, nil
}

func hashCanonicalJSON(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}
