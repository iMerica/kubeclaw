package capability

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Mismatch describes a single fail-closed capability or policy incompatibility
// between a compiled workload plan and a target backend's declared capabilities.
type Mismatch struct {
	Component   backend.Component
	Field       string
	Capability  string
	Requested   string
	Available   string
	Remediation string
	Code        backend.ErrorCode
}

// String formats a Mismatch with requested versus available capability and remediation.
func (m Mismatch) String() string {
	comp := string(m.Component)
	if comp == "" {
		comp = string(backend.ComponentPreflight)
	}
	return fmt.Sprintf(
		"[%s] %s (%s): requested=%s, available=%s (remediation: %s)",
		comp,
		m.Field,
		m.Capability,
		m.Requested,
		m.Available,
		m.Remediation,
	)
}

// NegotiationError is a structured fail-closed error returned when one or more
// requested plan capabilities cannot be enforced by the target backend.
type NegotiationError struct {
	Target      intent.RuntimeTarget
	BackendName string
	Mismatches  []Mismatch
}

// Error formats all capability mismatches with requested vs available values
// and actionable user-facing remediation messages.
func (e *NegotiationError) Error() string {
	if e == nil {
		return "<nil>"
	}
	var b strings.Builder
	b.WriteString("capability negotiation failed")
	if e.Target != "" || e.BackendName != "" {
		b.WriteString(" (")
		if e.Target != "" {
			b.WriteString("target=")
			b.WriteString(string(e.Target))
		}
		if e.Target != "" && e.BackendName != "" {
			b.WriteString(", ")
		}
		if e.BackendName != "" {
			b.WriteString("backend=")
			b.WriteString(e.BackendName)
		}
		b.WriteString(")")
	}
	if len(e.Mismatches) == 0 {
		b.WriteString(": unspecified capability mismatch")
		return b.String()
	}
	b.WriteString(": ")
	for i, m := range e.Mismatches {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(m.String())
	}
	return b.String()
}

// Unwrap returns backend.ErrCapabilityUnsupported (which wraps intent.ErrCapability)
// so both errors.Is(err, backend.ErrCapabilityUnsupported) and
// errors.Is(err, intent.ErrCapability) return true.
func (e *NegotiationError) Unwrap() error {
	return backend.ErrCapabilityUnsupported
}

// Negotiator performs fail-closed capability negotiation between compiled
// workload plans and target backends.
type Negotiator struct{}

// NewNegotiator returns a ready Negotiator instance.
func NewNegotiator() *Negotiator {
	return &Negotiator{}
}

// Negotiate queries the backend's declared capabilities, validates the
// capability matrix, checks target alignment, and verifies every required plan
// capability fail-closed.
func (n *Negotiator) Negotiate(ctx context.Context, b backend.Backend, plan *compiler.CompiledPlan) error {
	return Negotiate(ctx, b, plan)
}

// ValidatePlanCapabilities performs a pure, side-effect-free fail-closed check
// of a CompiledPlan against a declared backend.Capabilities matrix.
func (n *Negotiator) ValidatePlanCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) error {
	return ValidatePlanCapabilities(plan, caps)
}

// Negotiate queries b.Capabilities(ctx), validates caps.Validate(), checks
// target match, and runs ValidatePlanCapabilities(plan, caps).
func Negotiate(ctx context.Context, b backend.Backend, plan *compiler.CompiledPlan) error {
	if plan == nil {
		return &NegotiationError{
			Mismatches: []Mismatch{
				{
					Component:   backend.ComponentPreflight,
					Field:       "plan",
					Capability:  "compiledPlan",
					Requested:   "non-nil compiled plan",
					Available:   "nil",
					Remediation: "compile a valid OpenClawIntent before negotiating capabilities",
					Code:        backend.ErrorCodeCapabilityUnsupported,
				},
			},
		}
	}

	if b == nil {
		return &NegotiationError{
			Target: plan.Target,
			Mismatches: []Mismatch{
				{
					Component:   backend.ComponentRegistry,
					Field:       "spec.runtime.target",
					Capability:  "backend",
					Requested:   string(plan.Target),
					Available:   "nil",
					Remediation: "register and select a configured backend for the target runtime",
					Code:        backend.ErrorCodeCapabilityUnsupported,
				},
			},
		}
	}

	caps, err := b.Capabilities(ctx)
	if err != nil {
		return &NegotiationError{
			Target:      plan.Target,
			BackendName: b.Name(),
			Mismatches: []Mismatch{
				{
					Component:   backend.ComponentPreflight,
					Field:       "spec.runtime.target",
					Capability:  "backend.capabilities",
					Requested:   "available backend capability declaration",
					Available:   err.Error(),
					Remediation: "ensure the selected backend is initialized and able to report capabilities",
					Code:        backend.ErrorCodeCapabilityUnsupported,
				},
			},
		}
	}

	var mismatches []Mismatch
	if b.Target() != "" && plan.Target != "" && b.Target() != plan.Target {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.runtime.target",
			Capability:  "backend.target",
			Requested:   string(plan.Target),
			Available:   string(b.Target()),
			Remediation: fmt.Sprintf("select the %q backend or set spec.runtime.target to %q", plan.Target, b.Target()),
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	mismatches = append(mismatches, collectPlanMismatches(plan, caps)...)
	if len(mismatches) > 0 {
		return &NegotiationError{
			Target:      plan.Target,
			BackendName: b.Name(),
			Mismatches:  mismatches,
		}
	}
	return nil
}

// ValidatePlanCapabilities performs pure fail-closed validation of all plan
// requirements against declared backend capabilities. Zero unsupported policies
// are silently approximated.
func ValidatePlanCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) error {
	if plan == nil {
		return &NegotiationError{
			Target: caps.Target,
			Mismatches: []Mismatch{
				{
					Component:   backend.ComponentPreflight,
					Field:       "plan",
					Capability:  "compiledPlan",
					Requested:   "non-nil compiled plan",
					Available:   "nil",
					Remediation: "compile a valid OpenClawIntent before validating plan capabilities",
					Code:        backend.ErrorCodeCapabilityUnsupported,
				},
			},
		}
	}

	mismatches := collectPlanMismatches(plan, caps)
	if len(mismatches) > 0 {
		target := plan.Target
		if target == "" {
			target = caps.Target
		}
		return &NegotiationError{
			Target:     target,
			Mismatches: mismatches,
		}
	}
	return nil
}

func collectPlanMismatches(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch

	mismatches = append(mismatches, checkTargetAndMatrixCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkIsolationCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkNetworkCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkCredentialCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkModelGatewayCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkStorageCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkToolCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkScaleCapabilities(plan, caps)...)
	mismatches = append(mismatches, checkTelemetryCapabilities(plan, caps)...)

	return mismatches
}

func checkTargetAndMatrixCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch

	if !backend.IsValidTarget(plan.Target) {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.runtime.target",
			Capability:  "runtime.target",
			Requested:   string(plan.Target),
			Available:   "local, kubernetes",
			Remediation: "set spec.runtime.target to 'local' or 'kubernetes'",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if !backend.IsValidTarget(caps.Target) {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentPreflight,
			Field:       "capabilities.target",
			Capability:  "runtime.target",
			Requested:   string(plan.Target),
			Available:   string(caps.Target),
			Remediation: "declare backend capability target as 'local' or 'kubernetes'",
			Code:        backend.ErrorCodePolicyViolation,
		})
	}

	if backend.IsValidTarget(plan.Target) && backend.IsValidTarget(caps.Target) && plan.Target != caps.Target {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.runtime.target",
			Capability:  "runtime.target",
			Requested:   string(plan.Target),
			Available:   string(caps.Target),
			Remediation: fmt.Sprintf("select the %q backend or change spec.runtime.target to %q", plan.Target, caps.Target),
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if caps.Credentials.SupportsMemorySnapshotWithEnv {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentCredentials,
			Field:       "capabilities.credentials.supportsMemorySnapshotWithEnv",
			Capability:  "credentials.supportsMemorySnapshotWithEnv",
			Requested:   "false (C-03 forbids memory snapshots with environment credentials)",
			Available:   "true",
			Remediation: "set Credentials.SupportsMemorySnapshotWithEnv to false on the backend capability declaration",
			Code:        backend.ErrorCodePolicyViolation,
		})
	}

	if err := caps.Validate(); err != nil {
		// Avoid duplicating already-recorded target, C-03 env-snapshot, or storage zero-secret checks.
		alreadyCovered := !backend.IsValidTarget(caps.Target) ||
			caps.Credentials.SupportsMemorySnapshotWithEnv ||
			(caps.Storage.SupportsSnapshots && !caps.Storage.ZeroSecretsInSnapshots)
		if !alreadyCovered {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentPreflight,
				Field:       "capabilities",
				Capability:  "capabilities.validate",
				Requested:   "valid backend capability matrix",
				Available:   err.Error(),
				Remediation: "fix the backend capability declaration to satisfy structural invariants",
				Code:        backend.ErrorCodePolicyViolation,
			})
		}
	}

	return mismatches
}

func checkIsolationCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	req := plan.Requirements

	isoLevel := req.IsolationLevel
	if isoLevel == "" {
		isoLevel = plan.IsolationLevel
	}
	if isoLevel == "" {
		isoLevel = intent.IsolationSandboxed
	}

	if !caps.Isolation.VerifiedSandboxRuntime {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.isolation.level",
			Capability:  "isolation.verifiedSandboxRuntime",
			Requested:   "true (verified sandbox runtime)",
			Available:   "false",
			Remediation: "verify host or cluster sandbox isolation prerequisites before deploying; unsandboxed fallback is forbidden",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if !caps.SupportsIsolationLevel(isoLevel) {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.isolation.level",
			Capability:  "isolation.level",
			Requested:   string(isoLevel),
			Available:   formatAvailableIsolationLevels(caps),
			Remediation: fmt.Sprintf("set spec.isolation.level to a supported value (%s) or enable %q isolation on the backend", formatAvailableIsolationLevels(caps), isoLevel),
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	// Defense-in-depth C-03: strict isolation forbids direct environment credential exposure.
	if isoLevel == intent.IsolationStrict && (req.HasUnsafeEnvCredentials || planHasUnsafeEnvCredentials(plan)) {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentCredentials,
			Field:       "spec.credentials",
			Capability:  "isolation.strict.noUnsafeEnvCredentials",
			Requested:   "expose=env (unsafeAllowEnv=true) under isolation.level=strict",
			Available:   "mediated, gateway (strict isolation forbids environment-injected credentials)",
			Remediation: "migrate credentials to expose: 'mediated' or 'gateway', or set spec.isolation.level to 'sandboxed'",
			Code:        backend.ErrorCodePolicyViolation,
		})
	}

	// Defense-in-depth C-02 / W1-P10: strict isolation forbids unsafe direct model egress opt-in.
	if isoLevel == intent.IsolationStrict && (req.AllowsDirectModelEgress || planAllowsDirectModelEgress(plan)) {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentModelGateway,
			Field:       "spec.model.gateway.unsafeAllowDirectEgress",
			Capability:  "isolation.strict.noUnsafeDirectModelEgress",
			Requested:   "unsafeAllowDirectEgress=true under isolation.level=strict",
			Available:   "unsafeAllowDirectEgress=false (strict isolation forbids unsafe direct provider egress)",
			Remediation: "set spec.model.gateway.unsafeAllowDirectEgress to false or set spec.isolation.level to 'sandboxed'",
			Code:        backend.ErrorCodePolicyViolation,
		})
	}

	return mismatches
}

func checkNetworkCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	req := plan.Requirements

	if hasNonDenyNetworkDefault(plan) {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.default",
			Capability:  "network.defaultDeny",
			Requested:   planNetworkDefault(plan),
			Available:   "deny",
			Remediation: "set spec.network.default to 'deny' and declare explicit allow rules under spec.network.allow",
			Code:        backend.ErrorCodePolicyViolation,
		})
	}

	if !caps.Network.DefaultDeny {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.default",
			Capability:  "network.defaultDeny",
			Requested:   "true (default-deny outbound network policy)",
			Available:   "false",
			Remediation: "enable default-deny outbound network policy enforcement on the target backend",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if planRequiresExactFQDN(plan) && !caps.Network.ExactFQDN {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.allow",
			Capability:  "network.exactFQDN",
			Requested:   "true (exact FQDN egress matching)",
			Available:   "false",
			Remediation: "deploy to a backend that supports exact FQDN egress filtering",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.UsesSingleLabelWildcard && !caps.Network.SingleLabelWildcard {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.allow",
			Capability:  "network.singleLabelWildcard",
			Requested:   "true (single-label wildcard *.domain)",
			Available:   "false",
			Remediation: "replace '*.domain' wildcard host patterns with exact FQDNs in spec.network.allow",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.UsesMultiLabelWildcard && !caps.Network.MultiLabelWildcard {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.allow",
			Capability:  "network.multiLabelWildcard",
			Requested:   "true (multi-label wildcard **.domain)",
			Available:   "false",
			Remediation: "replace multi-label wildcard hosts with exact FQDNs or leftmost single-label wildcards (*.example.com)",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.UsesExplicitDeny && !caps.Network.ExplicitDeny {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.extensions.deny",
			Capability:  "network.explicitDeny",
			Requested:   "true (explicit deny rules)",
			Available:   "false",
			Remediation: "remove spec.network.extensions.deny and rely on default-deny with narrow spec.network.allow rules",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.UsesHTTPConstraints && !caps.Network.HTTPConstraints {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.extensions.httpConstraints",
			Capability:  "network.httpConstraints",
			Requested:   "true (HTTP method/path constraints)",
			Available:   "false",
			Remediation: "remove spec.network.extensions.httpConstraints for portable deployment across backends",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.UsesCIDRs && !caps.Network.CIDRs {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.extensions.cidrs",
			Capability:  "network.cidrs",
			Requested:   "true (IP/CIDR egress rules)",
			Available:   "false",
			Remediation: "remove spec.network.extensions.cidrs and declare DNS hostnames under spec.network.allow",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.UsesWebSocketOnHTTP && !caps.Network.WebSocketOnHTTP {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.network.extensions.allowWebSocketOnHTTP",
			Capability:  "network.webSocketOnHTTP",
			Requested:   "true (WebSocket upgrade over HTTP/HTTPS)",
			Available:   "false",
			Remediation: "set spec.network.extensions.allowWebSocketOnHTTP to false and use protocol: 'tls' with an explicit port",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	for _, proto := range req.Protocols {
		if !caps.SupportsProtocol(proto) {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentNetworkPolicy,
				Field:       "spec.network.allow.protocol",
				Capability:  "network.protocol",
				Requested:   proto,
				Available:   formatStrings(caps.Network.Protocols),
				Remediation: fmt.Sprintf("use a supported outbound protocol (%s)", formatStrings(caps.Network.Protocols)),
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
	}

	if (plan.Target == intent.TargetKubernetes || caps.Target == intent.TargetKubernetes) && !caps.Network.CNIEnforced {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentNetworkPolicy,
			Field:       "spec.runtime.target",
			Capability:  "network.cniEnforced",
			Requested:   "true (CNI-enforced cluster network policy)",
			Available:   "false",
			Remediation: "install and verify a network-policy-enforcing CNI plugin on the Kubernetes cluster before deploying (ADR-008 / C-06)",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	return mismatches
}

func checkCredentialCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	req := plan.Requirements

	for _, mode := range req.CredentialExposeModes {
		if !caps.SupportsExposeMode(mode) {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentCredentials,
				Field:       "spec.credentials.expose",
				Capability:  "credentials.exposeMode",
				Requested:   string(mode),
				Available:   formatExposeModes(caps.Credentials.SupportedExposeModes),
				Remediation: fmt.Sprintf("change credential expose mode to a supported mode (%s)", formatExposeModes(caps.Credentials.SupportedExposeModes)),
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
	}

	for _, loc := range req.CredentialInjectionLocations {
		if !caps.SupportsInjectionLocation(loc) {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentCredentials,
				Field:       "spec.credentials.inject.location",
				Capability:  "credentials.injectionLocation",
				Requested:   loc,
				Available:   formatStrings(caps.Credentials.SupportedInjectionLocations),
				Remediation: fmt.Sprintf("change credential injection location to a supported value (%s)", formatStrings(caps.Credentials.SupportedInjectionLocations)),
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
	}

	for _, prov := range req.CredentialProviders {
		if !caps.SupportsCredentialProvider(prov) {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentCredentials,
				Field:       "spec.credentials.source.provider",
				Capability:  "credentials.provider",
				Requested:   prov,
				Available:   formatStrings(caps.Credentials.SupportedProviders),
				Remediation: fmt.Sprintf("use a supported secret store provider (%s)", formatStrings(caps.Credentials.SupportedProviders)),
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
	}

	incompatibleWithSnapshots := req.IncompatibleWithMemorySnapshot || req.HasUnsafeEnvCredentials || planHasUnsafeEnvCredentials(plan)
	if incompatibleWithSnapshots && caps.Storage.SupportsSnapshots {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentCredentials,
			Field:       "spec.credentials",
			Capability:  "credentials.memorySnapshotSafety",
			Requested:   "expose=env (incompatibleWithMemorySnapshot=true) with runtime snapshots enabled",
			Available:   "storage.supportsSnapshots=true (C-03 forbids environment credentials when snapshots are enabled)",
			Remediation: "migrate credentials from expose: 'env' to expose: 'mediated' or 'gateway', or disable runtime snapshots on the backend",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	return mismatches
}

func checkModelGatewayCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	req := plan.Requirements

	for _, prov := range planModelProviders(plan) {
		if !caps.SupportsModelProvider(prov) {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentModelGateway,
				Field:       "spec.model.provider",
				Capability:  "modelGateway.provider",
				Requested:   string(prov),
				Available:   formatModelProviders(caps.ModelGateway.SupportedProviders),
				Remediation: fmt.Sprintf("select a supported model provider (%s)", formatModelProviders(caps.ModelGateway.SupportedProviders)),
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
	}

	if req.RequiresModelGateway && !caps.ModelGateway.SupportsStrictAPIKeyAuth {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentModelGateway,
			Field:       "spec.model.gateway.required",
			Capability:  "modelGateway.strictAPIKeyAuth",
			Requested:   "true (strict fail-closed model gateway API key authentication, ADR-010/C-07)",
			Available:   "false",
			Remediation: "enable strict fail-closed API key authentication on the model gateway backend before deploying",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	allowsDirect := req.AllowsDirectModelEgress || planAllowsDirectModelEgress(plan)
	if req.RequiresModelGateway && !allowsDirect && !caps.ModelGateway.BlocksDirectProviderEgress {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentModelGateway,
			Field:       "spec.model.gateway",
			Capability:  "modelGateway.blocksDirectProviderEgress",
			Requested:   "true (block direct egress to upstream model providers, C-02)",
			Available:   "false",
			Remediation: "enable direct provider egress blocking on the backend or explicitly opt in via spec.model.gateway.unsafeAllowDirectEgress: true under sandboxed isolation",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	// Defense-in-depth C-02 check: verify no compiled network allow rule covers an active
	// gateway-mediated model provider upstream when direct egress is not explicitly opted in.
	if req.RequiresModelGateway && !allowsDirect {
		for _, violation := range findDirectProviderEgressViolations(plan) {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentModelGateway,
				Field:       "spec.network.allow",
				Capability:  "modelGateway.directProviderEgressBlocked",
				Requested:   fmt.Sprintf("direct egress to %s (provider %s)", violation.allowedHost, violation.provider),
				Available:   fmt.Sprintf("blocked while model gateway mediation is active for upstream %s (C-02)", violation.upstream),
				Remediation: fmt.Sprintf("remove %q from spec.network.allow so model traffic routes exclusively through the model gateway", violation.allowedHost),
				Code:        backend.ErrorCodePolicyViolation,
			})
		}
	}

	if req.RequiresRPM && !caps.ModelGateway.SupportsRateLimitsRPM {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentModelGateway,
			Field:       "spec.model.limits.requestsPerMinute",
			Capability:  "modelGateway.rateLimitsRPM",
			Requested:   "true (requests-per-minute rate limit enforcement)",
			Available:   "false",
			Remediation: "remove spec.model.limits.requestsPerMinute or deploy to a backend supporting RPM rate limits",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.RequiresTPM && !caps.ModelGateway.SupportsRateLimitsTPM {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentModelGateway,
			Field:       "spec.model.limits.tokensPerMinute",
			Capability:  "modelGateway.rateLimitsTPM",
			Requested:   "true (tokens-per-minute rate limit enforcement)",
			Available:   "false",
			Remediation: "remove spec.model.limits.tokensPerMinute or deploy to a backend supporting TPM rate limits",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.RequiresFallbacks && !caps.ModelGateway.SupportsFallbacks {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentModelGateway,
			Field:       "spec.model.fallbacks",
			Capability:  "modelGateway.fallbacks",
			Requested:   "true (ordered model fallback routing)",
			Available:   "false",
			Remediation: "remove spec.model.fallbacks or deploy to a backend supporting ordered model fallbacks",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	return mismatches
}

func checkStorageCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	req := plan.Requirements

	if req.RequiresPersistence && !caps.Storage.SupportsPersistence {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentStorage,
			Field:       "spec.persistence.enabled",
			Capability:  "storage.persistence",
			Requested:   "true (durable workspace and state persistence)",
			Available:   "false",
			Remediation: "set spec.persistence.enabled to false or use a backend that supports durable persistence",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.RequiresPersistence && req.RetentionPolicy != "" && !caps.SupportsRetention(req.RetentionPolicy) {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentStorage,
			Field:       "spec.persistence.retention",
			Capability:  "storage.retentionPolicy",
			Requested:   string(req.RetentionPolicy),
			Available:   formatRetentionPolicies(caps.Storage.SupportedRetentionPolicies),
			Remediation: fmt.Sprintf("set spec.persistence.retention to a supported policy (%s)", formatRetentionPolicies(caps.Storage.SupportedRetentionPolicies)),
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if caps.Storage.SupportsSnapshots && !caps.Storage.ZeroSecretsInSnapshots {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentStorage,
			Field:       "spec.persistence",
			Capability:  "storage.zeroSecretsInSnapshots",
			Requested:   "true (zero secrets in runtime snapshots, ADR-011/C-04)",
			Available:   "false",
			Remediation: "ensure runtime snapshots exclude all secret material (ZeroSecretsInSnapshots=true) or disable backend snapshots",
			Code:        backend.ErrorCodePolicyViolation,
		})
	}

	return mismatches
}

func checkToolCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	req := plan.Requirements

	if req.RequiresShell && !caps.Tools.SupportsShell {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.tools.shell",
			Capability:  "tools.shell",
			Requested:   "true",
			Available:   "false",
			Remediation: "set spec.tools.shell to false or deploy to a backend supporting shell execution",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.RequiresGit && !caps.Tools.SupportsGit {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.tools.git",
			Capability:  "tools.git",
			Requested:   "true",
			Available:   "false",
			Remediation: "set spec.tools.git to false or deploy to a backend supporting git tool execution",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if req.RequiresBrowser {
		if !caps.Tools.SupportsBrowser {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentRuntime,
				Field:       "spec.tools.browser",
				Capability:  "tools.browser",
				Requested:   "true",
				Available:   "false",
				Remediation: "set spec.tools.browser to false or deploy to a backend supporting isolated browser execution",
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
		if !caps.Tools.BrowserSeparateSandbox {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentRuntime,
				Field:       "spec.tools.browser",
				Capability:  "tools.browserSeparateSandbox",
				Requested:   "true (separate brokered browser sandbox without workspace or credential access, ADR-012/C-08)",
				Available:   "false",
				Remediation: "enable separate brokered browser sandbox isolation on the backend or set spec.tools.browser to false",
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
		if !caps.Tools.BrowserWithoutNoSandbox {
			mismatches = append(mismatches, Mismatch{
				Component:   backend.ComponentRuntime,
				Field:       "spec.tools.browser",
				Capability:  "tools.browserWithoutNoSandbox",
				Requested:   "true (browser internal sandbox enabled, ADR-012/C-08)",
				Available:   "false",
				Remediation: "configure the browser runtime to execute with its internal sandbox enabled or set spec.tools.browser to false",
				Code:        backend.ErrorCodeCapabilityUnsupported,
			})
		}
	}

	return mismatches
}

func checkScaleCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	req := plan.Requirements

	if req.RequiresIdleSuspend && !caps.Scale.SupportsIdleSuspend {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.scale.idleSuspend",
			Capability:  "scale.idleSuspend",
			Requested:   "true",
			Available:   "false",
			Remediation: "set spec.scale.idleSuspend to false or deploy to a backend that supports safe idle suspension",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	if caps.Scale.MaxSessionsLimit > 0 && req.MaxSessions > caps.Scale.MaxSessionsLimit {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentRuntime,
			Field:       "spec.scale.maxSessions",
			Capability:  "scale.maxSessionsLimit",
			Requested:   fmt.Sprintf("%d", req.MaxSessions),
			Available:   fmt.Sprintf("<= %d", caps.Scale.MaxSessionsLimit),
			Remediation: fmt.Sprintf("reduce spec.scale.maxSessions to at most %d", caps.Scale.MaxSessionsLimit),
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}

	return mismatches
}

func checkTelemetryCapabilities(plan *compiler.CompiledPlan, caps backend.Capabilities) []Mismatch {
	var mismatches []Mismatch
	if plan.Requirements.RequiresTelemetry && !caps.Telemetry.SupportsOTLP {
		mismatches = append(mismatches, Mismatch{
			Component:   backend.ComponentTelemetry,
			Field:       "telemetry.enabled",
			Capability:  "telemetry.otlp",
			Requested:   "true (OpenTelemetry OTLP export)",
			Available:   "false",
			Remediation: "disable telemetry export or use a backend that supports OpenTelemetry OTLP",
			Code:        backend.ErrorCodeCapabilityUnsupported,
		})
	}
	return mismatches
}

func hasNonDenyNetworkDefault(plan *compiler.CompiledPlan) bool {
	if op, ok := plan.OperationByKind(compiler.OperationApplyNetworkPolicy); ok && op.Spec.NetworkPolicy != nil {
		def := strings.ToLower(strings.TrimSpace(op.Spec.NetworkPolicy.Default))
		return def != "" && def != "deny"
	}
	return false
}

func planNetworkDefault(plan *compiler.CompiledPlan) string {
	if op, ok := plan.OperationByKind(compiler.OperationApplyNetworkPolicy); ok && op.Spec.NetworkPolicy != nil {
		def := strings.TrimSpace(op.Spec.NetworkPolicy.Default)
		if def != "" {
			return def
		}
	}
	return "allow"
}

func planRequiresExactFQDN(plan *compiler.CompiledPlan) bool {
	if op, ok := plan.OperationByKind(compiler.OperationApplyNetworkPolicy); ok && op.Spec.NetworkPolicy != nil {
		for _, r := range op.Spec.NetworkPolicy.Allow {
			if !strings.Contains(r.Host, "*") {
				return true
			}
		}
		if op.Spec.NetworkPolicy.Extensions != nil {
			for _, d := range op.Spec.NetworkPolicy.Extensions.Deny {
				if !strings.Contains(d.Host, "*") {
					return true
				}
			}
		}
		if len(op.Spec.NetworkPolicy.Allow) > 0 {
			return false
		}
	}
	return !plan.Requirements.UsesSingleLabelWildcard && !plan.Requirements.UsesMultiLabelWildcard
}

func planHasUnsafeEnvCredentials(plan *compiler.CompiledPlan) bool {
	if op, ok := plan.OperationByKind(compiler.OperationBindCredentials); ok && op.Spec.Credentials != nil {
		if op.Spec.Credentials.HasUnsafeEnv {
			return true
		}
		for _, c := range op.Spec.Credentials.Credentials {
			if c.Expose == intent.CredentialExposeEnv || c.IncompatibleWithMemorySnapshot {
				return true
			}
		}
	}
	return false
}

func planAllowsDirectModelEgress(plan *compiler.CompiledPlan) bool {
	if op, ok := plan.OperationByKind(compiler.OperationReconcileModelGateway); ok && op.Spec.ModelGateway != nil {
		return op.Spec.ModelGateway.Gateway.UnsafeAllowDirectEgress
	}
	return false
}

func planModelProviders(plan *compiler.CompiledPlan) []intent.ModelProvider {
	if len(plan.Requirements.ModelProviders) > 0 {
		return plan.Requirements.ModelProviders
	}
	if op, ok := plan.OperationByKind(compiler.OperationReconcileModelGateway); ok && op.Spec.ModelGateway != nil {
		var out []intent.ModelProvider
		if op.Spec.ModelGateway.Provider != "" {
			out = append(out, op.Spec.ModelGateway.Provider)
		}
		for _, fb := range op.Spec.ModelGateway.Fallbacks {
			if fb.Provider != "" {
				out = append(out, fb.Provider)
			}
		}
		return out
	}
	return nil
}

type directEgressViolation struct {
	provider    intent.ModelProvider
	allowedHost string
	upstream    string
}

func findDirectProviderEgressViolations(plan *compiler.CompiledPlan) []directEgressViolation {
	netOp, hasNet := plan.OperationByKind(compiler.OperationApplyNetworkPolicy)
	if !hasNet || netOp.Spec.NetworkPolicy == nil || len(netOp.Spec.NetworkPolicy.Allow) == 0 {
		return nil
	}

	var customHost string
	if mgOp, hasMG := plan.OperationByKind(compiler.OperationReconcileModelGateway); hasMG && mgOp.Spec.ModelGateway != nil {
		if rawURL := strings.TrimSpace(mgOp.Spec.ModelGateway.BaseURL); rawURL != "" {
			if parsed, err := url.Parse(rawURL); err == nil {
				customHost = strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
			}
		}
	}

	providers := planModelProviders(plan)
	var violations []directEgressViolation
	for _, rule := range netOp.Spec.NetworkPolicy.Allow {
		for _, prov := range providers {
			if covered, upstream := hostCoversProviderUpstream(rule.Host, prov, customHost); covered {
				violations = append(violations, directEgressViolation{
					provider:    prov,
					allowedHost: rule.Host,
					upstream:    upstream,
				})
			}
		}
	}
	return violations
}

func hostCoversProviderUpstream(rawRuleHost string, provider intent.ModelProvider, customHost string) (bool, string) {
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

func formatAvailableIsolationLevels(caps backend.Capabilities) string {
	var levels []string
	if caps.SupportsIsolationLevel(intent.IsolationSandboxed) {
		levels = append(levels, string(intent.IsolationSandboxed))
	}
	if caps.SupportsIsolationLevel(intent.IsolationStrict) {
		levels = append(levels, string(intent.IsolationStrict))
	}
	if len(levels) == 0 {
		return "none"
	}
	return strings.Join(levels, ", ")
}

func formatStrings(items []string) string {
	if len(items) == 0 {
		return "none"
	}
	return strings.Join(items, ", ")
}

func formatExposeModes(modes []intent.CredentialExposeMode) string {
	if len(modes) == 0 {
		return "none"
	}
	out := make([]string, len(modes))
	for i, m := range modes {
		out[i] = string(m)
	}
	return strings.Join(out, ", ")
}

func formatModelProviders(providers []intent.ModelProvider) string {
	if len(providers) == 0 {
		return "none"
	}
	out := make([]string, len(providers))
	for i, p := range providers {
		out[i] = string(p)
	}
	return strings.Join(out, ", ")
}

func formatRetentionPolicies(policies []intent.RetentionPolicy) string {
	if len(policies) == 0 {
		return "none"
	}
	out := make([]string, len(policies))
	for i, p := range policies {
		out[i] = string(p)
	}
	return strings.Join(out, ", ")
}
