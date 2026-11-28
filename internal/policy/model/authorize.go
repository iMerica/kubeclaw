package model

import (
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
)

// Route is how a model request leaves the workload.
type Route string

const (
	RouteGateway Route = "gateway"
	RouteDirect  Route = "direct"
)

// Reason is a stable machine token explaining a model routing decision.
type Reason string

const (
	ReasonAllowed            Reason = "allowed"
	ReasonUnsafeDirectEgress Reason = "unsafe-direct-egress"
	ReasonInvalidRequest     Reason = "invalid-request"
	ReasonProviderNotAllowed Reason = "provider-not-allowed"
	ReasonModelNotAllowed    Reason = "model-not-allowed"
	ReasonDirectBypass       Reason = "direct-provider-bypass"
	ReasonUnknownRoute       Reason = "unknown-route"
)

// Decision is a deterministic model routing verdict.
type Decision struct {
	Allowed bool
	Reason  Reason
	// Warn is true when the request is allowed only through the explicit
	// unsafeAllowDirectEgress escape hatch; callers must surface it.
	Warn bool
}

// GatewayMediated reports whether model traffic must go through the model
// gateway: gateway.required, or any gateway-exposed credential.
func (m NormalizedModel) GatewayMediated() bool {
	return m.Gateway.Required || len(m.GatewayCredentials) > 0
}

// AllowedProviders returns the providers this policy may route to: primary,
// fallbacks, and providers named by gateway-exposed credentials.
func (m NormalizedModel) AllowedProviders() []v1alpha1.ModelProvider {
	seen := map[v1alpha1.ModelProvider]bool{}
	var out []v1alpha1.ModelProvider
	add := func(p v1alpha1.ModelProvider) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	add(m.Provider)
	for _, fb := range m.Fallbacks {
		add(fb.Provider)
	}
	for _, c := range m.GatewayCredentials {
		if isValidProvider(v1alpha1.ModelProvider(c)) {
			add(v1alpha1.ModelProvider(c))
		}
	}
	return out
}

// modelAllowed: allowedModels when set; otherwise only the configured
// primary/fallback models (fail closed, no implicit "any model").
func (m NormalizedModel) modelAllowed(provider v1alpha1.ModelProvider, name string) bool {
	if len(m.AllowedModels) > 0 {
		for _, a := range m.AllowedModels {
			if a == name {
				return true
			}
		}
		return false
	}
	if provider == m.Provider && name == m.Model {
		return true
	}
	for _, fb := range m.Fallbacks {
		if fb.Provider == provider && fb.Model == name {
			return true
		}
	}
	return false
}

// Authorize decides one model request. Order (fail closed):
//  1. empty provider/model or unknown route -> deny;
//  2. provider not in AllowedProviders -> deny;
//  3. model not allowed -> deny;
//  4. direct route while gateway-mediated -> deny (C-02 bypass) unless the
//     explicit unsafe escape hatch is set, which allows with Warn.
//
// There is no backend exemption (ADR-021 item 3).
func Authorize(m NormalizedModel, provider, modelName string, route Route) Decision {
	p := v1alpha1.ModelProvider(strings.ToLower(strings.TrimSpace(provider)))
	name := strings.TrimSpace(modelName)
	if p == "" || name == "" {
		return Decision{Reason: ReasonInvalidRequest}
	}
	if route != RouteGateway && route != RouteDirect {
		return Decision{Reason: ReasonUnknownRoute}
	}
	ok := false
	for _, a := range m.AllowedProviders() {
		if a == p {
			ok = true
			break
		}
	}
	if !ok {
		return Decision{Reason: ReasonProviderNotAllowed}
	}
	if !m.modelAllowed(p, name) {
		return Decision{Reason: ReasonModelNotAllowed}
	}
	if route == RouteDirect && m.GatewayMediated() {
		if !m.Gateway.UnsafeAllowDirectEgress {
			return Decision{Reason: ReasonDirectBypass}
		}
		return Decision{Allowed: true, Reason: ReasonUnsafeDirectEgress, Warn: true}
	}
	return Decision{Allowed: true, Reason: ReasonAllowed}
}

// AuthorizeAudited is Authorize plus one model.routing event, and an extra
// policy.escape_hatch warn event when the unsafe hatch was used. Audit
// failure never changes the verdict; the first error is returned.
func AuthorizeAudited(sink audit.Sink, w audit.Workload, target string, m NormalizedModel, provider, modelName string, route Route) (Decision, error) {
	d := Authorize(m, provider, modelName, route)
	o := audit.OutcomeDeny
	if d.Allowed {
		o = audit.OutcomeAllow
	}
	ev := audit.Model{Provider: strings.ToLower(strings.TrimSpace(provider)), Model: strings.TrimSpace(modelName), Route: string(route)}
	err := audit.Emit(sink, audit.Event{Kind: audit.KindModelRouting, Outcome: o, Workload: w, Target: target, Reason: string(d.Reason), Model: &ev})
	if d.Warn {
		if e := audit.Emit(sink, audit.Event{Kind: audit.KindEscapeHatch, Outcome: audit.OutcomeWarn, Workload: w, Target: target, Reason: "unsafeAllowDirectEgress", Model: &ev}); err == nil {
			err = e
		}
	}
	return d, err
}
