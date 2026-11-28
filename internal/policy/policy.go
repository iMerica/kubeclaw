// Package policy is the portable KubeClaw policy engine. It owns the
// backend-neutral decisions that both backend compilers consume: egress
// precedence and matching, and the C-02 direct-provider bypass check. Field
// validation and normalization live in the schema, credential and model
// subpackages; internal/intent calls them to build the normalized intent.
package policy

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy/match"
	"github.com/iMerica/kubeclaw/internal/policy/model"
)

// Verdict is the outcome of an egress decision.
type Verdict string

const (
	Allow Verdict = "allow"
	Deny  Verdict = "deny"
)

// Reason explains which rule produced a verdict.
type Reason string

const (
	ReasonExplicitDeny  Reason = "explicit-deny"
	ReasonAllowRule     Reason = "allow-rule"
	ReasonDefaultDeny   Reason = "default-deny"
	ReasonInvalidTarget Reason = "invalid-target"
)

// Decision is a deterministic egress verdict for one destination.
type Decision struct {
	Verdict Verdict
	Reason  Reason
	// Rule is the matching rule pattern ("" for default deny).
	Rule string
}

// Decide evaluates one destination against a normalized network intent.
// Precedence (fixed, documented in COMPATIBILITY.md):
//  1. explicit deny (local-only extension) beats everything;
//  2. an allow rule whose host, port and protocol all match allows;
//  3. otherwise default deny.
//
// Anything not a valid DNS host or port is denied. Unknown network defaults
// are treated as deny (fail closed).
func Decide(n intent.NetworkIntent, host string, port int32, protocol string) Decision {
	h := match.NormalizeHost(host)
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if h == "" || strings.Contains(h, "*") || port < 1 || port > 65535 || proto == "" {
		return Decision{Verdict: Deny, Reason: ReasonInvalidTarget}
	}
	if n.Extensions != nil {
		for _, d := range n.Extensions.Deny {
			if match.Rule(h, d.Host) && (d.Port == 0 || d.Port == port) && (d.Protocol == "" || d.Protocol == proto) {
				return Decision{Verdict: Deny, Reason: ReasonExplicitDeny, Rule: d.Host}
			}
		}
	}
	for _, a := range n.Allow {
		if match.Rule(h, a.Host) && a.Port == port && a.Protocol == proto {
			return Decision{Verdict: Allow, Reason: ReasonAllowRule, Rule: a.Host}
		}
	}
	return Decision{Verdict: Deny, Reason: ReasonDefaultDeny}
}

// ViolationKind classifies a C-02 failure.
type ViolationKind string

const (
	// ViolationUnsafeUnderStrict: unsafeAllowDirectEgress with isolation strict.
	ViolationUnsafeUnderStrict ViolationKind = "unsafe-direct-egress-under-strict"
	// ViolationInvalidBaseURL: a custom provider host cannot be determined.
	ViolationInvalidBaseURL ViolationKind = "invalid-base-url"
	// ViolationDirectBypass: an allow rule covers a mediated provider upstream.
	ViolationDirectBypass ViolationKind = "direct-provider-bypass"
)

// DirectEgressError is a fail-closed C-02 violation. It unwraps to
// model.ErrDirectEgressBypass and intent.ErrCapability (bypass, strict) or
// intent.ErrValidation (invalid base URL).
type DirectEgressError struct {
	Kind        ViolationKind
	RuleHost    string
	Provider    string
	Upstream    string
	Message     string
	Remediation string
}

func (e *DirectEgressError) Error() string { return e.Message }

func (e *DirectEgressError) Unwrap() []error {
	if e.Kind == ViolationInvalidBaseURL {
		return []error{intent.ErrValidation}
	}
	return []error{intent.ErrCapability, model.ErrDirectEgressBypass}
}

// IsDirectEgressError reports whether err is a C-02 violation.
func IsDirectEgressError(err error) bool {
	var e *DirectEgressError
	return errors.As(err, &e)
}

// GatewayMediated reports whether model traffic must go through the model
// gateway: gateway.required, or any gateway-exposed credential.
func GatewayMediated(d *intent.OpenClawIntent) bool {
	if d == nil {
		return false
	}
	if d.Model.Gateway.Required || len(d.Model.GatewayCredentials) > 0 {
		return true
	}
	for _, c := range d.Credentials {
		if c.Expose == intent.CredentialExposeGateway {
			return true
		}
	}
	return false
}

// ActiveUpstreams returns the direct upstreams of every active provider:
// primary, fallbacks, and providers named by gateway-exposed credentials.
func ActiveUpstreams(d *intent.OpenClawIntent) ([]model.Upstream, error) {
	customHost, err := customBaseHost(d.Model.BaseURL)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []model.Upstream
	add := func(p string) {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		if u, ok := model.UpstreamFor(p, customHost); ok {
			out = append(out, u)
		}
	}
	add(string(d.Model.Provider))
	for _, fb := range d.Model.Fallbacks {
		add(string(fb.Provider))
	}
	for _, c := range d.Credentials {
		if c.Expose == intent.CredentialExposeGateway {
			add(c.Name)
		}
	}
	for _, name := range d.Model.GatewayCredentials {
		add(name)
	}
	if seen[string(intent.ModelProviderCustom)] && customHost == "" {
		return nil, &DirectEgressError{
			Kind:        ViolationInvalidBaseURL,
			Provider:    string(intent.ModelProviderCustom),
			Message:     "C-02: model.baseURL must contain a valid hostname when the custom provider is gateway-mediated",
			Remediation: "set a valid https:// model.baseURL so direct provider egress can be blocked",
		}
	}
	return out, nil
}

// CheckDirectProviderEgress enforces C-02 identically on every backend (ADR-021
// item 3: no backend exemption). It returns warnings when the explicit unsafe
// escape hatch is active, and a *DirectEgressError on violation.
func CheckDirectProviderEgress(d *intent.OpenClawIntent) ([]string, error) {
	if d == nil {
		return nil, nil
	}
	if d.Model.Gateway.UnsafeAllowDirectEgress {
		if d.Isolation.Level == intent.IsolationStrict {
			return nil, &DirectEgressError{
				Kind:        ViolationUnsafeUnderStrict,
				Message:     `C-02: model.gateway.unsafeAllowDirectEgress is forbidden under isolation.level "strict"`,
				Remediation: `set model.gateway.unsafeAllowDirectEgress to false or use isolation.level "sandboxed"`,
			}
		}
		if GatewayMediated(d) {
			return []string{"C-02 escape hatch active: model.gateway.unsafeAllowDirectEgress=true, direct egress to model provider upstreams is not blocked"}, nil
		}
		return nil, nil
	}
	if !GatewayMediated(d) {
		return nil, nil
	}
	ups, err := ActiveUpstreams(d)
	if err != nil {
		return nil, err
	}
	for _, rule := range d.Network.Allow {
		for _, u := range ups {
			if u.CoveredBy(rule.Host) {
				return nil, &DirectEgressError{
					Kind:     ViolationDirectBypass,
					RuleHost: rule.Host,
					Provider: u.Provider,
					Upstream: u.Display,
					Message: fmt.Sprintf("C-02: spec.network.allow host %q covers gateway-mediated provider %q upstream %q",
						rule.Host, u.Provider, u.Display),
					Remediation: fmt.Sprintf("remove %q from spec.network.allow so model traffic routes only through the model gateway", rule.Host),
				}
			}
		}
	}
	return nil, nil
}

func customBaseHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || match.NormalizeHost(u.Hostname()) == "" {
		return "", &DirectEgressError{
			Kind:        ViolationInvalidBaseURL,
			Message:     fmt.Sprintf("C-02: invalid model.baseURL %q", raw),
			Remediation: "provide a valid https:// model.baseURL without credentials or query strings",
		}
	}
	return match.NormalizeHost(u.Hostname()), nil
}
