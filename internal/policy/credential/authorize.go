package credential

import (
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/policy/match"
)

// Reason is a stable machine token explaining a credential use decision.
type Reason string

const (
	ReasonAllowed         Reason = "allowed"
	ReasonInvalidTarget   Reason = "invalid-target"
	ReasonUnknownBinding  Reason = "unknown-binding"
	ReasonNotMediated     Reason = "not-mediated"
	ReasonHostNotBound    Reason = "host-not-bound"
	ReasonProtocolNotHTTP Reason = "protocol-not-http"
	ReasonOutsideEgress   Reason = "outside-egress-scope"
	ReasonModelGateway    Reason = "model-gateway-only"
)

// Decision is a deterministic credential use verdict.
type Decision struct {
	Allowed bool
	Reason  Reason
	// Rule is the credential host pattern that matched ("" on deny).
	Rule string
}

// GatewayDestination is the pseudo-host for use by the model gateway itself.
// A gateway-exposed credential is usable only there, never on a real host.
const GatewayDestination = "model-gateway"

// Authorize decides whether credential binding may be injected into a request
// to host:port/protocol. Default deny. It allows only when:
//   - the binding exists;
//   - it is mediated, with protocol http or https, the host matched by one of
//     its declared hosts (match.Rule), and the exact host/port/protocol covered
//     by an allow rule (mediation scope never exceeds egress scope); or
//   - it is gateway-exposed and host is GatewayDestination.
//
// env-exposed credentials are never mediated and always deny here.
func Authorize(creds []NormalizedCredential, allow []v1alpha1.NetworkAllowRule, binding, host string, port int32, protocol string) Decision {
	h := match.NormalizeHost(host)
	proto := strings.ToLower(strings.TrimSpace(protocol))
	if h == "" || strings.Contains(h, "*") || port < 1 || port > 65535 {
		return Decision{Reason: ReasonInvalidTarget}
	}
	var c *NormalizedCredential
	for i := range creds {
		if creds[i].Name == binding {
			c = &creds[i]
			break
		}
	}
	if binding == "" || c == nil {
		return Decision{Reason: ReasonUnknownBinding}
	}
	switch c.Expose {
	case v1alpha1.CredentialExposeGateway:
		if h == GatewayDestination {
			return Decision{Allowed: true, Reason: ReasonAllowed, Rule: GatewayDestination}
		}
		return Decision{Reason: ReasonModelGateway}
	case v1alpha1.CredentialExposeMediated:
	default:
		return Decision{Reason: ReasonNotMediated}
	}
	if proto != "http" && proto != "https" {
		return Decision{Reason: ReasonProtocolNotHTTP}
	}
	rule := ""
	for _, p := range c.Hosts {
		if match.Rule(h, p) {
			rule = p
			break
		}
	}
	if rule == "" {
		return Decision{Reason: ReasonHostNotBound}
	}
	for _, a := range allow {
		ap := strings.ToLower(a.Protocol)
		if ap == "" {
			ap = "https"
		}
		if ap == proto && allowPort(a, ap) == port && isValidAllowRuleHost(a.Host) && match.Rule(h, a.Host) {
			return Decision{Allowed: true, Reason: ReasonAllowed, Rule: rule}
		}
	}
	return Decision{Reason: ReasonOutsideEgress}
}

func allowPort(a v1alpha1.NetworkAllowRule, proto string) int32 {
	if a.Port != nil {
		return *a.Port
	}
	if proto == "http" {
		return 80
	}
	return 443
}

// AuthorizeAudited is Authorize plus one credential.decision event. The event
// never holds a value. Audit failure never changes the verdict.
func AuthorizeAudited(sink audit.Sink, w audit.Workload, target string, creds []NormalizedCredential, allow []v1alpha1.NetworkAllowRule, binding, host string, port int32, protocol string) (Decision, error) {
	d := Authorize(creds, allow, binding, host, port, protocol)
	if d.Reason == ReasonInvalidTarget || d.Reason == ReasonUnknownBinding {
		return d, nil // unsafe/unknown identifiers are not recorded
	}
	o := audit.OutcomeDeny
	if d.Allowed {
		o = audit.OutcomeAllow
	}
	ev := audit.Credential{Binding: binding, Expose: ""}
	if h := match.NormalizeHost(host); h != GatewayDestination {
		ev.Host = h
	}
	for _, c := range creds {
		if c.Name == binding {
			ev.Expose = string(c.Expose)
			ev.SecretKey = c.SecretKey
		}
	}
	return d, audit.Emit(sink, audit.Event{Kind: audit.KindCredentialDecision, Outcome: o, Workload: w, Target: target, Reason: string(d.Reason), Credential: &ev})
}
