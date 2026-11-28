package policy

import (
	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// DecideAudited is Decide plus one egress.decision audit event. Audit failure
// never changes the verdict; the error is returned for the caller to log.
func DecideAudited(sink audit.Sink, w audit.Workload, target string, n intent.NetworkIntent, host string, port int32, protocol string) (Decision, error) {
	d := Decide(n, host, port, protocol)
	if d.Reason == ReasonInvalidTarget {
		return d, nil // not a valid destination; nothing safe to record
	}
	return d, audit.Emit(sink, audit.EgressDecision(w, target, host, port, protocol, d.Verdict == Allow, string(d.Reason), d.Rule))
}

// CheckDirectProviderEgressAudited is CheckDirectProviderEgress plus a
// policy.escape_hatch event (warn) when the unsafe direct-egress hatch is
// active, or a deny event on violation.
func CheckDirectProviderEgressAudited(sink audit.Sink, w audit.Workload, target string, d *intent.OpenClawIntent) ([]string, error) {
	warnings, err := CheckDirectProviderEgress(d)
	switch {
	case err != nil:
		_ = audit.Emit(sink, audit.Event{Kind: audit.KindEscapeHatch, Outcome: audit.OutcomeDeny, Workload: w, Target: target, Reason: "C-02"})
	case len(warnings) > 0:
		_ = audit.Emit(sink, audit.Event{Kind: audit.KindEscapeHatch, Outcome: audit.OutcomeWarn, Workload: w, Target: target, Reason: "unsafeAllowDirectEgress"})
	}
	return warnings, err
}
