package local

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

// ErrLocalPolicyViolation is returned when a local OCE policy violates
// default-deny egress or anti-bypass invariants.
var ErrLocalPolicyViolation = errors.New("local OCE policy violation")

// LocalPolicyPlan captures the OCE-identity-bound Docker Sandbox policy and
// explicit local capability notes (ADR-015 / COMPATIBILITY.md).
type LocalPolicyPlan struct {
	Identity       oce.Identity        `json:"identity"`
	SandboxName    string              `json:"sandboxName"`
	AllowedHosts   []string            `json:"allowedHosts"`
	Bindings       []oce.SecretBinding `json:"bindings,omitempty"`
	CapabilityGaps []string            `json:"capabilityGaps,omitempty"`
}

// CompileLocalPolicy binds trusted OCE revision identity to Docker Sandbox
// egress and host-side credential mediation with zero silent weakening.
func CompileLocalPolicy(
	trusted oce.Identity,
	desired *intent.OpenClawIntent,
	bindings []oce.SecretBinding,
) (LocalPolicyPlan, error) {
	sbxName, err := DeriveSandboxName(trusted)
	if err != nil {
		return LocalPolicyPlan{}, err
	}
	if desired == nil {
		return LocalPolicyPlan{}, fmt.Errorf("%w: desired intent is nil", ErrLocalPolicyViolation)
	}
	if desired.Network.Default != "deny" {
		return LocalPolicyPlan{}, fmt.Errorf("%w: network.default must be \"deny\", got %q", ErrLocalPolicyViolation, desired.Network.Default)
	}

	allowed := make([]string, 0, len(desired.Network.Allow))
	for _, rule := range desired.Network.Allow {
		h := strings.ToLower(strings.TrimSpace(rule.Host))
		if net.ParseIP(h) != nil || h == "dns.google" || h == "cloudflare-dns.com" || h == "169.254.169.254" {
			return LocalPolicyPlan{}, fmt.Errorf("%w: forbidden host %q", ErrLocalPolicyViolation, h)
		}
		allowed = append(allowed, h)
	}

	if err := oce.ValidateBindings(trusted, intent.TargetLocal, bindings); err != nil {
		return LocalPolicyPlan{}, err
	}

	return LocalPolicyPlan{
		Identity:     trusted,
		SandboxName:  sbxName,
		AllowedHosts: allowed,
		Bindings:     bindings,
		CapabilityGaps: []string{
			"DNS rebinding after apply is not enforced by the local runtime (ADR-015)",
		},
	}, nil
}
