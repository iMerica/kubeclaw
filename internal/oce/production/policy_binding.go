package production

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
)

var (
	// ErrPolicyBypassBlocked is returned when a network rule attempts raw IP,
	// alternate DNS/DoH, or direct model-provider bypass under gateway mediation.
	ErrPolicyBypassBlocked = errors.New("egress policy bypass blocked")

	blockedBypassHosts = map[string]string{
		"1.1.1.1":            "direct IP / DoH resolver",
		"8.8.8.8":            "direct IP / DoH resolver",
		"dns.google":         "DoH resolver bypass",
		"cloudflare-dns.com": "DoH resolver bypass",
		"169.254.169.254":    "cloud metadata SSRF",
	}

	directProviderHosts = map[string]bool{
		"api.anthropic.com": true,
		"api.openai.com":    true,
	}
)

// IdentityBoundPolicy binds a verified OCE Identity and SPIFFE principal to
// production egress and credential enforcement rules.
type IdentityBoundPolicy struct {
	Identity     oce.Identity        `json:"identity"`
	SPIFFEID     string              `json:"spiffeId"`
	Placement    SubstratePlacement  `json:"placement"`
	AllowedHosts []string            `json:"allowedHosts"`
	Bindings     []oce.SecretBinding `json:"bindings,omitempty"`
}

// CompileIdentityBoundPolicy verifies non-spoofable OCE identity, enforces
// default-deny and anti-bypass rules (raw IP, DoH, metadata, direct model
// provider), and binds namespace-scoped mediated credentials.
func CompileIdentityBoundPolicy(
	trusted oce.Identity,
	claimed oce.Identity,
	desired *intent.OpenClawIntent,
	bindings []oce.SecretBinding,
) (IdentityBoundPolicy, error) {
	if err := oce.VerifyWorkloadClaim(claimed, trusted); err != nil {
		return IdentityBoundPolicy{}, err
	}
	if desired == nil {
		return IdentityBoundPolicy{}, fmt.Errorf("%w: desired intent is nil", ErrPolicyBypassBlocked)
	}
	if desired.Network.Default != "deny" {
		return IdentityBoundPolicy{}, fmt.Errorf("%w: network.default must be \"deny\", got %q", ErrPolicyBypassBlocked, desired.Network.Default)
	}

	placement, err := DerivePlacement(trusted)
	if err != nil {
		return IdentityBoundPolicy{}, err
	}

	allowed := make([]string, 0, len(desired.Network.Allow))
	for _, rule := range desired.Network.Allow {
		h := strings.ToLower(strings.TrimSpace(rule.Host))
		if net.ParseIP(h) != nil {
			return IdentityBoundPolicy{}, fmt.Errorf("%w: raw IP literal %q is forbidden", ErrPolicyBypassBlocked, h)
		}
		if reason, blocked := blockedBypassHosts[h]; blocked {
			return IdentityBoundPolicy{}, fmt.Errorf("%w: host %q blocked (%s)", ErrPolicyBypassBlocked, h, reason)
		}
		if desired.Model.Provider != "" && directProviderHosts[h] {
			return IdentityBoundPolicy{}, fmt.Errorf("%w: direct model-provider egress to %q is forbidden under model gateway mediation", ErrPolicyBypassBlocked, h)
		}
		allowed = append(allowed, h)
	}

	if err := oce.ValidateBindings(trusted, intent.TargetKubernetes, bindings); err != nil {
		return IdentityBoundPolicy{}, err
	}

	spiffeID := fmt.Sprintf("spiffe://cluster.local/ns/%s/sa/%s", placement.Atespace, placement.ActorName)
	return IdentityBoundPolicy{
		Identity:     trusted,
		SPIFFEID:     spiffeID,
		Placement:    placement,
		AllowedHosts: allowed,
		Bindings:     bindings,
	}, nil
}
