package promotion

import (
	"fmt"
	"strings"
)

// User-facing copy for local-to-production promotion dry-run and diff.
// No backend implementation nouns belong here.

const (
	SectionDiff = "Local -> Production differences (same config, no rewrite needed):"
	SectionGaps = "Blocking capability differences (cannot deploy to production as-is):"
	SectionPrep = "Cluster preparation required before deploy:"

	LabelRuntime     = "Runtime"
	LabelPersistence = "Persistence"
	LabelModel       = "Model route"
	LabelEgress      = "Egress"
	LabelCredentials = "Credentials"
	LabelTools       = "Tools"
	LabelScale       = "Scale"

	LocalRuntimeSandboxed  = "local microVM sandbox"
	ProdRuntimeSandboxed   = "isolated cluster sandbox"
	LocalRuntimeStrict     = "local microVM sandbox (strict)"
	ProdRuntimeStrict      = "isolated cluster sandbox (strict)"
	PersistenceDisabled    = "disabled (ephemeral)"
	ModelUnsafeDirect      = "direct to provider (unsafe hatch, audited)"
	LocalModelDirect       = "local direct route"
	CredsNone              = "none"
	ToolsNone              = "none"
	LocalScaleSingle       = "single local instance"
	SameSuffix             = "(identical)"
	Arrow                  = " -> "
)

func LocalPersistence(size string) string {
	return fmt.Sprintf("local volume (%s)", size)
}

func ProdPersistence(size, retention string) string {
	if retention == "" {
		return fmt.Sprintf("cluster volume (%s)", size)
	}
	return fmt.Sprintf("cluster volume (%s, %s on delete)", size, retention)
}

func ProdModelGateway(provider, model string) string {
	if provider == "" && model == "" {
		return "model gateway"
	}
	if model == "" {
		return fmt.Sprintf("model gateway (%s)", provider)
	}
	return fmt.Sprintf("model gateway (%s/%s)", provider, model)
}

func EgressSummary(allowCount int) string {
	if allowCount == 0 {
		return "deny by default; no allow rules"
	}
	if allowCount == 1 {
		return "deny by default; 1 allow rule"
	}
	return fmt.Sprintf("deny by default; %d allow rules", allowCount)
}

func LocalCreds(mediated, gateway, env int) string {
	parts := credParts("host proxy", mediated, gateway, env)
	if len(parts) == 0 {
		return CredsNone
	}
	return strings.Join(parts, ", ")
}

func ProdCreds(mediated, gateway, env int) string {
	parts := credParts("cluster proxy", mediated, gateway, env)
	if len(parts) == 0 {
		return CredsNone
	}
	return strings.Join(parts, ", ")
}

func credParts(proxyLabel string, mediated, gateway, env int) []string {
	var parts []string
	if mediated > 0 {
		parts = append(parts, fmt.Sprintf("%d mediated via %s", mediated, proxyLabel))
	}
	if gateway > 0 {
		parts = append(parts, fmt.Sprintf("%d via model gateway", gateway))
	}
	if env > 0 {
		parts = append(parts, fmt.Sprintf("%d direct env (unsafe)", env))
	}
	return parts
}

func ProdScale(minReady, maxSessions int32) string {
	return fmt.Sprintf("minReady %d, maxSessions %d", minReady, maxSessions)
}

// Capability gap messages (fail-closed, actionable).

func GapEnvCredential(name string) Gap {
	return Gap{
		Field:       "spec.credentials." + name,
		Reason:      fmt.Sprintf("credential %q uses expose: env, which is not supported in production", name),
		Remediation: "change expose to mediated (or gateway for model keys)",
	}
}

func GapExplicitDeny(count int) Gap {
	return Gap{
		Field:       "spec.network.extensions.deny",
		Reason:      fmt.Sprintf("%d explicit deny rule(s) are local-only and cannot be enforced in production", count),
		Remediation: "remove explicit deny rules; production enforces default-deny with allow rules only",
	}
}

func GapLocalExtensions(kind string) Gap {
	return Gap{
		Field:       "spec.network.extensions",
		Reason:      fmt.Sprintf("local-only network extension (%s) cannot be enforced in production", kind),
		Remediation: "use portable allow rules (exact host or *.domain with explicit port)",
	}
}

func ProdTools(shell, git, browser bool) string {
	var on []string
	if shell {
		on = append(on, "shell")
	}
	if git {
		on = append(on, "git")
	}
	base := ToolsNone
	if len(on) > 0 {
		base = strings.Join(on, ", ")
	}
	if browser {
		return base + " (browser not yet active in production)"
	}
	return base
}

func GapDirectProviderEgress(msg, remediation string) Gap {
	return Gap{
		Field:       "spec.model.gateway",
		Reason:      msg,
		Remediation: remediation,
	}
}
