package tools

import (
	"fmt"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

// BrowserIsolationPolicy defines the mandatory security invariants for browser automation (ADR-012).
type BrowserIsolationPolicy struct {
	// SeparateSandbox requires browser execution in a dedicated sandbox isolated from the OpenClaw agent.
	SeparateSandbox bool
	// WorkspaceAccess must remain false (zero workspace mounts in the browser sandbox).
	WorkspaceAccess bool
	// StateAccess must remain false (zero OpenClaw application state mounts in the browser sandbox).
	StateAccess bool
	// CredentialAccess must remain false (zero Secret or credential mounts in the browser sandbox).
	CredentialAccess bool
	// AllowNoSandbox must remain false (disabling the internal browser sandbox is forbidden).
	AllowNoSandbox bool

	// ReadOnlyRootFilesystem enforces an immutable root filesystem with ephemeral scratch mounts only.
	ReadOnlyRootFilesystem bool
	// RunAsNonRoot enforces unprivileged execution.
	RunAsNonRoot bool
	// DropAllCapabilities enforces dropping all Linux capabilities.
	DropAllCapabilities bool
	// AllowPrivilegeEscalation must remain false.
	AllowPrivilegeEscalation bool
	// AutomountServiceAccountToken must remain false.
	AutomountServiceAccountToken bool
	// EgressFollowsNetworkPolicy enforces identical default-deny egress rules as the owning workload.
	EgressFollowsNetworkPolicy bool

	// BlockedURLSchemes lists URL schemes blocked by the browser control broker.
	BlockedURLSchemes []string
	// BlockedCIDRs lists loopback, link-local/metadata, and private IP ranges blocked by the broker.
	BlockedCIDRs []string
}

// DefaultBrowserIsolationPolicy returns the mandatory ADR-012 browser isolation invariants.
func DefaultBrowserIsolationPolicy() BrowserIsolationPolicy {
	return BrowserIsolationPolicy{
		SeparateSandbox:              true,
		WorkspaceAccess:              false,
		StateAccess:                  false,
		CredentialAccess:             false,
		AllowNoSandbox:               false,
		ReadOnlyRootFilesystem:       true,
		RunAsNonRoot:                 true,
		DropAllCapabilities:          true,
		AllowPrivilegeEscalation:     false,
		AutomountServiceAccountToken: false,
		EgressFollowsNetworkPolicy:   true,
		BlockedURLSchemes: []string{
			"file://",
			"chrome://",
			"devtools://",
			"view-source:",
			"javascript:",
		},
		BlockedCIDRs: []string{
			"127.0.0.0/8",
			"169.254.0.0/16",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"::1/128",
			"fe80::/10",
			"fc00::/7",
		},
	}
}

// ValidateBrowserIsolationPolicy fails closed if any mandatory ADR-012 browser invariant is violated.
func ValidateBrowserIsolationPolicy(p BrowserIsolationPolicy) error {
	if !p.SeparateSandbox {
		return fmt.Errorf("browser isolation violation: SeparateSandbox must be true")
	}
	if p.WorkspaceAccess {
		return fmt.Errorf("browser isolation violation: WorkspaceAccess must be false")
	}
	if p.StateAccess {
		return fmt.Errorf("browser isolation violation: StateAccess must be false")
	}
	if p.CredentialAccess {
		return fmt.Errorf("browser isolation violation: CredentialAccess must be false")
	}
	if p.AllowNoSandbox {
		return fmt.Errorf("browser isolation violation: AllowNoSandbox must be false")
	}
	if !p.ReadOnlyRootFilesystem || !p.RunAsNonRoot || !p.DropAllCapabilities || p.AllowPrivilegeEscalation || p.AutomountServiceAccountToken {
		return fmt.Errorf("browser isolation violation: unprivileged read-only capability-dropped execution is mandatory")
	}
	if !p.EgressFollowsNetworkPolicy {
		return fmt.Errorf("browser isolation violation: EgressFollowsNetworkPolicy must be true")
	}
	return nil
}

// NormalizedTools is the validated, defaulted representation of v1alpha1.ToolsSpec.
type NormalizedTools struct {
	Shell         bool
	Browser       bool
	Git           bool
	BrowserPolicy *BrowserIsolationPolicy
}

// NormalizeTools applies defaults to ToolsSpec and attaches the mandatory browser isolation policy when enabled.
func NormalizeTools(spec v1alpha1.ToolsSpec) (NormalizedTools, error) {
	shell := true
	if spec.Shell != nil {
		shell = *spec.Shell
	}
	browser := true
	if spec.Browser != nil {
		browser = *spec.Browser
	}
	git := true
	if spec.Git != nil {
		git = *spec.Git
	}

	var policyPtr *BrowserIsolationPolicy
	if browser {
		policy := DefaultBrowserIsolationPolicy()
		if err := ValidateBrowserIsolationPolicy(policy); err != nil {
			return NormalizedTools{}, err
		}
		policyPtr = &policy
	}

	return NormalizedTools{
		Shell:         shell,
		Browser:       browser,
		Git:           git,
		BrowserPolicy: policyPtr,
	}, nil
}
