package backend

import (
	"fmt"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Capabilities declares the exact security, policy, lifecycle, and runtime
// guarantees a backend can enforce. Callers use this matrix for fail-closed
// capability negotiation before applying intent.
type Capabilities struct {
	Target       intent.RuntimeTarget
	Isolation    IsolationCapabilities
	Network      NetworkCapabilities
	Credentials  CredentialCapabilities
	ModelGateway ModelGatewayCapabilities
	Storage      StorageCapabilities
	Tools        ToolCapabilities
	Scale        ScaleCapabilities
	Telemetry    TelemetryCapabilities
}

// IsolationCapabilities describes workload sandbox isolation guarantees.
type IsolationCapabilities struct {
	SupportsSandboxed      bool
	SupportsStrict         bool
	IsolationLevels        []intent.IsolationLevel
	VerifiedSandboxRuntime bool
}

// NetworkCapabilities describes outbound network policy enforcement guarantees.
type NetworkCapabilities struct {
	DefaultDeny           bool
	ExactFQDN             bool
	SingleLabelWildcard   bool
	MultiLabelWildcard    bool
	ExplicitDeny          bool
	HTTPConstraints       bool
	CIDRs                 bool
	Protocols             []string
	WebSocketOnHTTP       bool
	InnerHostVerification bool
	CNIEnforced           bool
}

// CredentialCapabilities describes secret mediation guarantees.
type CredentialCapabilities struct {
	SupportedExposeModes        []intent.CredentialExposeMode
	SupportedInjectionLocations []string
	SupportedProviders          []string
	// SupportsMemorySnapshotWithEnv MUST always be false (security invariant C-03:
	// environment-injected secrets must never coexist with memory snapshots).
	SupportsMemorySnapshotWithEnv bool
}

// ModelGatewayCapabilities describes model routing and governance guarantees.
type ModelGatewayCapabilities struct {
	SupportedProviders         []intent.ModelProvider
	SupportsRateLimitsRPM      bool
	SupportsRateLimitsTPM      bool
	SupportsFallbacks          bool
	SupportsStrictAPIKeyAuth   bool
	BlocksDirectProviderEgress bool
}

// StorageCapabilities describes durable storage and snapshot hygiene guarantees.
type StorageCapabilities struct {
	SupportsPersistence        bool
	SupportedRetentionPolicies []intent.RetentionPolicy
	DurabilityTier             v1alpha1.DurabilityTier
	SupportsSnapshots          bool
	ZeroSecretsInSnapshots     bool
}

// ToolCapabilities describes agent tool execution and browser isolation guarantees.
type ToolCapabilities struct {
	SupportsShell           bool
	SupportsGit             bool
	SupportsBrowser         bool
	BrowserSeparateSandbox  bool
	BrowserWithoutNoSandbox bool
}

// ScaleCapabilities describes concurrency and suspension guarantees.
type ScaleCapabilities struct {
	SupportsIdleSuspend bool
	MaxSessionsLimit    int32
}

// TelemetryCapabilities describes observability export guarantees.
type TelemetryCapabilities struct {
	SupportsOTLP bool
}

// PortableBaselineCapabilities returns the baseline capability matrix matching
// the cross-backend portable policy intersection for the given runtime target.
func PortableBaselineCapabilities(target intent.RuntimeTarget) Capabilities {
	return Capabilities{
		Target: target,
		Isolation: IsolationCapabilities{
			SupportsSandboxed: true,
			SupportsStrict:    true,
			IsolationLevels: []intent.IsolationLevel{
				intent.IsolationSandboxed,
				intent.IsolationStrict,
			},
			VerifiedSandboxRuntime: true,
		},
		Network: NetworkCapabilities{
			DefaultDeny:           true,
			ExactFQDN:             true,
			SingleLabelWildcard:   true,
			MultiLabelWildcard:    false,
			ExplicitDeny:          false,
			HTTPConstraints:       false,
			CIDRs:                 false,
			Protocols:             []string{"https", "http", "tls"},
			WebSocketOnHTTP:       false,
			InnerHostVerification: true,
			CNIEnforced:           target == intent.TargetKubernetes,
		},
		Credentials: CredentialCapabilities{
			SupportedExposeModes: []intent.CredentialExposeMode{
				intent.CredentialExposeMediated,
				intent.CredentialExposeGateway,
			},
			SupportedInjectionLocations:   []string{"header"},
			SupportedProviders:            []string{"default", "env", "vault", "aws", "gcp", "1password"},
			SupportsMemorySnapshotWithEnv: false,
		},
		ModelGateway: ModelGatewayCapabilities{
			SupportedProviders: []intent.ModelProvider{
				intent.ModelProviderAnthropic,
				intent.ModelProviderOpenAI,
				intent.ModelProviderGemini,
				intent.ModelProviderVertex,
				intent.ModelProviderCustom,
			},
			SupportsRateLimitsRPM:      true,
			SupportsRateLimitsTPM:      true,
			SupportsFallbacks:          true,
			SupportsStrictAPIKeyAuth:   true,
			BlocksDirectProviderEgress: true,
		},
		Storage: StorageCapabilities{
			SupportsPersistence: true,
			SupportedRetentionPolicies: []intent.RetentionPolicy{
				intent.RetentionRetain,
				intent.RetentionDelete,
			},
			DurabilityTier:         v1alpha1.DurabilityTierExternalStorage,
			SupportsSnapshots:      false,
			ZeroSecretsInSnapshots: true,
		},
		Tools: ToolCapabilities{
			SupportsShell:           true,
			SupportsGit:             true,
			SupportsBrowser:         true,
			BrowserSeparateSandbox:  true,
			BrowserWithoutNoSandbox: true,
		},
		Scale: ScaleCapabilities{
			SupportsIdleSuspend: false,
			MaxSessionsLimit:    100,
		},
		Telemetry: TelemetryCapabilities{
			SupportsOTLP: true,
		},
	}
}

// Clone returns a deep copy of Capabilities with independent slices.
func (c Capabilities) Clone() Capabilities {
	out := c
	out.Isolation.IsolationLevels = slices.Clone(c.Isolation.IsolationLevels)
	out.Network.Protocols = slices.Clone(c.Network.Protocols)
	out.Credentials.SupportedExposeModes = slices.Clone(c.Credentials.SupportedExposeModes)
	out.Credentials.SupportedInjectionLocations = slices.Clone(c.Credentials.SupportedInjectionLocations)
	out.Credentials.SupportedProviders = slices.Clone(c.Credentials.SupportedProviders)
	out.ModelGateway.SupportedProviders = slices.Clone(c.ModelGateway.SupportedProviders)
	out.Storage.SupportedRetentionPolicies = slices.Clone(c.Storage.SupportedRetentionPolicies)
	return out
}

// SupportsProtocol reports whether the backend supports the requested outbound protocol.
func (c Capabilities) SupportsProtocol(protocol string) bool {
	want := strings.ToLower(strings.TrimSpace(protocol))
	if want == "" {
		return false
	}
	for _, p := range c.Network.Protocols {
		if strings.ToLower(strings.TrimSpace(p)) == want {
			return true
		}
	}
	return false
}

// SupportsExposeMode reports whether the backend supports the requested credential expose mode.
func (c Capabilities) SupportsExposeMode(mode intent.CredentialExposeMode) bool {
	if mode == "" {
		return false
	}
	return slices.Contains(c.Credentials.SupportedExposeModes, mode)
}

// SupportsInjectionLocation reports whether the backend supports credential injection at location.
func (c Capabilities) SupportsInjectionLocation(location string) bool {
	want := strings.ToLower(strings.TrimSpace(location))
	if want == "" {
		return false
	}
	for _, loc := range c.Credentials.SupportedInjectionLocations {
		if strings.ToLower(strings.TrimSpace(loc)) == want {
			return true
		}
	}
	return false
}

// SupportsCredentialProvider reports whether the backend supports the named credential provider.
func (c Capabilities) SupportsCredentialProvider(provider string) bool {
	want := strings.ToLower(strings.TrimSpace(provider))
	if want == "" {
		return false
	}
	for _, p := range c.Credentials.SupportedProviders {
		if strings.ToLower(strings.TrimSpace(p)) == want {
			return true
		}
	}
	return false
}

// SupportsIsolationLevel reports whether the backend supports the requested isolation level.
// Contradictory declarations fail closed.
func (c Capabilities) SupportsIsolationLevel(level intent.IsolationLevel) bool {
	switch level {
	case intent.IsolationSandboxed:
		if !c.Isolation.SupportsSandboxed {
			return false
		}
		return len(c.Isolation.IsolationLevels) == 0 || slices.Contains(c.Isolation.IsolationLevels, level)
	case intent.IsolationStrict:
		if !c.Isolation.SupportsStrict {
			return false
		}
		return len(c.Isolation.IsolationLevels) == 0 || slices.Contains(c.Isolation.IsolationLevels, level)
	default:
		return false
	}
}

// SupportsModelProvider reports whether the backend's model gateway supports provider.
func (c Capabilities) SupportsModelProvider(provider intent.ModelProvider) bool {
	if provider == "" {
		return false
	}
	return slices.Contains(c.ModelGateway.SupportedProviders, provider)
}

// SupportsRetention reports whether the backend supports the requested storage retention policy.
func (c Capabilities) SupportsRetention(policy intent.RetentionPolicy) bool {
	if policy == "" {
		return false
	}
	return slices.Contains(c.Storage.SupportedRetentionPolicies, policy)
}

// Validate verifies structural integrity and mandatory non-negotiable security
// invariants on the declared Capabilities matrix.
func (c Capabilities) Validate() error {
	if !IsValidTarget(c.Target) {
		return NewError(c.Target, ComponentPreflight, ErrorCodePolicyViolation,
			fmt.Sprintf("invalid runtime target %q in capabilities", c.Target),
			"declare target as 'local' or 'kubernetes'",
			intent.ErrValidation,
		)
	}

	// Binding security invariant C-03: direct env credentials are never compatible
	// with memory snapshots on any backend.
	if c.Credentials.SupportsMemorySnapshotWithEnv {
		return NewError(c.Target, ComponentCredentials, ErrorCodePolicyViolation,
			"capabilities must not allow memory snapshots alongside environment-injected credentials",
			"set Credentials.SupportsMemorySnapshotWithEnv to false",
			intent.ErrValidation,
		)
	}

	if c.Storage.SupportsSnapshots && !c.Storage.ZeroSecretsInSnapshots {
		return NewError(c.Target, ComponentStorage, ErrorCodePolicyViolation,
			"snapshot support requires ZeroSecretsInSnapshots=true",
			"ensure mediated credentials keep secrets out of runtime snapshots or disable snapshots",
			intent.ErrValidation,
		)
	}

	if c.Scale.MaxSessionsLimit < 0 {
		return NewError(c.Target, ComponentRuntime, ErrorCodePolicyViolation,
			fmt.Sprintf("scale.maxSessionsLimit must be non-negative, got %d", c.Scale.MaxSessionsLimit),
			"set MaxSessionsLimit to 0 (unspecified) or a positive integer",
			intent.ErrValidation,
		)
	}

	for _, lvl := range c.Isolation.IsolationLevels {
		switch lvl {
		case intent.IsolationSandboxed:
			if !c.Isolation.SupportsSandboxed {
				return NewError(c.Target, ComponentRuntime, ErrorCodePolicyViolation,
					"isolation capabilities list 'sandboxed' while SupportsSandboxed is false",
					"align Isolation.SupportsSandboxed with Isolation.IsolationLevels",
					intent.ErrValidation,
				)
			}
		case intent.IsolationStrict:
			if !c.Isolation.SupportsStrict {
				return NewError(c.Target, ComponentRuntime, ErrorCodePolicyViolation,
					"isolation capabilities list 'strict' while SupportsStrict is false",
					"align Isolation.SupportsStrict with Isolation.IsolationLevels",
					intent.ErrValidation,
				)
			}
		default:
			return NewError(c.Target, ComponentRuntime, ErrorCodePolicyViolation,
				fmt.Sprintf("unrecognized isolation level %q in capabilities", lvl),
				"use only 'sandboxed' or 'strict'",
				intent.ErrValidation,
			)
		}
	}

	for _, proto := range c.Network.Protocols {
		if strings.TrimSpace(proto) == "" {
			return NewError(c.Target, ComponentNetworkPolicy, ErrorCodePolicyViolation,
				"network capabilities contain an empty protocol entry",
				"remove empty entries from Network.Protocols",
				intent.ErrValidation,
			)
		}
	}

	for _, mode := range c.Credentials.SupportedExposeModes {
		switch mode {
		case intent.CredentialExposeMediated, intent.CredentialExposeGateway, intent.CredentialExposeEnv:
		default:
			return NewError(c.Target, ComponentCredentials, ErrorCodePolicyViolation,
				fmt.Sprintf("unrecognized credential expose mode %q in capabilities", mode),
				"use only 'mediated', 'gateway', or 'env'",
				intent.ErrValidation,
			)
		}
	}

	for _, loc := range c.Credentials.SupportedInjectionLocations {
		if strings.TrimSpace(loc) == "" {
			return NewError(c.Target, ComponentCredentials, ErrorCodePolicyViolation,
				"credential capabilities contain an empty injection location",
				"remove empty entries from Credentials.SupportedInjectionLocations",
				intent.ErrValidation,
			)
		}
	}

	for _, provider := range c.ModelGateway.SupportedProviders {
		switch provider {
		case intent.ModelProviderAnthropic,
			intent.ModelProviderOpenAI,
			intent.ModelProviderGemini,
			intent.ModelProviderVertex,
			intent.ModelProviderCustom:
		default:
			return NewError(c.Target, ComponentModelGateway, ErrorCodePolicyViolation,
				fmt.Sprintf("unrecognized model provider %q in capabilities", provider),
				"use only supported intent.ModelProvider values",
				intent.ErrValidation,
			)
		}
	}

	for _, policy := range c.Storage.SupportedRetentionPolicies {
		switch policy {
		case intent.RetentionRetain, intent.RetentionDelete:
		default:
			return NewError(c.Target, ComponentStorage, ErrorCodePolicyViolation,
				fmt.Sprintf("unrecognized retention policy %q in capabilities", policy),
				"use only 'retain' or 'delete'",
				intent.ErrValidation,
			)
		}
	}

	if c.Storage.DurabilityTier != "" {
		switch c.Storage.DurabilityTier {
		case v1alpha1.DurabilityTierExternalStorage,
			v1alpha1.DurabilityTierSyncCheckpoint,
			v1alpha1.DurabilityTierEphemeral:
		default:
			return NewError(c.Target, ComponentStorage, ErrorCodePolicyViolation,
				fmt.Sprintf("unrecognized durability tier %q in capabilities", c.Storage.DurabilityTier),
				"use only 'ExternalStorage', 'SyncCheckpoint', or 'Ephemeral'",
				intent.ErrValidation,
			)
		}
	}

	return nil
}
