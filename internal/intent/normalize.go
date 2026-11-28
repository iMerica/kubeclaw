package intent

import (
	"errors"
	"slices"
	"strings"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/policy/credential"
	"github.com/iMerica/kubeclaw/internal/policy/model"
	policyschema "github.com/iMerica/kubeclaw/internal/policy/schema"
	"github.com/iMerica/kubeclaw/internal/storage"
	"github.com/iMerica/kubeclaw/internal/tools"
)

// Normalize validates an OpenClaw API resource against all security invariants
// and target capabilities, returning an immutable, backend-neutral OpenClawIntent
// with explicit defaults and field-origin tracking.
func Normalize(oc *v1alpha1.OpenClaw) (*OpenClawIntent, error) {
	if oc == nil {
		return nil, &ValidationError{
			Field:   "openclaw",
			Message: "OpenClaw resource must not be nil",
		}
	}

	if err := v1alpha1.ValidateRuntimeSpec(oc.Spec.Runtime, oc.Spec.Isolation, oc.Spec.Scale); err != nil {
		return nil, wrapRuntimeError(oc.Spec.Runtime.Target, err)
	}

	target := resolveTarget(oc.Spec.Runtime.Target)
	isolation := resolveIsolation(oc.Spec.Isolation.Level)
	scale := resolveScale(oc.Spec.Scale)

	netNorm, err := policyschema.ValidateAndNormalize(oc.Spec.Network, v1alpha1.RuntimeTarget(target))
	if err != nil {
		return nil, wrapPolicyError(target, err)
	}

	credNorms, err := credential.ValidateCredentials(oc.Spec.Credentials, oc.Spec.Network, v1alpha1.IsolationLevel(isolation))
	if err != nil {
		return nil, wrapCredentialError(target, err)
	}

	modelNorm, err := model.ValidateModelWithIsolation(oc.Spec.Model, oc.Spec.Network, oc.Spec.Credentials, v1alpha1.IsolationLevel(isolation))
	if err != nil {
		return nil, wrapModelError(err)
	}

	persistNorm, err := storage.NormalizePersistence(oc.Spec.Persistence)
	if err != nil {
		return nil, &ValidationError{
			Field:   "spec.persistence",
			Message: err.Error(),
			Cause:   err,
		}
	}

	toolsNorm, err := tools.NormalizeTools(oc.Spec.Tools)
	if err != nil {
		return nil, &ValidationError{
			Field:   "spec.tools",
			Message: err.Error(),
			Cause:   err,
		}
	}

	return &OpenClawIntent{
		Name:        oc.Name,
		Namespace:   oc.Namespace,
		Generation:  oc.Generation,
		Runtime:     RuntimeIntent{Target: target},
		Isolation:   IsolationIntent{Level: isolation},
		Scale:       scale,
		Network:     toNetworkIntent(netNorm, oc.Spec.Network),
		Credentials: toCredentialIntents(credNorms, oc.Spec.Credentials),
		Model:       toModelIntent(modelNorm),
		Persistence: toPersistenceIntent(persistNorm),
		Tools:       toToolsIntent(toolsNorm),
		Explicit:    buildExplicitFields(oc.Spec),
	}, nil
}

func resolveTarget(raw v1alpha1.RuntimeTarget) RuntimeTarget {
	if raw == "" {
		return TargetLocal
	}
	return RuntimeTarget(raw)
}

func resolveIsolation(raw v1alpha1.IsolationLevel) IsolationLevel {
	if raw == "" {
		return IsolationSandboxed
	}
	return IsolationLevel(raw)
}

func resolveScale(spec v1alpha1.ScaleSpec) ScaleIntent {
	out := ScaleIntent{}
	if spec.MinReady != nil {
		out.MinReady = *spec.MinReady
	}
	if spec.MaxSessions != nil {
		out.MaxSessions = *spec.MaxSessions
	}
	if spec.IdleSuspend != nil {
		out.IdleSuspend = *spec.IdleSuspend
	}
	return out
}

func buildExplicitFields(spec v1alpha1.OpenClawSpec) ExplicitFields {
	return ExplicitFields{
		TargetExplicit:               spec.Runtime.Target != "",
		IsolationExplicit:            spec.Isolation.Level != "",
		ScaleMinReadyExplicit:        spec.Scale.MinReady != nil,
		ScaleMaxSessionsExplicit:     spec.Scale.MaxSessions != nil,
		IdleSuspendExplicit:          spec.Scale.IdleSuspend != nil,
		NetworkDefaultExplicit:       spec.Network.Default != "",
		PersistenceEnabledExplicit:   spec.Persistence.Enabled != nil,
		PersistenceSizeExplicit:      strings.TrimSpace(spec.Persistence.Size) != "",
		PersistenceRetentionExplicit: spec.Persistence.Retention != "",
		ToolsShellExplicit:           spec.Tools.Shell != nil,
		ToolsBrowserExplicit:         spec.Tools.Browser != nil,
		ToolsGitExplicit:             spec.Tools.Git != nil,
		ModelGatewayRequiredExplicit: spec.Model.Gateway != nil && spec.Model.Gateway.Required != nil,
		ModelLimitsRPMExplicit:       spec.Model.Limits != nil && spec.Model.Limits.RequestsPerMinute != nil,
		ModelLimitsTPMExplicit:       spec.Model.Limits != nil && spec.Model.Limits.TokensPerMinute != nil,
	}
}

func toNetworkIntent(norm policyschema.NormalizedNetworkPolicy, raw v1alpha1.NetworkSpec) NetworkIntent {
	allow := make([]NetworkAllowRuleIntent, 0, len(norm.Allow))
	for i, r := range norm.Allow {
		var portExplicit, protoExplicit bool
		if i < len(raw.Allow) {
			portExplicit = raw.Allow[i].Port != nil
			protoExplicit = raw.Allow[i].Protocol != ""
		}
		allow = append(allow, NetworkAllowRuleIntent{
			Host:             r.Host,
			Port:             r.Port,
			Protocol:         r.Protocol,
			PortExplicit:     portExplicit,
			ProtocolExplicit: protoExplicit,
		})
	}

	var extIntent *NetworkExtensionsIntent
	if norm.Extensions != nil {
		extIntent = &NetworkExtensionsIntent{
			AllowWebSocketOnHTTP: norm.Extensions.AllowWebSocketOnHTTP,
			CIDRs:                slices.Clone(norm.Extensions.CIDRs),
		}
		if len(norm.Extensions.Deny) > 0 {
			extIntent.Deny = make([]NetworkDenyRuleIntent, 0, len(norm.Extensions.Deny))
			for i, d := range norm.Extensions.Deny {
				var portExplicit, protoExplicit bool
				if raw.Extensions != nil && i < len(raw.Extensions.Deny) {
					portExplicit = raw.Extensions.Deny[i].Port != nil
					protoExplicit = raw.Extensions.Deny[i].Protocol != ""
				}
				extIntent.Deny = append(extIntent.Deny, NetworkDenyRuleIntent{
					Host:             d.Host,
					Port:             d.Port,
					Protocol:         d.Protocol,
					PortExplicit:     portExplicit,
					ProtocolExplicit: protoExplicit,
				})
			}
		}
		if len(norm.Extensions.HTTPConstraints) > 0 {
			extIntent.HTTPConstraints = make([]NetworkHTTPConstraintIntent, 0, len(norm.Extensions.HTTPConstraints))
			for _, c := range norm.Extensions.HTTPConstraints {
				extIntent.HTTPConstraints = append(extIntent.HTTPConstraints, NetworkHTTPConstraintIntent{
					Host:    c.Host,
					Methods: slices.Clone(c.Methods),
					Paths:   slices.Clone(c.Paths),
				})
			}
		}
	}

	return NetworkIntent{
		Default:    norm.Default,
		Allow:      allow,
		Extensions: extIntent,
	}
}

func toCredentialIntents(norms []credential.NormalizedCredential, raw map[string]v1alpha1.CredentialSpec) []CredentialIntent {
	if len(norms) == 0 {
		return nil
	}
	out := make([]CredentialIntent, 0, len(norms))
	for _, n := range norms {
		var inj *CredentialInjectionIntent
		if n.Inject != nil {
			inj = &CredentialInjectionIntent{
				Location: n.Inject.Location,
				Header:   n.Inject.Header,
				Prefix:   n.Inject.Prefix,
			}
		}
		rawSpec := raw[n.Name]
		out = append(out, CredentialIntent{
			Name:                           n.Name,
			Provider:                       n.Provider,
			SecretName:                     n.SecretName,
			SecretKey:                      n.SecretKey,
			Expose:                         CredentialExposeMode(n.Expose),
			Env:                            n.Env,
			Hosts:                          slices.Clone(n.Hosts),
			Inject:                         inj,
			UnsafeAllowEnv:                 n.UnsafeAllowEnv,
			IncompatibleWithMemorySnapshot: n.IncompatibleWithMemorySnapshot,
			ProviderExplicit:               rawSpec.Source.Provider != "",
			ExposeExplicit:                 rawSpec.Expose != "",
			InjectLocationExplicit:         rawSpec.Inject != nil && rawSpec.Inject.Location != "",
		})
	}
	return out
}

func toModelIntent(norm model.NormalizedModel) ModelIntent {
	var fallbacks []ModelFallbackIntent
	if len(norm.Fallbacks) > 0 {
		fallbacks = make([]ModelFallbackIntent, 0, len(norm.Fallbacks))
		for _, fb := range norm.Fallbacks {
			fallbacks = append(fallbacks, ModelFallbackIntent{
				Provider: ModelProvider(fb.Provider),
				Model:    fb.Model,
			})
		}
	}

	var limits ModelLimitsIntent
	if norm.Limits.RequestsPerMinute != nil {
		v := *norm.Limits.RequestsPerMinute
		limits.RequestsPerMinute = &v
	}
	if norm.Limits.TokensPerMinute != nil {
		v := *norm.Limits.TokensPerMinute
		limits.TokensPerMinute = &v
	}

	return ModelIntent{
		Provider:      ModelProvider(norm.Provider),
		Model:         norm.Model,
		AllowedModels: slices.Clone(norm.AllowedModels),
		Fallbacks:     fallbacks,
		Limits:        limits,
		Gateway: ModelGatewayIntent{
			Required:                norm.Gateway.Required,
			UnsafeAllowDirectEgress: norm.Gateway.UnsafeAllowDirectEgress,
		},
		BaseURL:            norm.BaseURL,
		GatewayCredentials: slices.Clone(norm.GatewayCredentials),
	}
}

func toPersistenceIntent(norm storage.NormalizedPersistence) PersistenceIntent {
	tiers := make([]PersistenceTierIntent, 0, len(norm.Contract.Tiers))
	for _, t := range norm.Contract.Tiers {
		tiers = append(tiers, PersistenceTierIntent{
			Tier:                 string(t.Tier),
			Number:               t.Number,
			Name:                 t.Name,
			MountName:            t.MountName,
			MountPath:            t.MountPath,
			DurableAcrossCrash:   t.DurableAcrossCrash,
			DurableAcrossUpgrade: t.DurableAcrossUpgrade,
			IncludedInSnapshots:  t.IncludedInSnapshots,
			ZeroSecretsRequired:  t.ZeroSecretsRequired,
			ActivationOnly:       t.ActivationOnly,
			Description:          t.Description,
		})
	}
	return PersistenceIntent{
		Enabled:   norm.Enabled,
		Size:      norm.SizeText,
		SizeBytes: norm.Size.Value(),
		Retention: RetentionPolicy(norm.Retention),
		Contract: PersistenceContractIntent{
			Tiers:                  tiers,
			ZeroSecretsInSnapshots: norm.Contract.ZeroSecretsInSnapshots,
			CanonicalMountNames:    slices.Clone(norm.Contract.CanonicalMountNames),
			WorkspaceOwnerUID:      norm.Contract.WorkspaceOwnerUID,
		},
	}
}

func toToolsIntent(norm tools.NormalizedTools) ToolsIntent {
	var bp *BrowserIsolationIntent
	if norm.BrowserPolicy != nil {
		p := norm.BrowserPolicy
		bp = &BrowserIsolationIntent{
			SeparateSandbox:              p.SeparateSandbox,
			WorkspaceAccess:              p.WorkspaceAccess,
			StateAccess:                  p.StateAccess,
			CredentialAccess:             p.CredentialAccess,
			AllowNoSandbox:               p.AllowNoSandbox,
			ReadOnlyRootFilesystem:       p.ReadOnlyRootFilesystem,
			RunAsNonRoot:                 p.RunAsNonRoot,
			DropAllCapabilities:          p.DropAllCapabilities,
			AllowPrivilegeEscalation:     p.AllowPrivilegeEscalation,
			AutomountServiceAccountToken: p.AutomountServiceAccountToken,
			EgressFollowsNetworkPolicy:   p.EgressFollowsNetworkPolicy,
			BlockedURLSchemes:            slices.Clone(p.BlockedURLSchemes),
			BlockedCIDRs:                 slices.Clone(p.BlockedCIDRs),
		}
	}
	return ToolsIntent{
		Shell:         norm.Shell,
		Browser:       norm.Browser,
		Git:           norm.Git,
		BrowserPolicy: bp,
	}
}

func wrapRuntimeError(rawTarget v1alpha1.RuntimeTarget, err error) error {
	var capErr *v1alpha1.CapabilityError
	if errors.As(err, &capErr) {
		if capErr.Reason == v1alpha1.CapabilityErrorInvalidScale {
			return &ValidationError{
				Field:   capErr.Field,
				Message: capErr.Message,
				Cause:   err,
			}
		}
		target := RuntimeTarget(rawTarget)
		if target == "" {
			target = TargetLocal
		}
		return &CapabilityError{
			Target:  target,
			Field:   capErr.Field,
			Message: capErr.Message,
			Cause:   err,
		}
	}
	return &ValidationError{
		Field:   "spec.runtime",
		Message: err.Error(),
		Cause:   err,
	}
}

func wrapPolicyError(target RuntimeTarget, err error) error {
	var capErr *policyschema.CapabilityError
	if errors.As(err, &capErr) {
		return &CapabilityError{
			Target:  RuntimeTarget(capErr.Target),
			Field:   capErr.Field,
			Message: capErr.Message,
			Cause:   err,
		}
	}
	var valErr *policyschema.ValidationError
	if errors.As(err, &valErr) {
		return &ValidationError{
			Field:   valErr.Field,
			Message: valErr.Message,
			Cause:   err,
		}
	}
	if errors.Is(err, policyschema.ErrCapability) {
		return &CapabilityError{
			Target:  target,
			Field:   "spec.network",
			Message: err.Error(),
			Cause:   err,
		}
	}
	return &ValidationError{
		Field:   "spec.network",
		Message: err.Error(),
		Cause:   err,
	}
}

func wrapCredentialError(target RuntimeTarget, err error) error {
	var capErr *credential.CapabilityError
	if errors.As(err, &capErr) {
		return &CapabilityError{
			Target:  target,
			Field:   capErr.Field,
			Message: capErr.Message,
			Cause:   err,
		}
	}
	var valErr *credential.ValidationError
	if errors.As(err, &valErr) {
		return &ValidationError{
			Field:   valErr.Field,
			Message: valErr.Message,
			Cause:   err,
		}
	}
	if errors.Is(err, credential.ErrCapability) {
		return &CapabilityError{
			Target:  target,
			Field:   "spec.credentials",
			Message: err.Error(),
			Cause:   err,
		}
	}
	return &ValidationError{
		Field:   "spec.credentials",
		Message: err.Error(),
		Cause:   err,
	}
}

func wrapModelError(err error) error {
	var valErr *model.ValidationError
	if errors.As(err, &valErr) {
		return &ValidationError{
			Field:   valErr.Field,
			Message: valErr.Message,
			Cause:   err,
		}
	}
	var bypassErr *model.DirectEgressBypassError
	if errors.As(err, &bypassErr) {
		return &ValidationError{
			Field:   "spec.network.allow",
			Message: bypassErr.Error(),
			Cause:   err,
		}
	}
	return &ValidationError{
		Field:   "spec.model",
		Message: err.Error(),
		Cause:   err,
	}
}
