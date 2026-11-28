package model

import (
	"context"
	"fmt"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Compile-time check that ModelGateway satisfies backend.ModelGatewayBackend.
var _ backend.ModelGatewayBackend = (*ModelGateway)(nil)

// Options configures the production Kubernetes ModelGatewayBackend (Agentgateway v1.7.0).
type Options struct {
	// Applier persists generated Kubernetes resources (defaults to MemoryApplier).
	Applier Applier
	// GatewayNamespace is the isolated namespace hosting Agentgateway and real
	// LLM provider Secrets (C-05). Defaults to DefaultGatewayNamespace ("kubeclaw-model-gateway").
	GatewayNamespace string
	// Image is the digest-pinned Agentgateway image (C-10). Defaults to DefaultAgentgatewayImage.
	Image string
	// Port is the internal ClusterIP listener port. Defaults to DefaultGatewayPort (8080).
	Port int32
	// AdminPort is the pod-local admin/health port. Defaults to DefaultAdminPort (15000).
	AdminPort int32
	// EgressNamespace is the Agent Substrate namespace containing atenet-egress.
	EgressNamespace string
	// EgressPodLabels selects atenet-egress pods allowed to reach the gateway (C-06).
	EgressPodLabels map[string]string
	// OTLPEndpoint optionally enables OTLP tracing export from Agentgateway.
	OTLPEndpoint string
	// OTLPNamespace is the namespace hosting the OTel collector for NetworkPolicy egress.
	OTLPNamespace string
	// OTLPPodLabels selects the OTel collector pods for NetworkPolicy egress.
	OTLPPodLabels map[string]string
	// UseSecretSessionKey configures $SESSION_KEY from a Secret instead of "disabled".
	UseSecretSessionKey bool
	// AuthorizedAgentNamespaces lists namespaces authorized in k8s-credential-provider-namespace-policy.
	// Used to verify C-05 isolation fail-closed: GatewayNamespace MUST NOT be in this list.
	AuthorizedAgentNamespaces []string
	// CustomAnthropicBaseURL optionally overrides the Anthropic upstream base URL (always normalized with /v1).
	CustomAnthropicBaseURL string
}

// LiveReadinessReporter is implemented by appliers backed by a live cluster.
// ReconcileGateway uses it so Ready is never reported for failing pods (F4).
type LiveReadinessReporter interface {
	LiveReady(ctx context.Context, ref backend.WorkloadRef, gatewayNamespace string) (bool, string, error)
}

// ModelGateway implements backend.ModelGatewayBackend for Kubernetes using
// Agentgateway v1.7.0 in hardened standalone mode (0 CRDs, 0 cluster RBAC).
type ModelGateway struct {
	applier                   Applier
	gatewayNamespace          string
	image                     string
	port                      int32
	adminPort                 int32
	egressNamespace           string
	egressPodLabels           map[string]string
	otlpEndpoint              string
	otlpNamespace             string
	otlpPodLabels             map[string]string
	useSecretSessionKey       bool
	authorizedAgentNamespaces []string
	customAnthropicBaseURL    string
}

// New constructs a validated production ModelGateway backed by Agentgateway v1.7.0.
func New(opts Options) (*ModelGateway, error) {
	gwNS := strings.TrimSpace(opts.GatewayNamespace)
	if gwNS == "" {
		gwNS = DefaultGatewayNamespace
	}
	if err := ValidateNamespaceIsolation(gwNS, "", opts.AuthorizedAgentNamespaces); err != nil {
		return nil, err
	}

	img := strings.TrimSpace(opts.Image)
	if img == "" {
		img = DefaultAgentgatewayImage
	}
	if err := ValidatePinnedImage(img); err != nil {
		return nil, err
	}

	port := opts.Port
	if port <= 0 {
		port = DefaultGatewayPort
	}
	adminPort := opts.AdminPort
	if adminPort <= 0 {
		adminPort = DefaultAdminPort
	}

	applier := opts.Applier
	if applier == nil {
		applier = NewMemoryApplier()
	}

	return &ModelGateway{
		applier:                   applier,
		gatewayNamespace:          gwNS,
		image:                     img,
		port:                      port,
		adminPort:                 adminPort,
		egressNamespace:           opts.EgressNamespace,
		egressPodLabels:           opts.EgressPodLabels,
		otlpEndpoint:              strings.TrimSpace(opts.OTLPEndpoint),
		otlpNamespace:             opts.OTLPNamespace,
		otlpPodLabels:             opts.OTLPPodLabels,
		useSecretSessionKey:       opts.UseSecretSessionKey,
		authorizedAgentNamespaces: opts.AuthorizedAgentNamespaces,
		customAnthropicBaseURL:    opts.CustomAnthropicBaseURL,
	}, nil
}

// GatewayNamespace returns the dedicated isolated namespace for model gateway resources.
func (g *ModelGateway) GatewayNamespace() string {
	return g.gatewayNamespace
}

// ReconcileGateway compiles, statically validates, and reconciles hardened
// Agentgateway v1.7.0 manifests for desired (C-02, C-05, C-06, C-07, C-10).
func (g *ModelGateway) ReconcileGateway(
	ctx context.Context,
	desired *intent.OpenClawIntent,
	opts backend.ApplyOptions,
) (backend.GatewayStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.GatewayStatus{}, wrapTransient("reconcile model gateway", err)
	}
	if desired == nil {
		return backend.GatewayStatus{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentModelGateway,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return backend.GatewayStatus{}, err
	}

	// Enforce C-02: reject direct provider egress bypass fail-closed.
	if err := ValidateDirectEgressBlocked(desired); err != nil {
		return backend.GatewayStatus{}, err
	}

	// Enforce C-05: isolated gateway namespace distinct from workload namespace
	// and never authorized in k8s-credential-provider-namespace-policy.
	if err := ValidateNamespaceIsolation(g.gatewayNamespace, desired.Namespace, g.authorizedAgentNamespaces); err != nil {
		return backend.GatewayStatus{}, err
	}

	// Render and statically validate Agentgateway v1.7.0 YAML config (C-07, ADR-010).
	cfg, cfgYAML, err := RenderConfig(desired, RenderOptions{
		Port:                   g.port,
		AdminPort:              g.adminPort,
		OTLPEndpoint:           g.otlpEndpoint,
		UseSecretSessionKey:    g.useSecretSessionKey,
		CustomAnthropicBaseURL: g.customAnthropicBaseURL,
	})
	if err != nil {
		return backend.GatewayStatus{}, err
	}

	// Build and statically audit hardened Kubernetes manifests (C-05, C-06, C-07, C-10).
	bundle, err := BuildManifests(desired, cfg, cfgYAML, ManifestOptions{
		GatewayNamespace:          g.gatewayNamespace,
		Image:                     g.image,
		Port:                      g.port,
		AdminPort:                 g.adminPort,
		EgressNamespace:           g.egressNamespace,
		EgressPodLabels:           g.egressPodLabels,
		OTLPNamespace:             g.otlpNamespace,
		OTLPPodLabels:             g.otlpPodLabels,
		OTLPEnabled:               g.otlpEndpoint != "",
		UseSecretSessionKey:       g.useSecretSessionKey,
		OwnershipLabels:           opts.OwnershipLabels,
		AuthorizedAgentNamespaces: g.authorizedAgentNamespaces,
	})
	if err != nil {
		return backend.GatewayStatus{}, err
	}

	// Security Condition C-02: Report DirectEgressBlocked=true ONLY when gateway
	// mediation is active (required or expose: gateway credential) AND direct
	// provider egress was actively verified blocked (!UnsafeAllowDirectEgress).
	gatewayMediated := desired.Model.Gateway.Required || hasGatewayCredential(desired)
	directBlocked := gatewayMediated && !desired.Model.Gateway.UnsafeAllowDirectEgress
	var warnings []string
	if desired.Model.Gateway.UnsafeAllowDirectEgress {
		warnings = append(warnings, "Direct model provider egress override (unsafeAllowDirectEgress) is active.")
	} else if !gatewayMediated {
		warnings = append(warnings, "Model gateway mediation is not required; direct provider egress blocking is not enforced.")
	}

	// Build gateway-neutral status (never expose upstream implementation names or secrets).
	status := backend.GatewayStatus{
		Ref:                 ref,
		Ready:               true,
		Endpoint:            bundle.Endpoint,
		StrictAuthVerified:  true,
		DirectEgressBlocked: directBlocked,
		Provider:            desired.Model.Provider,
		AllowedModels:       EffectiveAllowedModels(desired.Model),
		ObservedGeneration:  desired.Generation,
		Message:             "Model gateway reconciled with strict API key authentication and isolated credentials.",
		Warnings:            warnings,
	}

	if err := ValidateNoSecretLeaks(status.Message + " " + status.Endpoint); err != nil {
		return backend.GatewayStatus{}, err
	}

	reporter, live := g.applier.(LiveReadinessReporter)
	if !opts.DryRun {
		if err := g.applier.Apply(ctx, ref, bundle, status); err != nil {
			return backend.GatewayStatus{}, err
		}
		// F4: against a live cluster, Ready follows pod state, not the apply.
		if live {
			ready, reason, err := reporter.LiveReady(ctx, ref, g.gatewayNamespace)
			if err != nil {
				return backend.GatewayStatus{}, err
			}
			status.Ready = ready
			if !ready {
				status.Message = "Model gateway applied; not ready yet: " + reason
			}
		}
	} else if live {
		status.Ready = false
		status.Message = "Model gateway dry run: nothing applied."
	}

	return status, nil
}

// DeleteGateway removes workload-scoped model gateway resources idempotently.
func (g *ModelGateway) DeleteGateway(ctx context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return wrapTransient("delete model gateway", err)
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	return g.applier.Delete(ctx, ref, g.gatewayNamespace)
}

// GatewayStatus inspects reconciled gateway state and re-verifies strict auth
// and hardened manifest invariants fail-closed.
func (g *ModelGateway) GatewayStatus(ctx context.Context, ref backend.WorkloadRef) (backend.GatewayStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.GatewayStatus{}, wrapTransient("get model gateway status", err)
	}
	if err := ref.Validate(); err != nil {
		return backend.GatewayStatus{}, err
	}

	stored, err := g.applier.Get(ctx, ref, g.gatewayNamespace)
	if err != nil {
		return backend.GatewayStatus{Ref: ref}, err
	}

	st := cloneGatewayStatus(stored.Status)
	if stored.Bundle != nil {
		if auditErr := ValidateManifestBundle(stored.Bundle, ref.Namespace, g.authorizedAgentNamespaces); auditErr != nil {
			st.Ready = false
			st.StrictAuthVerified = false
			st.Message = fmt.Sprintf("Model gateway failed security audit: %v", auditErr)
			return st, nil
		}
		st.StrictAuthVerified = true
	}
	return st, nil
}

// Endpoint returns the in-cluster Model Gateway URL for ref.
func (g *ModelGateway) Endpoint(ref backend.WorkloadRef) string {
	return EndpointFor(ref, g.gatewayNamespace, g.port)
}
