package credential

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Config configures the production Kubernetes CredentialBackend backed by
// Agent Substrate v1.0.1 atenet-egress (`replaceHeaders`) and k8s-credential-provider.
type Config struct {
	// Client performs Secret verification, EgressPolicy upsert/delete,
	// k8s-credential-provider-namespace-policy ConfigMap updates, and RBAC reconciliation.
	// Defaults to an in-memory FakeClient when nil.
	Client Client

	// GatewayNamespace is the isolated namespace hosting Model Gateway (Agentgateway)
	// and real LLM provider Secrets (C-05). Defaults to DefaultGatewayNamespace ("kubeclaw-model-gateway").
	GatewayNamespace string

	// SubstrateNamespace is the Agent Substrate control-plane namespace hosting
	// atenet-egress and k8s-credential-provider. Defaults to DefaultSubstrateNamespace ("ate-system").
	SubstrateNamespace string

	// ControllerNamespace is the KubeClaw controller namespace (C-05: forbidden for agent SecretRefs).
	// Defaults to DefaultControllerNamespace ("kubeclaw-system").
	ControllerNamespace string

	// CredentialProviderServiceAccount is the ServiceAccount name for k8s-credential-provider.
	// Defaults to CredentialProviderServiceAccountName ("k8s-credential-provider").
	CredentialProviderServiceAccount string

	// ForbiddenNamespaces lists additional namespaces that MUST NEVER be authorized
	// in k8s-credential-provider-namespace-policy or credential-provider RBAC.
	ForbiddenNamespaces []string

	// SecretNamespaceForWorkload optionally maps a WorkloadRef to a dedicated tenant
	// secret namespace. When nil, desired.Namespace is used and validated as a dedicated
	// non-default, non-system, non-gateway namespace (C-05).
	SecretNamespaceForWorkload func(ref backend.WorkloadRef) string

	// MemorySnapshotsEnabled indicates whether Agent Substrate SNAPSHOT_FIDELITY_MEMORY is enabled.
	// When true, expose: env is rejected fail-closed (C-03).
	MemorySnapshotsEnabled bool

	// GoldenSnapshotsEnabled indicates whether golden ActorTemplate snapshots are enabled.
	// When true, expose: env is rejected fail-closed (C-03).
	GoldenSnapshotsEnabled bool

	// SnapshotFidelity optionally specifies the runtime SnapshotFidelity enum string
	// (e.g. "SNAPSHOT_FIDELITY_MEMORY", "SNAPSHOT_FIDELITY_NONE").
	SnapshotFidelity string
}

// Backend implements backend.CredentialBackend for production Kubernetes clusters
// running Agent Substrate v1.0.1 (atenet-egress + k8s-credential-provider).
type Backend struct {
	cfg    Config
	client Client

	// policyMu serializes read-modify-write reconciliation of the shared
	// ate-system/k8s-credential-provider-namespace-policy ConfigMap.
	policyMu sync.Mutex

	mu       sync.RWMutex
	bindings map[string]CompiledBinding // ref.Key() -> compiled non-secret binding record
}

var _ backend.CredentialBackend = (*Backend)(nil)

// New constructs a validated production Kubernetes CredentialBackend with fail-closed defaults.
func New(cfg Config) (*Backend, error) {
	if strings.TrimSpace(cfg.GatewayNamespace) == "" {
		cfg.GatewayNamespace = DefaultGatewayNamespace
	}
	if err := ValidateNamespaceName("config.gatewayNamespace", cfg.GatewayNamespace); err != nil {
		return nil, err
	}

	if strings.TrimSpace(cfg.SubstrateNamespace) == "" {
		cfg.SubstrateNamespace = DefaultSubstrateNamespace
	}
	if err := ValidateNamespaceName("config.substrateNamespace", cfg.SubstrateNamespace); err != nil {
		return nil, err
	}

	if strings.TrimSpace(cfg.ControllerNamespace) == "" {
		cfg.ControllerNamespace = DefaultControllerNamespace
	}
	if err := ValidateNamespaceName("config.controllerNamespace", cfg.ControllerNamespace); err != nil {
		return nil, err
	}

	if strings.TrimSpace(cfg.CredentialProviderServiceAccount) == "" {
		cfg.CredentialProviderServiceAccount = CredentialProviderServiceAccountName
	}

	if strings.EqualFold(cfg.GatewayNamespace, cfg.SubstrateNamespace) ||
		strings.EqualFold(cfg.GatewayNamespace, cfg.ControllerNamespace) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-05 violation: gatewayNamespace %q must be isolated from substrateNamespace %q and controllerNamespace %q",
				cfg.GatewayNamespace, cfg.SubstrateNamespace, cfg.ControllerNamespace),
			"keep Model Gateway Secrets in a dedicated isolated namespace",
			backend.ErrPolicyViolation,
		)
	}

	for _, ns := range cfg.ForbiddenNamespaces {
		if trimmed := strings.TrimSpace(ns); trimmed != "" {
			if err := ValidateNamespaceName("config.forbiddenNamespaces", trimmed); err != nil {
				return nil, err
			}
		}
	}

	client := cfg.Client
	if client == nil {
		client = NewFakeClient()
	}

	return &Backend{
		cfg:      cfg,
		client:   client,
		bindings: make(map[string]CompiledBinding),
	}, nil
}

// ValidateSources verifies credential intent, C-01/C-03/C-04/C-05 security invariants,
// and that every referenced Kubernetes Secret key exists and is non-empty without ever
// exposing secret values in logs, status, or errors.
func (b *Backend) ValidateSources(ctx context.Context, desired *intent.OpenClawIntent) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled during ValidateSources", "retry source validation", err)
	}
	plan, err := validateWorkloadIntent(desired, b.cfg)
	if err != nil {
		return err
	}
	return b.verifyPlanSources(ctx, plan)
}

// BindCredentials validates sources, compiles ateapi/v1 HttpRuleEffects.replaceHeaders,
// generates and audits least-privilege k8s-credential-provider RBAC and namespace-policy
// grants (excluding Model Gateway and control-plane namespaces), and returns CredentialStatus.
func (b *Backend) BindCredentials(
	ctx context.Context,
	desired *intent.OpenClawIntent,
	opts backend.ApplyOptions,
) (backend.CredentialStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.CredentialStatus{}, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled during BindCredentials", "retry credential reconciliation", err)
	}

	plan, err := validateWorkloadIntent(desired, b.cfg)
	if err != nil {
		return backend.CredentialStatus{}, err
	}

	if err := b.verifyPlanSources(ctx, plan); err != nil {
		return backend.CredentialStatus{}, err
	}

	compiled, err := compileBinding(plan, b.cfg, opts)
	if err != nil {
		return backend.CredentialStatus{}, err
	}

	if opts.DryRun {
		return buildCredentialStatus(plan, desired.Generation, "dry-run: verified credential sources, least-privilege RBAC, and mediation plan"), nil
	}

	b.mu.RLock()
	_, hadExisting := b.bindings[plan.ref.Key()]
	b.mu.RUnlock()

	// Reconcile least-privilege namespaced RBAC first (or prune stale RBAC if no mediated secrets).
	// Without a namespace-policy grant, k8s-credential-provider still fails closed (403).
	if len(compiled.RBAC.Roles) > 0 {
		if err := b.client.UpsertRBAC(ctx, plan.ref.Key(), compiled.RBAC); err != nil {
			return backend.CredentialStatus{}, sanitizeClientError("reconcile credential-provider RBAC", err)
		}
	} else {
		if err := b.client.DeleteRBAC(ctx, plan.ref.Key()); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return backend.CredentialStatus{}, sanitizeClientError("prune stale credential-provider RBAC", err)
		}
	}

	// Reconcile k8s-credential-provider-namespace-policy atomically under policyMu.
	// If this workload has zero mediated credentials, any stale grant for its atespace is pruned.
	b.policyMu.Lock()
	cm, policyErr := b.reconcileNamespacePolicyLocked(ctx, plan, opts.OwnershipLabels)
	b.policyMu.Unlock()
	if policyErr != nil {
		if !hadExisting && len(compiled.RBAC.Roles) > 0 {
			_ = b.client.DeleteRBAC(ctx, plan.ref.Key())
		}
		return backend.CredentialStatus{}, policyErr
	}
	compiled.NamespacePolicyConfigMap = cm

	// Reconcile ateapi/v1 EgressPolicy with replaceHeaders for mediated credentials.
	if err := b.client.UpsertEgressPolicy(ctx, plan.atespace, plan.actor, compiled.EgressPolicy); err != nil {
		if !hadExisting {
			b.policyMu.Lock()
			_ = b.pruneNamespacePolicyLocked(ctx, plan.atespace)
			b.policyMu.Unlock()
			if len(compiled.RBAC.Roles) > 0 {
				_ = b.client.DeleteRBAC(ctx, plan.ref.Key())
			}
		}
		return backend.CredentialStatus{}, sanitizeClientError("reconcile EgressPolicy credential effects", err)
	}

	b.mu.Lock()
	b.bindings[plan.ref.Key()] = compiled.Clone()
	b.mu.Unlock()

	msg := fmt.Sprintf("bound %d mediated and %d gateway credentials for workload %q",
		len(plan.mediatedCreds), len(plan.gatewayCreds), plan.ref.Key())
	if plan.unsafeEnv {
		msg = fmt.Sprintf("bound credentials for workload %q with unsafe expose=env active", plan.ref.Key())
	}
	return buildCredentialStatus(plan, desired.Generation, msg), nil
}

// UnbindCredentials removes workload-scoped EgressPolicy rules, prunes the workload's
// atespace grant from k8s-credential-provider-namespace-policy (restoring default-deny
// `policies: []` when empty), and deletes workload-scoped credential-provider RBAC idempotently.
func (b *Backend) UnbindCredentials(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled during UnbindCredentials", "retry credential unbind", err)
	}
	if err := ref.Validate(); err != nil {
		return err
	}

	atespace := AtespaceNameForRef(ref)
	actor := ActorNameForRef(ref)

	if err := b.client.DeleteEgressPolicy(ctx, atespace, actor); err != nil && !errors.Is(err, backend.ErrNotFound) {
		if !opts.Force || errors.Is(err, backend.ErrBackendUnavailable) {
			return sanitizeClientError("delete EgressPolicy", err)
		}
	}

	b.policyMu.Lock()
	pruneErr := b.pruneNamespacePolicyLocked(ctx, atespace)
	b.policyMu.Unlock()
	if pruneErr != nil {
		if !opts.Force || errors.Is(pruneErr, backend.ErrBackendUnavailable) {
			return pruneErr
		}
	}

	if err := b.client.DeleteRBAC(ctx, ref.Key()); err != nil && !errors.Is(err, backend.ErrNotFound) {
		if !opts.Force || errors.Is(err, backend.ErrBackendUnavailable) {
			return sanitizeClientError("delete credential-provider RBAC", err)
		}
	}

	b.mu.Lock()
	delete(b.bindings, ref.Key())
	b.mu.Unlock()
	return nil
}

// Binding returns a defensive copy of the compiled non-secret binding record for ref.
func (b *Backend) Binding(ref backend.WorkloadRef) (CompiledBinding, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	rec, ok := b.bindings[ref.Key()]
	if !ok {
		return CompiledBinding{}, false
	}
	return rec.Clone(), true
}

// ActorPlaceholders returns the env-var -> kc-ph-* placeholder map for mediated credentials
// of ref. It NEVER includes real secret values, gateway credentials, or OPENCLAW_GATEWAY_TOKEN.
func (b *Backend) ActorPlaceholders(ref backend.WorkloadRef) map[string]string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	rec, ok := b.bindings[ref.Key()]
	if !ok || len(rec.ActorEnv) == 0 {
		return nil
	}
	out := make(map[string]string, len(rec.ActorEnv))
	for _, ev := range rec.ActorEnv {
		if ev.Placeholder && ev.Name != "" && ev.Value != "" {
			out[ev.Name] = ev.Value
		}
	}
	return out
}

func (b *Backend) verifyPlanSources(ctx context.Context, plan validatedPlan) error {
	for _, cred := range plan.creds {
		targetNS := plan.tenantSecretNS
		if cred.Expose == intent.CredentialExposeGateway {
			// C-05 / ADR-010: Model Gateway secrets live exclusively in the isolated gateway namespace.
			targetNS = plan.gatewayNS
		}
		if err := b.client.VerifySecretKey(ctx, targetNS, cred.SecretName, cred.SecretKey); err != nil {
			return sanitizeVerifySecretError(cred, targetNS, err)
		}
	}
	return nil
}

func (b *Backend) reconcileNamespacePolicyLocked(
	ctx context.Context,
	plan validatedPlan,
	ownershipLabels map[string]string,
) (*corev1.ConfigMap, error) {
	current, err := b.client.GetNamespacePolicy(ctx)
	if err != nil {
		if !errors.Is(err, backend.ErrNotFound) {
			return nil, sanitizeClientError("read k8s-credential-provider-namespace-policy", err)
		}
		current = NamespacePolicyDocument{Policies: []NamespacePolicyEntry{}}
	}

	var allowed []string
	if len(plan.mediatedCreds) > 0 {
		allowed = []string{plan.tenantSecretNS}
	}
	nextDoc := UpsertNamespacePolicyGrant(current, plan.atespace, allowed)

	cm, err := BuildNamespacePolicyConfigMap(b.cfg.SubstrateNamespace, nextDoc, plan.forbiddenNamespaces, ownershipLabels)
	if err != nil {
		return nil, err
	}
	if err := b.client.PutNamespacePolicy(ctx, cm, nextDoc); err != nil {
		return nil, sanitizeClientError("write k8s-credential-provider-namespace-policy", err)
	}
	return cm, nil
}

func (b *Backend) pruneNamespacePolicyLocked(ctx context.Context, atespace string) error {
	current, err := b.client.GetNamespacePolicy(ctx)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return nil
		}
		return sanitizeClientError("read k8s-credential-provider-namespace-policy", err)
	}

	nextDoc := PruneNamespacePolicy(current, atespace)
	forbidden := buildForbiddenNamespaceSet(b.cfg)
	cm, err := BuildNamespacePolicyConfigMap(b.cfg.SubstrateNamespace, nextDoc, forbidden, nil)
	if err != nil {
		return err
	}
	if err := b.client.PutNamespacePolicy(ctx, cm, nextDoc); err != nil {
		return sanitizeClientError("prune k8s-credential-provider-namespace-policy", err)
	}
	return nil
}

func buildCredentialStatus(plan validatedPlan, generation int64, msg string) backend.CredentialStatus {
	return backend.CredentialStatus{
		Ref:                plan.ref,
		Mediated:           !plan.unsafeEnv,
		UnsafeEnvActive:    plan.unsafeEnv,
		BoundCount:         len(plan.creds),
		GatewayBoundCount:  len(plan.gatewayCreds),
		ValidatedSources:   true,
		ObservedGeneration: generation,
		Message:            msg,
		Warnings:           slices.Clone(plan.warnings),
	}
}

// sanitizeVerifySecretError preserves structured error taxonomy while NEVER embedding
// arbitrary third-party error strings that might accidentally contain secret values.
func sanitizeVerifySecretError(cred intent.CredentialIntent, namespace string, err error) error {
	if errors.Is(err, backend.ErrNotFound) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("referenced Secret %s/%s key %q for credential %q not found", namespace, cred.SecretName, cred.SecretKey, cred.Name),
			fmt.Sprintf("create Secret %q with key %q in namespace %q", cred.SecretName, cred.SecretKey, namespace),
			backend.ErrNotFound,
		)
	}
	if errors.Is(err, backend.ErrCapabilityUnsupported) || errors.Is(err, intent.ErrCapability) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("credential %q source cannot be verified on kubernetes backend", cred.Name),
			"configure a supported Kubernetes Secret reference",
			backend.ErrCapabilityUnsupported,
		)
	}
	if errors.Is(err, intent.ErrValidation) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("referenced Secret %s/%s key %q for credential %q is empty or invalid", namespace, cred.SecretName, cred.SecretKey, cred.Name),
			fmt.Sprintf("populate a non-empty value for key %q in Secret %s/%s", cred.SecretKey, namespace, cred.SecretName),
			intent.ErrValidation,
		)
	}
	if errors.Is(err, backend.ErrPolicyViolation) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("referenced Secret %s/%s key %q for credential %q failed policy validation", namespace, cred.SecretName, cred.SecretKey, cred.Name),
			"verify Secret namespace authorization and permissions",
			backend.ErrPolicyViolation,
		)
	}
	if errors.Is(err, backend.ErrTransient) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodeTransient,
			fmt.Sprintf("transient error verifying Kubernetes Secret %s/%s key %q for credential %q", namespace, cred.SecretName, cred.SecretKey, cred.Name),
			"retry Secret verification",
			backend.ErrTransient,
		)
	}
	return backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentCredentials,
		backend.ErrorCodeBackendUnavailable,
		fmt.Sprintf("failed to verify Kubernetes Secret %s/%s key %q for credential %q", namespace, cred.SecretName, cred.SecretKey, cred.Name),
		"verify Kubernetes API connectivity and Secret store readiness",
		backend.ErrBackendUnavailable,
	)
}

func sanitizeClientError(op string, err error) error {
	if errors.Is(err, backend.ErrNotFound) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeNotFound,
			fmt.Sprintf("%s: resource not found", op), "verify target credential resources exist", backend.ErrNotFound)
	}
	if errors.Is(err, backend.ErrCapabilityUnsupported) || errors.Is(err, intent.ErrCapability) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s: capability unsupported", op), "verify backend credential capabilities", backend.ErrCapabilityUnsupported)
	}
	if errors.Is(err, intent.ErrValidation) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: validation failed", op), "verify credential configuration", intent.ErrValidation)
	}
	if errors.Is(err, backend.ErrPolicyViolation) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s: policy violation", op), "verify credential policy constraints", backend.ErrPolicyViolation)
	}
	if errors.Is(err, backend.ErrBackendUnavailable) {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("%s: backend unavailable", op), "verify Agent Substrate and Kubernetes API health", backend.ErrBackendUnavailable)
	}
	return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
		fmt.Sprintf("%s failed", op), "retry credential reconciliation and inspect controller logs", backend.ErrTransient)
}
