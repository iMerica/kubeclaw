package credential

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Config configures the production Kubernetes CredentialBackend backed by
// Agent Substrate v1.0.1 atenet-egress (`replaceHeaders`) and k8s-credential-provider.
type Config struct {
	// Client performs Secret verification, EgressPolicy upsert/delete,
	// k8s-credential-provider-namespace-policy ConfigMap updates, and RBAC reconciliation.
	// Required for credential reconciliation.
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

	// EgressContributions is the single-writer hand-off to the network backend, which is
	// the ONLY writer of the per-workload ateapi/v1 EgressPolicy (W4-P10). When set,
	// BindCredentials publishes the credential-owned replaceHeaders values as a typed
	// contribution and never calls Client.UpsertEgressPolicy/DeleteEgressPolicy.
	// Required unless UnsafeDirectEgressPolicyWrites is set.
	EgressContributions *network.ContributionRegistry

	// UnsafeDirectEgressPolicyWrites restores the legacy direct Client EgressPolicy writes
	// (a second writer of the same object). TESTS ONLY.
	UnsafeDirectEgressPolicyWrites bool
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
	bindings map[string]CompiledBinding // CanonicalWorkloadKey(ref) -> compiled non-secret binding record

	// workloadLocks serializes BindCredentials/UnbindCredentials per workload (guarded by mu)
	// so concurrent calls on the same workload cannot interleave and leave ghost state.
	// Keyed by CanonicalWorkloadKey so aliases of the same workload share one lock.
	// Entries are reference-counted and evicted when no caller holds or waits on them.
	workloadLocks map[string]*workloadLock
}

type workloadLock struct {
	mu   sync.Mutex
	refs int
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

	// C-03: validate SnapshotFidelity against the known Agent Substrate enum. Unknown values
	// fail closed. "" / UNSPECIFIED are accepted but behave as the Substrate default
	// (SNAPSHOT_FIDELITY_MEMORY + golden snapshots), so expose: env stays rejected.
	cfg.SnapshotFidelity = strings.ToUpper(strings.TrimSpace(cfg.SnapshotFidelity))
	if cfg.SnapshotFidelity == SnapshotFidelityNone {
		// ADR-016.1: ateapi v1.0.1 has no NONE; production always snapshots.
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeCapabilityUnsupported,
			"SNAPSHOT_FIDELITY_NONE is not supported on the Kubernetes target (ADR-016.1)",
			"use SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS, or SNAPSHOT_FIDELITY_MEMORY", backend.ErrCapabilityUnsupported)
	}
	if !knownSnapshotFidelities[cfg.SnapshotFidelity] {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("C-03 violation: unknown config.snapshotFidelity %q", cfg.SnapshotFidelity),
			"use SNAPSHOT_FIDELITY_VOLUMES, SNAPSHOT_FIDELITY_ROOTFS, or SNAPSHOT_FIDELITY_MEMORY",
			intent.ErrValidation,
		)
	}

	if cfg.EgressContributions == nil && !cfg.UnsafeDirectEgressPolicyWrites {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeBackendUnavailable,
			"credential backend requires EgressContributions: the network backend is the single EgressPolicy writer",
			"share one network.ContributionRegistry between the credential and network backends", backend.ErrBackendUnavailable)
	}

	if cfg.Client == nil || isTypedNil(cfg.Client) {
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeBackendUnavailable,
			"credential client is unavailable", "configure the Kubernetes credential client", backend.ErrBackendUnavailable)
	}

	// UnsafeDirectEgressPolicyWrites is a test-only second writer. It is rejected
	// with any live client and whenever the single-writer registry is configured.
	if cfg.UnsafeDirectEgressPolicyWrites {
		if _, mem := cfg.Client.(inMemoryCredentialClient); !mem || cfg.EgressContributions != nil {
			return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodePolicyViolation,
				"UnsafeDirectEgressPolicyWrites is forbidden with a live credential client or an EgressContributions registry",
				"remove UnsafeDirectEgressPolicyWrites; the network backend is the single EgressPolicy writer", backend.ErrPolicyViolation)
		}
	}

	return &Backend{
		cfg:           cfg,
		client:        cfg.Client,
		bindings:      make(map[string]CompiledBinding),
		workloadLocks: make(map[string]*workloadLock),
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

	// Canonical key (trimmed, "" namespace -> "default") so aliases that map to the same
	// atespace/actor/EgressPolicy share one lock, one RBAC key, and one binding record.
	key := CanonicalWorkloadKey(plan.ref)
	unlock := b.lockWorkload(key)
	defer unlock()

	// Snapshot the live (cluster-side, not in-memory) RBAC and namespace-policy grant for
	// this workload before mutating anything, so a failure restores exactly the previous
	// state: newly widened grants are revoked on re-bind failure, and pre-existing grants
	// survive a transient failure after a controller restart. If the snapshot cannot be
	// read, nothing is mutated (fail closed).
	prevRBAC, hadRBAC, err := b.snapshotRBAC(ctx, key)
	if err != nil {
		return backend.CredentialStatus{}, err
	}
	b.policyMu.Lock()
	prevGrant, err := b.snapshotGrantLocked(ctx, plan.atespace)
	b.policyMu.Unlock()
	if err != nil {
		return backend.CredentialStatus{}, err
	}

	direct := b.cfg.EgressContributions == nil
	var (
		prevEgress EgressPolicy
		hadEgress  bool
	)
	if direct {
		var readErr error
		prevEgress, readErr = b.client.GetEgressPolicy(ctx, plan.atespace, plan.actor)
		hadEgress = readErr == nil
		if readErr != nil && !errors.Is(readErr, backend.ErrNotFound) {
			return backend.CredentialStatus{}, sanitizeClientError("read previous EgressPolicy", readErr)
		}
	}

	// Rollback must run even if ctx was canceled mid-bind.
	rbCtx := context.WithoutCancel(ctx)
	deleteRBAC := func(op string) error {
		if err := b.client.DeleteRBAC(rbCtx, key); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return sanitizeClientError(op, err)
		}
		return nil
	}
	restoreRBAC := func() error {
		if hadRBAC {
			// Re-audit the snapshot before re-applying it; a snapshot that no longer passes
			// the least-privilege audit is deleted instead (strictly narrower).
			if auditErr := b.auditSnapshotRBAC(prevRBAC, plan); auditErr != nil {
				return errors.Join(auditErr, deleteRBAC("rollback: delete unaudited credential-provider RBAC"))
			}
			if err := b.client.UpsertRBAC(rbCtx, key, prevRBAC); err != nil {
				// Could not restore: fall back to the strictly narrower state.
				return errors.Join(
					sanitizeClientError("rollback: restore previous credential-provider RBAC", err),
					deleteRBAC("rollback: delete credential-provider RBAC after failed restore"),
				)
			}
			return nil
		}
		if err := b.client.DeleteRBAC(rbCtx, key); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return sanitizeClientError("rollback: delete new credential-provider RBAC", err)
		}
		return nil
	}
	restoreGrant := func() error {
		b.policyMu.Lock()
		defer b.policyMu.Unlock()
		return b.setGrantLocked(rbCtx, plan.atespace, prevGrant, "rollback: restore previous k8s-credential-provider-namespace-policy grant")
	}
	// An unconfirmed rollback invalidates the cached binding and its placeholders.
	pruneAccess := func() error {
		b.mu.Lock()
		delete(b.bindings, key)
		b.mu.Unlock()
		b.policyMu.Lock()
		pErr := b.setGrantLocked(rbCtx, plan.atespace, nil, "rollback: prune k8s-credential-provider-namespace-policy grant")
		b.policyMu.Unlock()
		return errors.Join(pErr, deleteRBAC("rollback: delete credential-provider RBAC after failed restore"))
	}
	restoreAll := func() error {
		if gErr := restoreGrant(); gErr != nil {
			return errors.Join(gErr, pruneAccess())
		}
		return restoreRBAC()
	}

	// Reconcile least-privilege namespaced RBAC first (or prune stale RBAC if no mediated secrets).
	// Without a namespace-policy grant, k8s-credential-provider still fails closed (403).
	if len(compiled.RBAC.Roles) > 0 {
		if err := b.client.UpsertRBAC(ctx, key, compiled.RBAC); err != nil {
			return backend.CredentialStatus{}, errors.Join(sanitizeClientError("reconcile credential-provider RBAC", err), restoreRBAC())
		}
	} else {
		if err := b.client.DeleteRBAC(ctx, key); err != nil && !errors.Is(err, backend.ErrNotFound) {
			return backend.CredentialStatus{}, errors.Join(sanitizeClientError("prune stale credential-provider RBAC", err), restoreRBAC())
		}
	}

	// Reconcile k8s-credential-provider-namespace-policy atomically under policyMu.
	// If this workload has zero mediated credentials, any stale grant for its atespace is pruned.
	var allowed []string
	if len(plan.mediatedCreds) > 0 {
		allowed = []string{plan.tenantSecretNS}
	}
	b.policyMu.Lock()
	cm, policyErr := b.setGrantLockedCM(ctx, plan.atespace, allowed, plan.forbiddenNamespaces, "write k8s-credential-provider-namespace-policy")
	b.policyMu.Unlock()
	if policyErr != nil {
		return backend.CredentialStatus{}, errors.Join(policyErr, restoreAll())
	}
	compiled.NamespacePolicyConfigMap = cm

	// Single writer: publish the credential-owned values; the network backend merges
	// them into the EgressPolicy it owns for the same generation.
	if !direct {
		contrib := buildContribution(plan.ref, desired.Generation, compiled.EgressPolicy)
		if err := b.cfg.EgressContributions.Publish(contrib); err != nil {
			return backend.CredentialStatus{}, errors.Join(sanitizeClientError("publish EgressPolicy credential contribution", err), restoreAll())
		}
	} else if err := b.client.UpsertEgressPolicy(ctx, plan.atespace, plan.actor, compiled.EgressPolicy); err != nil {
		// A transport error can arrive after the remote write committed.
		var rollbackErr error
		if hadEgress {
			rollbackErr = b.client.UpsertEgressPolicy(rbCtx, plan.atespace, plan.actor, prevEgress)
		} else {
			rollbackErr = b.client.DeleteEgressPolicy(rbCtx, plan.atespace, plan.actor)
			if errors.Is(rollbackErr, backend.ErrNotFound) {
				rollbackErr = nil
			}
		}
		if rollbackErr != nil {
			live, verifyErr := b.client.GetEgressPolicy(rbCtx, plan.atespace, plan.actor)
			restored := hadEgress && verifyErr == nil && reflect.DeepEqual(live, prevEgress)
			absent := !hadEgress && errors.Is(verifyErr, backend.ErrNotFound)
			if !restored && !absent {
				accessErr := pruneAccess()
				removeErr := b.client.DeleteEgressPolicy(rbCtx, plan.atespace, plan.actor)
				if errors.Is(removeErr, backend.ErrNotFound) {
					removeErr = nil
				}
				if removeErr != nil {
					removeErr = sanitizeClientError("rollback: remove unconfirmed EgressPolicy", removeErr)
				}
				return backend.CredentialStatus{}, errors.Join(sanitizeClientError("reconcile EgressPolicy credential effects", err),
					sanitizeClientError("rollback: restore previous EgressPolicy", rollbackErr), accessErr, removeErr)
			}
		}
		return backend.CredentialStatus{}, errors.Join(
			sanitizeClientError("reconcile EgressPolicy credential effects", err),
			restoreAll(),
		)
	}

	b.mu.Lock()
	b.bindings[key] = compiled.Clone()
	b.mu.Unlock()

	msg := fmt.Sprintf("bound %d mediated and %d gateway credentials for workload %q",
		len(plan.mediatedCreds), len(plan.gatewayCreds), key)
	if plan.unsafeEnv {
		msg = fmt.Sprintf("bound credentials for workload %q with unsafe expose=env active", key)
	}
	return buildCredentialStatus(plan, desired.Generation, msg), nil
}

// UnbindCredentials removes workload-scoped EgressPolicy rules, prunes the workload's
// atespace grant from k8s-credential-provider-namespace-policy (restoring default-deny
// `policies: []` when empty), and deletes workload-scoped credential-provider RBAC idempotently.
//
// Without opts.Force the first revocation failure is returned immediately. With opts.Force
// every cleanup step is still attempted, but any revocation failure (other than NotFound)
// is returned so callers never assume access was revoked when it was not.
func (b *Backend) UnbindCredentials(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return backend.NewError(intent.TargetKubernetes, backend.ComponentCredentials, backend.ErrorCodeTransient,
			"context canceled during UnbindCredentials", "retry credential unbind", err)
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	if err := validateWorkloadRefParts(ref); err != nil {
		return err
	}

	key := CanonicalWorkloadKey(ref)
	unlock := b.lockWorkload(key)
	defer unlock()

	atespace := AtespaceNameForRef(ref)
	actor := ActorNameForRef(ref)

	var errs []error
	fail := func(err error) bool {
		errs = append(errs, err)
		return !opts.Force
	}

	if b.cfg.EgressContributions != nil {
		// Block until the single EgressPolicy writer has removed credential-bearing
		// rules from the live object; never report unbind success before that.
		if err := b.cfg.EgressContributions.WithdrawAndRevoke(ctx, ref, 0); err != nil {
			if fail(sanitizeClientError("revoke EgressPolicy credentials", err)) {
				return errors.Join(errs...)
			}
		}
	} else if err := b.client.DeleteEgressPolicy(ctx, atespace, actor); err != nil && !errors.Is(err, backend.ErrNotFound) {
		if fail(sanitizeClientError("delete EgressPolicy", err)) {
			return errors.Join(errs...)
		}
	}

	b.policyMu.Lock()
	pruneErr := b.pruneNamespacePolicyLocked(ctx, atespace)
	b.policyMu.Unlock()
	if pruneErr != nil {
		if fail(pruneErr) {
			return errors.Join(errs...)
		}
	}

	if err := b.client.DeleteRBAC(ctx, key); err != nil && !errors.Is(err, backend.ErrNotFound) {
		if fail(sanitizeClientError("delete credential-provider RBAC", err)) {
			return errors.Join(errs...)
		}
	}

	if len(errs) > 0 {
		// Keep the binding record: revocation is incomplete and must be retried.
		return errors.Join(errs...)
	}

	b.mu.Lock()
	delete(b.bindings, key)
	b.mu.Unlock()
	return nil
}

// lockWorkload acquires the per-workload mutex for key and returns its unlock function.
// The entry is evicted once no caller holds or waits on it, so it never leaks and is never
// replaced while in use (eviction happens only at refs == 0, under b.mu).
func (b *Backend) lockWorkload(key string) func() {
	b.mu.Lock()
	l, ok := b.workloadLocks[key]
	if !ok {
		l = &workloadLock{}
		b.workloadLocks[key] = l
	}
	l.refs++
	b.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		b.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(b.workloadLocks, key)
		}
		b.mu.Unlock()
	}
}

// workloadLockCount reports the number of live per-workload lock entries (tests only).
func (b *Backend) workloadLockCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.workloadLocks)
}

// auditSnapshotRBAC verifies a previously applied bundle belongs to this workload (Role and
// RoleBinding names, namespace, and atespace label) and passes AuditRBAC with this backend's config.
func (b *Backend) auditSnapshotRBAC(bundle CredentialRBACBundle, plan validatedPlan) error {
	wantName := rbacNameForAtespace(plan.atespace)
	wantLabel := truncateDNSLabel(sanitizeDNSLabel(plan.atespace), 63)
	foreign := func(kind, ns, name string) error {
		return rbacAuditError(
			fmt.Sprintf("rollback: %s %s/%s in RBAC snapshot does not belong to atespace %q (want %s/%s)", kind, ns, name, plan.atespace, plan.tenantSecretNS, wantName),
			"delete foreign credential-provider RBAC instead of restoring it",
			backend.ErrPolicyViolation,
		)
	}
	for _, r := range bundle.Roles {
		if r == nil || r.Name != wantName || r.Namespace != plan.tenantSecretNS || r.Labels["kubeclaw.ai/atespace"] != wantLabel {
			if r == nil {
				return foreign("Role", "", "<nil>")
			}
			return foreign("Role", r.Namespace, r.Name)
		}
	}
	for _, rb := range bundle.RoleBindings {
		if rb == nil || rb.Name != wantName || rb.Namespace != plan.tenantSecretNS || rb.RoleRef.Name != wantName || rb.Labels["kubeclaw.ai/atespace"] != wantLabel {
			if rb == nil {
				return foreign("RoleBinding", "", "<nil>")
			}
			return foreign("RoleBinding", rb.Namespace, rb.Name)
		}
	}
	return AuditRBAC(RBACAuditInput{
		Roles:                bundle.Roles,
		RoleBindings:         bundle.RoleBindings,
		GatewayNamespace:     b.cfg.GatewayNamespace,
		SubstrateNamespace:   b.cfg.SubstrateNamespace,
		ControllerNamespace:  b.cfg.ControllerNamespace,
		CredentialProviderSA: b.cfg.CredentialProviderServiceAccount,
		ForbiddenNamespaces:  b.cfg.ForbiddenNamespaces,
	})
}

// snapshotRBAC reads the live workload RBAC bundle. NotFound yields (empty, false, nil).
func (b *Backend) snapshotRBAC(ctx context.Context, key string) (CredentialRBACBundle, bool, error) {
	bundle, err := b.client.GetRBAC(ctx, key)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return CredentialRBACBundle{}, false, nil
		}
		return CredentialRBACBundle{}, false, sanitizeClientError("read existing credential-provider RBAC", err)
	}
	if len(bundle.Roles) == 0 && len(bundle.RoleBindings) == 0 {
		return CredentialRBACBundle{}, false, nil
	}
	return bundle.Clone(), true, nil
}

// snapshotGrantLocked returns the live allowedNamespaces for atespace (nil when absent).
// Caller must hold policyMu.
func (b *Backend) snapshotGrantLocked(ctx context.Context, atespace string) ([]string, error) {
	current, err := b.client.GetNamespacePolicy(ctx)
	if err != nil {
		if errors.Is(err, backend.ErrNotFound) {
			return nil, nil
		}
		return nil, sanitizeClientError("read k8s-credential-provider-namespace-policy", err)
	}
	for _, entry := range current.Policies {
		if entry.Atespace == atespace {
			return slices.Clone(entry.AllowedNamespaces), nil
		}
	}
	return nil, nil
}

// setGrantLocked sets atespace's grant to allowed (nil prunes it). Caller must hold policyMu.
func (b *Backend) setGrantLocked(ctx context.Context, atespace string, allowed []string, op string) error {
	_, err := b.setGrantLockedCM(ctx, atespace, allowed, buildForbiddenNamespaceSet(b.cfg), op)
	return err
}

// setGrantLockedCM performs the read-modify-write of the shared namespace-policy ConfigMap.
// Caller must hold policyMu.
func (b *Backend) setGrantLockedCM(
	ctx context.Context,
	atespace string,
	allowed []string,
	forbidden map[string]bool,
	op string,
) (*corev1.ConfigMap, error) {
	current, err := b.client.GetNamespacePolicy(ctx)
	if err != nil {
		if !errors.Is(err, backend.ErrNotFound) {
			return nil, sanitizeClientError("read k8s-credential-provider-namespace-policy", err)
		}
		current = NamespacePolicyDocument{Policies: []NamespacePolicyEntry{}}
	}
	nextDoc := UpsertNamespacePolicyGrant(current, atespace, allowed)
	cm, err := BuildNamespacePolicyConfigMap(b.cfg.SubstrateNamespace, nextDoc, forbidden,
		b.cfg.GatewayNamespace, b.cfg.ControllerNamespace)
	if err != nil {
		return nil, err
	}
	if err := b.client.PutNamespacePolicy(ctx, cm, nextDoc); err != nil {
		return nil, sanitizeClientError(op, err)
	}
	return cm, nil
}

// Binding returns a defensive copy of the compiled non-secret binding record for ref.
func (b *Backend) Binding(ref backend.WorkloadRef) (CompiledBinding, bool) {
	if validateWorkloadRefParts(ref) != nil {
		return CompiledBinding{}, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	rec, ok := b.bindings[CanonicalWorkloadKey(ref)]
	if !ok {
		return CompiledBinding{}, false
	}
	return rec.Clone(), true
}

// ActorPlaceholders returns the env-var -> kc-ph-* placeholder map for mediated credentials
// of ref. It NEVER includes real secret values, gateway credentials, or OPENCLAW_GATEWAY_TOKEN.
func (b *Backend) ActorPlaceholders(ref backend.WorkloadRef) map[string]string {
	if validateWorkloadRefParts(ref) != nil {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	rec, ok := b.bindings[CanonicalWorkloadKey(ref)]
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
	cm, err := BuildNamespacePolicyConfigMap(b.cfg.SubstrateNamespace, nextDoc, forbidden,
		b.cfg.GatewayNamespace, b.cfg.ControllerNamespace)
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

func isTypedNil(v any) bool {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return rv.IsNil()
	}
	return false
}
