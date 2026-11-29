package network

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Backend implements backend.NetworkPolicyBackend for production Kubernetes
// using Agent Substrate v1.0.1 ateapi/v1 EgressPolicy + mandatory C-06
// CNI-enforced networking.k8s.io/v1 NetworkPolicies.
type Backend struct {
	cfg          Config
	egressClient EgressPolicyClient
	cniApplier   NetworkPolicyApplier
	now          func() time.Time
	wait         func(ctx context.Context, d time.Duration) error

	// liveClients is true when any supplied EgressClient/CNIApplier is not an
	// in-memory test fake. Unsafe* test options are rejected and the credential
	// merge is never skipped in that case.
	liveClients bool

	// refLocks serializes ApplyPolicy and RevokeCredentials per workload so a
	// revocation cannot interleave with a write that merged the old contribution.
	refLocksMu sync.Mutex
	refLocks   map[string]*refLock

	mu      sync.RWMutex
	tracked map[string]trackedPolicyState
	lastCNI *bootstrap.CNIProbeResult
}

type refLock struct {
	mu   sync.Mutex
	refs int
}

func (b *Backend) lockRef(key string) func() {
	b.refLocksMu.Lock()
	l, ok := b.refLocks[key]
	if !ok {
		l = &refLock{}
		b.refLocks[key] = l
	}
	l.refs++
	b.refLocksMu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		b.refLocksMu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(b.refLocks, key)
		}
		b.refLocksMu.Unlock()
	}
}

// inMemoryNetworkClient marks the in-package test fakes. Anything else is live.
type inMemoryNetworkClient interface{ inMemoryNetworkClient() }

func (*FakeEgressPolicyClient) inMemoryNetworkClient()     {}
func (*MemoryNetworkPolicyApplier) inMemoryNetworkClient() {}

func isLiveNetworkClient(v any) bool {
	if v == nil || isNilInterface(v) {
		return false
	}
	_, mem := v.(inMemoryNetworkClient)
	return !mem
}

type trackedPolicyState struct {
	ref             backend.WorkloadRef
	atespace        string
	policyName      string
	workerNamespace string
	workloadNS      string
	substrateNS     string
	workerNPName    string
	atenetNPName    string
	defaultDenyName string
	revision        int64
	generation      int64
	digest          string
	allowedCount    int
	convergesAt     time.Time
	warnings        []string
	compiled        CompiledPolicy
	bundle          *CNIManifestBundle
}

var _ backend.NetworkPolicyBackend = (*Backend)(nil)

// New constructs a validated production Kubernetes NetworkPolicyBackend.
// Note: CNIEnforced is NEVER assumed; callers must supply Config.CNIProbe or
// Config.ClusterProbe proving live CNI NetworkPolicy enforcement, or ApplyPolicy
// and VerifyEnforcement will fail closed.
func New(cfg Config) (*Backend, error) {
	norm := cfg
	if strings.TrimSpace(norm.SubstrateNamespace) == "" {
		norm.SubstrateNamespace = SubstrateNamespace
	}
	if strings.TrimSpace(norm.WorkerNamespacePrefix) == "" {
		norm.WorkerNamespacePrefix = DefaultWorkerNamespacePrefix
	}
	if strings.TrimSpace(norm.ModelGatewayNamespace) == "" {
		norm.ModelGatewayNamespace = DefaultModelGatewayNamespace
	}
	if norm.ModelGatewayPort <= 0 {
		norm.ModelGatewayPort = DefaultModelGatewayPort
	}
	if norm.PolicyCacheTTL <= 0 {
		norm.PolicyCacheTTL = DefaultPolicyCacheTTL
	}
	if norm.DefaultPropagationTimeout == 0 {
		norm.DefaultPropagationTimeout = norm.PolicyCacheTTL
	}
	if err := validateCNIConfig(norm); err != nil {
		return nil, err
	}

	nowFn := norm.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	waitFn := norm.Wait
	if waitFn == nil {
		waitFn = defaultWait
	}

	// Either both clients are live, or (explicit test-only opt-in) both are nil and
	// become in-memory fakes. A single nil client is never silently replaced.
	// Typed-nil interface values (e.g. (*ClientSetNetworkPolicyApplier)(nil)) are
	// rejected outright: they would pass a plain != nil check and panic on use.
	for name, v := range map[string]any{"EgressClient": norm.EgressClient, "CNIApplier": norm.CNIApplier, "CNIProbe": norm.CNIProbe, "ClusterProbe": norm.ClusterProbe} {
		if v != nil && isNilInterface(v) {
			return nil, backend.NewError(
				intent.TargetKubernetes,
				backend.ComponentNetworkPolicy,
				backend.ErrorCodeBackendUnavailable,
				fmt.Sprintf("network backend %s is a typed nil pointer", name),
				"pass an initialized client or leave the field unset",
				backend.ErrBackendUnavailable,
			)
		}
	}
	bothLive := norm.EgressClient != nil && norm.CNIApplier != nil
	bothNil := norm.EgressClient == nil && norm.CNIApplier == nil
	if !bothLive && !(bothNil && norm.UnsafeAllowInMemoryClients) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"network backend requires a live EgressClient and CNIApplier (in-memory clients never reach the cluster; refusing to report unverifiable enforcement)",
			"supply live EgressPolicyClient and NetworkPolicyApplier implementations (set UnsafeAllowInMemoryClients only in tests)",
			nil,
		)
	}

	live := isLiveNetworkClient(norm.EgressClient) || isLiveNetworkClient(norm.CNIApplier)
	if live && (norm.UnsafeAllowInMemoryClients || norm.UnsafeSkipCredentialContributions || norm.UnsafeSkipDNSLookupFamilyProbe) {
		return nil, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"network backend Unsafe* test options are forbidden with live EgressClient/CNIApplier",
			"remove UnsafeAllowInMemoryClients, UnsafeSkipCredentialContributions and UnsafeSkipDNSLookupFamilyProbe",
			backend.ErrPolicyViolation,
		)
	}

	egressClient := norm.EgressClient
	if egressClient == nil {
		egressClient = NewFakeEgressPolicyClient(FakeEgressPolicyClientOptions{
			Now:      nowFn,
			CacheTTL: norm.PolicyCacheTTL,
		})
	}
	cniApplier := norm.CNIApplier
	if cniApplier == nil {
		cniApplier = NewMemoryNetworkPolicyApplier()
	}

	b := &Backend{
		cfg:          norm,
		egressClient: egressClient,
		cniApplier:   cniApplier,
		now:          nowFn,
		wait:         waitFn,
		liveClients:  live,
		refLocks:     make(map[string]*refLock),
		tracked:      make(map[string]trackedPolicyState),
	}
	if norm.CredentialContributions != nil {
		if err := norm.CredentialContributions.SetRevoker(b.RevokeCredentials); err != nil {
			return nil, err
		}
	}
	return b, nil
}

// ProbeCNIEnforcement executes the live CNI NetworkPolicy negative probe (C-06 / NT-01).
// Never assumes CNI enforcement from API presence or a nil probe.
func (b *Backend) ProbeCNIEnforcement(ctx context.Context) (bootstrap.CNIProbeResult, error) {
	if err := ctx.Err(); err != nil {
		return bootstrap.CNIProbeResult{}, wrapTransient("probe CNI enforcement", err)
	}

	var (
		res bootstrap.CNIProbeResult
		err error
	)
	switch {
	case b.cfg.CNIProbe != nil:
		res, err = b.cfg.CNIProbe.ProbeDefaultDenyEgress(ctx)
	case b.cfg.ClusterProbe != nil:
		res, err = b.cfg.ClusterProbe.CheckCNIEnforcement(ctx)
	default:
		b.setLastCNI(bootstrap.CNIProbeResult{})
		return bootstrap.CNIProbeResult{}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"CNI NetworkPolicy enforcement cannot be verified: no live CNI probe is configured (CNIEnforced is never assumed, C-06 / NT-01)",
			"configure a live CNIEnforcerProbe or ClusterProbe that executes an active negative default-deny egress test",
			nil,
		)
	}

	if err != nil {
		b.setLastCNI(bootstrap.CNIProbeResult{})
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("live CNI NetworkPolicy enforcement probe failed: %v", err),
			"ensure a CNI actively enforces networking.k8s.io/v1 NetworkPolicies (GKE Dataplane V2, Cilium, Calico, or kindnetd nftables-sync)",
			err,
		)
	}

	b.setLastCNI(res)
	if !cniProbeVerified(res) {
		var reasons []string
		if !res.NetworkPolicyAPIPresent {
			reasons = append(reasons, "networking.k8s.io/v1 API absent")
		}
		if !res.ActiveProbeExecuted {
			reasons = append(reasons, "active negative probe not executed (API presence alone is insufficient)")
		} else if !res.DefaultDenyBlockedEgress {
			reasons = append(reasons, "active negative probe observed egress leak under default-deny NetworkPolicy")
		}
		if res.Details != "" {
			reasons = append(reasons, res.Details)
		}
		return res, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("CNI NetworkPolicy enforcement failed closed (C-06 / NT-01): %s", strings.Join(reasons, "; ")),
			"deploy or enable an enforcing CNI and pass the active negative default-deny egress probe",
			nil,
		)
	}

	return res, nil
}

// NetworkCapabilities returns the live backend.NetworkCapabilities matrix for
// Agent Substrate + CNI. CNIEnforced is populated strictly from ProbeCNIEnforcement
// and never hardcoded or assumed.
func (b *Backend) NetworkCapabilities(ctx context.Context) (backend.NetworkCapabilities, error) {
	cniRes, err := b.ProbeCNIEnforcement(ctx)
	cniVerified := err == nil && cniProbeVerified(cniRes)

	caps := backend.NetworkCapabilities{
		DefaultDeny:           true,
		ExactFQDN:             true,
		SingleLabelWildcard:   true,
		MultiLabelWildcard:    false,
		ExplicitDeny:          false,
		HTTPConstraints:       false,
		CIDRs:                 false,
		Protocols:             []string{ProtocolHTTPS, ProtocolHTTP, ProtocolTLS},
		WebSocketOnHTTP:       false,
		InnerHostVerification: true,
		CNIEnforced:           cniVerified,
	}
	return caps, err
}

// ApplyPolicy compiles desired into an ateapi/v1 EgressPolicy and mandatory C-06
// CNI NetworkPolicies, verifies live CNI enforcement and DNS lookup family
// compatibility fail-closed, deterministically prunes any revoked rules (C-09),
// and waits up to PropagationTimeout for the 10s atenet-egress policy cache TTL
// before reporting Converged=true.
func (b *Backend) ApplyPolicy(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.PolicyStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.PolicyStatus{}, wrapTransient("apply network policy", err)
	}

	// 1. Compile and statically validate ateapi/v1 EgressPolicy (C-01, C-02, ADR-013, NT-12).
	compiled, err := CompileEgressPolicy(desired, b.cfg, opts)
	if err != nil {
		return backend.PolicyStatus{}, err
	}
	ref := compiled.Ref
	unlockRef := b.lockRef(canonicalRefKey(ref))
	defer unlockRef()

	// 1b. Single-writer merge of the credential backend's contribution (W4-P10).
	if err := b.mergeContribution(compiled, desired.Generation); err != nil {
		return backend.PolicyStatus{Ref: ref, ObservedGeneration: desired.Generation, Message: err.Error()}, err
	}

	// 2. Verify live CNI NetworkPolicy enforcement fail-closed (C-06 / NT-01).
	if _, err := b.ProbeCNIEnforcement(ctx); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			ObservedGeneration:  desired.Generation,
			Message:             err.Error(),
		}, err
	}

	// 3. Verify atenet-egress dns_lookup_family compatibility when ClusterProbe is attached (ADR-008 / W0-P11).
	if err := b.verifyDNSLookupFamily(ctx); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			ObservedGeneration:  desired.Generation,
			Message:             err.Error(),
		}, err
	}

	// 4. Build and statically audit all C-06 CNI NetworkPolicies (NT-02 / NT-04).
	bundle, err := BuildCNIBundle(desired, compiled, b.cfg, opts)
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			ObservedGeneration:  desired.Generation,
			Message:             err.Error(),
		}, err
	}

	if opts.DryRun {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            true,
			DefaultDenyVerified: true,
			AllowedRuleCount:    compiled.UserRuleCount,
			DeniedRuleCount:     0,
			Converged:           true,
			ObservedGeneration:  desired.Generation,
			Message:             fmt.Sprintf("dry-run: validated %d EgressPolicy rule(s) and 3 C-06 CNI NetworkPolicies (dns_lookup_family=%s)", compiled.UserRuleCount, compiled.DNSLookupFamily),
			Warnings:            slices.Clone(compiled.Warnings),
		}, nil
	}

	// 5. Apply CNI NetworkPolicies FIRST (defense-in-depth before permitting any EgressPolicy rules).
	for _, np := range bundle.AllPolicies() {
		if err := b.cniApplier.Apply(ctx, np); err != nil {
			return backend.PolicyStatus{
				Ref:                 ref,
				Enforced:            false,
				DefaultDenyVerified: false,
				Converged:           false,
				ObservedGeneration:  desired.Generation,
				Message:             err.Error(),
			}, err
		}
	}

	// 6. Replace the workload's ateapi/v1 EgressPolicy atomically, deterministically
	// pruning any previously allowed rules omitted from desired (C-09).
	stored, err := b.egressClient.PutEgressPolicy(ctx, StoredEgressPolicy{
		Atespace:   compiled.Atespace,
		Name:       compiled.PolicyName,
		Policy:     compiled.EgressPolicy.Clone(),
		Generation: desired.Generation,
		Digest:     compiled.Digest,
		Labels:     buildNetworkLabels(compiled, opts.OwnershipLabels),
		Annotations: map[string]string{
			AnnotationPolicyDigest:    compiled.Digest,
			AnnotationDNSLookupFamily: compiled.DNSLookupFamily,
		},
	})
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			ObservedGeneration:  desired.Generation,
			Message:             err.Error(),
		}, err
	}

	// Ensure ConvergesAt respects PolicyCacheTTL even if a custom EgressPolicyClient omits it.
	convergesAt := stored.ConvergesAt
	if convergesAt.IsZero() {
		convergesAt = b.now().UTC().Add(b.cfg.PolicyCacheTTL)
	}

	// 7. Account for atenet-egress 10s policy cache TTL (C-09).
	// Report Converged=true ONLY after PropagationTimeout allows the TTL to elapse
	// and the EgressPolicyClient confirms convergence.
	converged, waitWarnings, err := b.waitForConvergence(ctx, stored.Atespace, stored.Name, stored.Revision, convergesAt, opts.PropagationTimeout)
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            true,
			DefaultDenyVerified: true,
			AllowedRuleCount:    compiled.UserRuleCount,
			Converged:           false,
			ObservedGeneration:  desired.Generation,
			Message:             err.Error(),
		}, err
	}

	warnings := slices.Clone(compiled.Warnings)
	warnings = append(warnings, waitWarnings...)

	workloadNS := strings.TrimSpace(desired.Namespace)
	if workloadNS == "" {
		workloadNS = "default"
	}

	b.mu.Lock()
	b.tracked[canonicalRefKey(ref)] = trackedPolicyState{
		ref:             ref,
		atespace:        compiled.Atespace,
		policyName:      compiled.PolicyName,
		workerNamespace: compiled.WorkerNamespace,
		workloadNS:      workloadNS,
		substrateNS:     b.cfg.SubstrateNamespace,
		workerNPName:    bundle.WorkerPoolEgress.Name,
		atenetNPName:    bundle.AtenetEgress.Name,
		defaultDenyName: bundle.NonSubstrateDefaultDeny.Name,
		revision:        stored.Revision,
		generation:      desired.Generation,
		digest:          compiled.Digest,
		allowedCount:    compiled.UserRuleCount,
		convergesAt:     convergesAt,
		warnings:        slices.Clone(compiled.Warnings),
		compiled:        compiled.Clone(),
		bundle:          bundle.Clone(),
	}
	b.mu.Unlock()

	msg := fmt.Sprintf("default-deny egress enforced (%d allow rule(s), CNI NetworkPolicies verified, dns_lookup_family=%s)", compiled.UserRuleCount, compiled.DNSLookupFamily)
	if !converged {
		msg = fmt.Sprintf("default-deny egress applied (%d allow rule(s)) awaiting %s policy cache TTL convergence", compiled.UserRuleCount, b.cfg.PolicyCacheTTL)
	}

	return backend.PolicyStatus{
		Ref:                 ref,
		Enforced:            true,
		DefaultDenyVerified: true,
		AllowedRuleCount:    compiled.UserRuleCount,
		DeniedRuleCount:     0,
		Converged:           converged,
		ObservedGeneration:  desired.Generation,
		Message:             msg,
		Warnings:            warnings,
	}, nil
}

// DeletePolicy removes the workload's ateapi/v1 EgressPolicy and C-06 CNI
// NetworkPolicies cleanly and idempotently (succeeds if already absent).
func (b *Backend) DeletePolicy(ctx context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	if err := ctx.Err(); err != nil {
		return wrapTransient("delete network policy", err)
	}
	if err := ValidateRefIdentity(ref); err != nil {
		return err
	}

	rawNS := strings.TrimSpace(ref.Namespace)
	if rawNS == "" {
		rawNS = "default"
	}

	atespace := AtespaceNameForRef(ref)
	policyName := EgressPolicyNameForRef(ref)
	workerNS := WorkerNamespaceForTenant(b.cfg.WorkerNamespacePrefix, rawNS)
	substrateNS := b.cfg.SubstrateNamespace
	workerNPName := WorkerPoolNetworkPolicyName(ref)
	atenetNPName := AtenetEgressNetworkPolicyName(ref)
	defaultDenyName := NonSubstrateDefaultDenyPolicyName(ref)

	b.mu.RLock()
	if tr, ok := b.tracked[canonicalRefKey(ref)]; ok {
		atespace = tr.atespace
		policyName = tr.policyName
		workerNS = tr.workerNamespace
		rawNS = tr.workloadNS
		substrateNS = tr.substrateNS
		workerNPName = tr.workerNPName
		atenetNPName = tr.atenetNPName
		defaultDenyName = tr.defaultDenyName
	}
	b.mu.RUnlock()

	var firstErr error
	recordErr := func(err error) error {
		if err == nil || errors.Is(err, backend.ErrNotFound) {
			return nil
		}
		if !opts.Force {
			return err
		}
		if firstErr == nil {
			firstErr = err
		}
		return nil
	}

	if err := recordErr(b.egressClient.DeleteEgressPolicy(ctx, atespace, policyName)); err != nil {
		return err
	}
	if err := recordErr(b.cniApplier.Delete(ctx, workerNS, workerNPName)); err != nil {
		return err
	}
	if err := recordErr(b.cniApplier.Delete(ctx, substrateNS, atenetNPName)); err != nil {
		return err
	}
	if err := recordErr(b.cniApplier.Delete(ctx, rawNS, defaultDenyName)); err != nil {
		return err
	}

	if firstErr != nil {
		return firstErr
	}

	b.mu.Lock()
	delete(b.tracked, canonicalRefKey(ref))
	b.mu.Unlock()
	return nil
}

// CheckInstalledPolicy compares the deployed rules and selectors with the selected
// config. It only reads policy resources and needs no previous ApplyPolicy in
// this process. Matching configuration does not prove data-plane enforcement.
func (b *Backend) CheckInstalledPolicy(ctx context.Context, desired *intent.OpenClawIntent) error {
	compiled, err := CompileEgressPolicy(desired, b.cfg, backend.ApplyOptions{})
	if err != nil {
		return err
	}
	live, err := b.egressClient.GetEgressPolicy(ctx, compiled.Atespace, compiled.PolicyName)
	if err != nil {
		return err
	}
	if !policiesEqual(live.Policy, compiled.EgressPolicy) {
		return fmt.Errorf("%w: installed egress rules differ from the selected config", backend.ErrPolicyViolation)
	}
	bundle, err := BuildCNIBundle(desired, compiled, b.cfg, backend.ApplyOptions{})
	if err != nil {
		return err
	}
	for _, want := range bundle.AllPolicies() {
		got, err := b.cniApplier.Get(ctx, want.Namespace, want.Name)
		if err != nil {
			return err
		}
		if err := verifyNetworkPolicyMatches(want.Name, got, want); err != nil {
			return fmt.Errorf("%w: %v", backend.ErrPolicyViolation, err)
		}
	}
	return nil
}

// VerifyEnforcement verifies fail-closed that:
//  1. Live CNI NetworkPolicy enforcement is active (C-06 / NT-01).
//  2. atenet-egress dns_lookup_family is compatible with the cluster IP family.
//  3. The workload's ateapi/v1 EgressPolicy exists, passes security validation,
//     and has zero drift against the applied rule set (no resurrected revoked rules).
//  4. All three C-06 CNI NetworkPolicies exist and pass NT-02/NT-04 security audits.
//  5. Converged is reported true ONLY after the 10s policy cache TTL has elapsed
//     and been confirmed by EgressPolicyClient.
func (b *Backend) VerifyEnforcement(ctx context.Context, ref backend.WorkloadRef) (backend.PolicyStatus, error) {
	if err := ctx.Err(); err != nil {
		return backend.PolicyStatus{Ref: ref}, wrapTransient("verify network policy enforcement", err)
	}
	if err := ValidateRefIdentity(ref); err != nil {
		return backend.PolicyStatus{Ref: ref}, err
	}

	if _, err := b.ProbeCNIEnforcement(ctx); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			Message:             err.Error(),
		}, err
	}

	if err := b.verifyDNSLookupFamily(ctx); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
			Message:             err.Error(),
		}, err
	}

	b.mu.RLock()
	tr, hasTracked := b.tracked[canonicalRefKey(ref)]
	b.mu.RUnlock()

	if !hasTracked {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			Converged:           false,
		}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("network policy for %q has not been applied", ref.Key()),
			"apply network policy with ApplyPolicy before verifying enforcement",
			backend.ErrNotFound,
		)
	}

	// Verify live EgressPolicy presence, validity, and zero drift.
	livePolicy, err := b.egressClient.GetEgressPolicy(ctx, tr.atespace, tr.policyName)
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
		}, err
	}
	if err := ValidateEgressPolicy(&livePolicy.Policy); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
		}, err
	}
	if !policiesEqual(livePolicy.Policy, tr.compiled.EgressPolicy) {
		msg := fmt.Sprintf("EgressPolicy drift detected for %q (live rules differ from applied policy)", ref.Key())
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			AllowedRuleCount:    tr.allowedCount,
			Converged:           false,
			ObservedGeneration:  tr.generation,
			Message:             msg,
			Warnings:            slices.Clone(tr.warnings),
		}, backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			msg,
			"re-run ApplyPolicy to reconcile and prune drifted EgressPolicy rules",
			backend.ErrPolicyViolation,
		)
	}

	// Verify all three C-06 CNI NetworkPolicies exist and still pass security audits.
	wpNP, err := b.cniApplier.Get(ctx, tr.workerNamespace, tr.workerNPName)
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
		}, err
	}
	atenetNP, err := b.cniApplier.Get(ctx, tr.substrateNS, tr.atenetNPName)
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
		}, err
	}
	defaultDenyNP, err := b.cniApplier.Get(ctx, tr.workloadNS, tr.defaultDenyName)
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
		}, err
	}

	bundle := &CNIManifestBundle{
		WorkerPoolEgress:        wpNP,
		AtenetEgress:            atenetNP,
		NonSubstrateDefaultDeny: defaultDenyNP,
	}
	if err := ValidateCNIBundle(bundle, b.cfg); err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			AllowedRuleCount:    tr.allowedCount,
			Converged:           false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
			Warnings:            slices.Clone(tr.warnings),
		}, err
	}
	driftErr := verifyAtenetEgressPublicPortsMatch(atenetNP, tr.compiled.ExternalTCPPorts)
	if driftErr == nil {
		driftErr = verifyBundleMatches(bundle, tr.bundle)
	}
	if err := driftErr; err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            false,
			DefaultDenyVerified: false,
			AllowedRuleCount:    tr.allowedCount,
			Converged:           false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
			Warnings:            slices.Clone(tr.warnings),
		}, err
	}

	// Check 10s policy cache TTL convergence (C-09).
	clientConverged, err := b.egressClient.IsPolicyConverged(ctx, tr.atespace, tr.policyName, tr.revision)
	if err != nil {
		return backend.PolicyStatus{
			Ref:                 ref,
			Enforced:            true,
			DefaultDenyVerified: true,
			AllowedRuleCount:    tr.allowedCount,
			Converged:           false,
			ObservedGeneration:  tr.generation,
			Message:             err.Error(),
			Warnings:            slices.Clone(tr.warnings),
		}, err
	}
	ttlElapsed := !b.now().UTC().Before(tr.convergesAt)
	converged := clientConverged && ttlElapsed

	warnings := slices.Clone(tr.warnings)
	msg := fmt.Sprintf("default-deny egress and C-06 CNI NetworkPolicies verified (%d allow rule(s))", tr.allowedCount)
	if !converged {
		remaining := tr.convergesAt.Sub(b.now().UTC())
		if remaining < 0 {
			remaining = 0
		}
		warnings = append(warnings, fmt.Sprintf("policy cache TTL convergence pending (%s remaining of %s cache window)", remaining.Round(time.Millisecond), b.cfg.PolicyCacheTTL))
		msg = fmt.Sprintf("default-deny egress active (%d allow rule(s)) awaiting policy cache TTL convergence", tr.allowedCount)
	}

	return backend.PolicyStatus{
		Ref:                 ref,
		Enforced:            true,
		DefaultDenyVerified: true,
		AllowedRuleCount:    tr.allowedCount,
		DeniedRuleCount:     0,
		Converged:           converged,
		ObservedGeneration:  tr.generation,
		Message:             msg,
		Warnings:            warnings,
	}, nil
}

func (b *Backend) verifyDNSLookupFamily(ctx context.Context) error {
	if b.cfg.ClusterProbe == nil {
		if b.cfg.UnsafeSkipDNSLookupFamilyProbe {
			return nil
		}
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"atenet-egress dns_lookup_family cannot be verified: no ClusterProbe configured (ADR-008 / W0-P11)",
			"configure a ClusterProbe that reports atenet-egress dns_lookup_family and node dual-stack status",
			nil,
		)
	}
	subStatus, err := b.cfg.ClusterProbe.CheckSubstrateControlPlane(ctx)
	if err != nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to inspect atenet-egress control plane state: %v", err),
			"verify Agent Substrate control plane health in "+b.cfg.SubstrateNamespace,
			err,
		)
	}
	if !subStatus.AtenetEgressReady {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeBackendUnavailable,
			"atenet-egress is not ready; failing closed",
			"repair atenet-egress deployment in "+b.cfg.SubstrateNamespace,
			nil,
		)
	}

	nodeStatus, err := b.cfg.ClusterProbe.CheckNodeSysctl(ctx)
	if err != nil {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeBackendUnavailable,
			fmt.Sprintf("failed to verify cluster IPv4/IPv6 dual-stack capability: %v", err),
			"verify node inspection permissions",
			err,
		)
	}

	if b.cfg.DualStackIPv6Verified && !nodeStatus.DualStackIPv6Verified {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"DualStackIPv6Verified=true configured, but live cluster probe did not verify IPv6 egress",
			"set DualStackIPv6Verified=false so atenet-egress uses dns_lookup_family: V4_ONLY (ADR-008)",
			nil,
		)
	}
	// ADR-008 / W0-P11: without verified dual-stack IPv6 egress (configured AND
	// live-probed), atenet-egress MUST use exactly V4_ONLY. AUTO, V6_ONLY, ALL, blank,
	// or any other value fails closed. With verified dual-stack, only the two
	// approved values are accepted.
	observed := strings.TrimSpace(subStatus.AtenetEgressDNSLookupFamily)
	dualStack := b.cfg.DualStackIPv6Verified && nodeStatus.DualStackIPv6Verified
	if !dualStack && observed != DNSLookupFamilyV4Only {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("atenet-egress uses dns_lookup_family %q without verified dual-stack IPv6 egress; only %q is permitted (ADR-008 / W0-P11)", observed, DNSLookupFamilyV4Only),
			"configure dns_lookup_family: V4_ONLY in atenet-egress egress_dns_cache",
			nil,
		)
	}
	if dualStack && observed != DNSLookupFamilyV4Only && observed != DNSLookupFamilyDualStack {
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("atenet-egress uses unsupported dns_lookup_family %q (only %q or %q are permitted)", observed, DNSLookupFamilyV4Only, DNSLookupFamilyDualStack),
			"configure dns_lookup_family: V4_ONLY or ALL in atenet-egress egress_dns_cache",
			nil,
		)
	}
	return nil
}

// verifyBundleMatches compares every live C-06 NetworkPolicy against the bundle
// applied by ApplyPolicy. A missing applied bundle fails closed.
func verifyBundleMatches(live, want *CNIManifestBundle) error {
	if want == nil {
		return c06Err("no applied CNI NetworkPolicy bundle recorded for drift verification", "re-run ApplyPolicy")
	}
	if err := verifyNetworkPolicyMatches("WorkerPool", live.WorkerPoolEgress, want.WorkerPoolEgress); err != nil {
		return err
	}
	if err := verifyNetworkPolicyMatches("atenet-egress", live.AtenetEgress, want.AtenetEgress); err != nil {
		return err
	}
	return verifyNetworkPolicyMatches("non-Substrate default-deny", live.NonSubstrateDefaultDeny, want.NonSubstrateDefaultDeny)
}

func (b *Backend) waitForConvergence(
	ctx context.Context,
	atespace string,
	policyName string,
	revision int64,
	convergesAt time.Time,
	requestedTimeout time.Duration,
) (bool, []string, error) {
	budget := requestedTimeout
	if budget == 0 {
		budget = b.cfg.DefaultPropagationTimeout
	}

	remaining := convergesAt.Sub(b.now().UTC())
	if remaining > 0 && budget > 0 {
		waitDur := remaining
		if waitDur > budget {
			waitDur = budget
		}
		if err := b.wait(ctx, waitDur); err != nil {
			return false, nil, wrapTransient("wait for policy propagation", err)
		}
	}

	clientConverged, err := b.egressClient.IsPolicyConverged(ctx, atespace, policyName, revision)
	if err != nil {
		return false, nil, err
	}
	ttlElapsed := !b.now().UTC().Before(convergesAt)
	if clientConverged && ttlElapsed {
		return true, nil, nil
	}

	left := convergesAt.Sub(b.now().UTC())
	if left < 0 {
		left = 0
	}
	return false, []string{
		fmt.Sprintf("policy cache TTL convergence not yet complete (%s remaining of %s cache window; call VerifyEnforcement to confirm)", left.Round(time.Millisecond), b.cfg.PolicyCacheTTL),
	}, nil
}

func (b *Backend) setLastCNI(res bootstrap.CNIProbeResult) {
	b.mu.Lock()
	cp := res
	b.lastCNI = &cp
	b.mu.Unlock()
}

func cniProbeVerified(res bootstrap.CNIProbeResult) bool {
	return res.NetworkPolicyAPIPresent && res.ActiveProbeExecuted && res.DefaultDenyBlockedEgress
}

func defaultWait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// mergeContribution merges the credential backend's contribution into compiled as
// the single EgressPolicy writer. Fails closed when the intent declares mediated
// credentials and no registry is configured (outside the explicit test opt-in).
func (b *Backend) mergeContribution(compiled *CompiledPolicy, generation int64) error {
	reg := b.cfg.CredentialContributions
	if reg == nil {
		if len(policySlots(compiled.EgressPolicy)) == 0 || (!b.liveClients && (b.cfg.UnsafeAllowInMemoryClients || b.cfg.UnsafeSkipCredentialContributions)) {
			return nil
		}
		return backend.NewError(
			intent.TargetKubernetes,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeCapabilityUnsupported,
			"mediated credentials require Config.CredentialContributions (single EgressPolicy writer)",
			"share one ContributionRegistry between the credential and network backends",
			nil,
		)
	}
	var cp *CredentialContribution
	if c, ok := reg.Get(compiled.Ref); ok {
		cp = &c
	}
	return mergeCredentialContribution(compiled, cp, generation)
}

func isNilInterface(v any) bool {
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.Interface:
		return rv.IsNil()
	}
	return false
}

// RevokeCredentials removes every credential-bearing rule (any rule with
// replaceHeaders effects) from the workload's live EgressPolicy. It is the
// revoker the credential backend's UnbindCredentials blocks on, so an unbind
// returns success only once the live object no longer references credentials.
// If the narrowed policy cannot be written, the EgressPolicy is deleted (deny
// all); if that also fails, the error is returned. Tracked state is dropped so
// VerifyEnforcement reports not enforced until ApplyPolicy reconciles again.
// Revocation reaches atenet-egress after its policy cache TTL (10s, C-09).
func (b *Backend) RevokeCredentials(ctx context.Context, ref backend.WorkloadRef) error {
	if err := ValidateRefIdentity(ref); err != nil {
		return err
	}
	key := canonicalRefKey(ref)
	unlock := b.lockRef(key)
	defer unlock()

	atespace, name := AtespaceNameForRef(ref), EgressPolicyNameForRef(ref)
	live, err := b.egressClient.GetEgressPolicy(ctx, atespace, name)
	if errors.Is(err, backend.ErrNotFound) {
		return nil
	}
	if err != nil {
		// The live policy cannot be read or modelled (transport failure, policy
		// violation, unknown fields, unmodelled effects): credential rules may
		// still be live, so delete the policy (deny all).
		b.mu.Lock()
		delete(b.tracked, key)
		b.mu.Unlock()
		if delErr := b.egressClient.DeleteEgressPolicy(ctx, atespace, name); delErr != nil {
			return errors.Join(err, delErr)
		}
		return nil
	}
	var kept []EgressRule
	for _, r := range live.Policy.Rules {
		if ruleCarriesCredential(r) {
			continue
		}
		kept = append(kept, r.Clone())
	}
	if len(kept) == len(live.Policy.Rules) {
		return nil
	}
	b.mu.Lock()
	delete(b.tracked, key)
	b.mu.Unlock()
	if len(kept) > 0 {
		narrowed := live.Clone()
		narrowed.Policy = EgressPolicy{Rules: kept}
		narrowed.Digest = ""
		if _, putErr := b.egressClient.PutEgressPolicy(ctx, narrowed); putErr == nil {
			return nil
		} else if delErr := b.egressClient.DeleteEgressPolicy(ctx, atespace, name); delErr != nil {
			return errors.Join(putErr, delErr)
		}
		return nil
	}
	return b.egressClient.DeleteEgressPolicy(ctx, atespace, name)
}

func ruleCarriesCredential(r EgressRule) bool {
	has := func(e *HTTPRuleEffects) bool { return e != nil && len(e.ReplaceHeaders) > 0 }
	return (r.HTTP != nil && has(r.HTTP.Effects)) || (r.HTTPS != nil && has(r.HTTPS.Effects))
}
