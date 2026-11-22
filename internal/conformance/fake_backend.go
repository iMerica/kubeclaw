package conformance

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// FakeBackendOption configures a FakeBackend instance.
type FakeBackendOption func(*FakeBackend)

// WithFakeName overrides the human-readable backend identifier.
func WithFakeName(name string) FakeBackendOption {
	return func(b *FakeBackend) {
		if strings.TrimSpace(name) != "" {
			b.name = name
		}
	}
}

// WithFakeCapabilities overrides the declared Capabilities matrix.
func WithFakeCapabilities(caps backend.Capabilities) FakeBackendOption {
	return func(b *FakeBackend) {
		b.caps = caps.Clone()
	}
}

// WithIdleSuspendSupport toggles Scale.SupportsIdleSuspend on the FakeBackend's capabilities.
func WithIdleSuspendSupport(supported bool) FakeBackendOption {
	return func(b *FakeBackend) {
		b.caps.Scale.SupportsIdleSuspend = supported
	}
}

// WithDurabilityTier overrides the default Storage.DurabilityTier reported by FakeBackend.
func WithDurabilityTier(tier v1alpha1.DurabilityTier) FakeBackendOption {
	return func(b *FakeBackend) {
		b.caps.Storage.DurabilityTier = tier
	}
}

// WithFaults initializes fault injection hooks on FakeBackend.
func WithFaults(faults FakeFaults) FakeBackendOption {
	return func(b *FakeBackend) {
		b.faults = faults
	}
}

// FakeFaults provides thread-safe fault injection hooks across all backend methods
// so callers in Waves 2–5 can exercise fail-closed and retryable negative paths.
type FakeFaults struct {
	CapabilitiesErr       error
	PreflightErr          error
	PreflightChecks       []backend.PreflightCheck
	EnsureRuntimeErr      error
	DeleteRuntimeErr      error
	SuspendRuntimeErr     error
	ResumeRuntimeErr      error
	StatusRuntimeErr      error
	ApplyPolicyErr        error
	DeletePolicyErr       error
	VerifyEnforcementErr  error
	ValidateSourcesErr    error
	BindCredentialsErr    error
	UnbindCredentialsErr  error
	ReconcileGatewayErr   error
	DeleteGatewayErr      error
	GatewayStatusErr      error
	EnsureStorageErr      error
	DeleteStorageErr      error
	DurabilityTierErr     error
	ConfigureTelemetryErr error
	DeleteTelemetryErr    error
}

// RecordedCall captures a single operation invoked against FakeBackend in call order.
type RecordedCall struct {
	Component backend.Component
	Operation string
	Key       string
}

// FakeBackend is a complete, thread-safe in-memory implementation of backend.Backend
// and all six sub-backends (Runtime, NetworkPolicy, Credentials, ModelGateway, Storage,
// Telemetry). It enforces portable contract semantics and records state transitions
// and call history for conformance and lifecycle verification.
type FakeBackend struct {
	mu     sync.RWMutex
	target intent.RuntimeTarget
	name   string
	caps   backend.Capabilities
	faults FakeFaults

	runtimes    map[string]backend.RuntimeStatus
	policies    map[string]backend.PolicyStatus
	credentials map[string]backend.CredentialStatus
	gateways    map[string]backend.GatewayStatus
	storages    map[string]backend.StorageStatus
	telemetries map[string]backend.TelemetryStatus
	secrets     map[string]map[string]string
	history     []RecordedCall
}

var (
	_ backend.Backend              = (*FakeBackend)(nil)
	_ backend.RuntimeBackend       = (*FakeBackend)(nil)
	_ backend.NetworkPolicyBackend = (*FakeBackend)(nil)
	_ backend.CredentialBackend    = (*FakeBackend)(nil)
	_ backend.ModelGatewayBackend  = (*FakeBackend)(nil)
	_ backend.StorageBackend       = (*FakeBackend)(nil)
	_ backend.TelemetryBackend     = (*FakeBackend)(nil)
)

// NewFakeBackend constructs an initialized FakeBackend for target with portable
// baseline capabilities (plus target-appropriate durability tier and optional env
// credential support when opted in).
func NewFakeBackend(target intent.RuntimeTarget, opts ...FakeBackendOption) *FakeBackend {
	if target == "" {
		target = intent.TargetLocal
	}
	caps := backend.PortableBaselineCapabilities(target)
	// Allow opted-in expose=env in FakeBackend capabilities while keeping
	// SupportsMemorySnapshotWithEnv strictly false (C-03).
	if !slices.Contains(caps.Credentials.SupportedExposeModes, intent.CredentialExposeEnv) {
		caps.Credentials.SupportedExposeModes = append(caps.Credentials.SupportedExposeModes, intent.CredentialExposeEnv)
	}
	if target == intent.TargetLocal {
		caps.Scale.SupportsIdleSuspend = true
		caps.Storage.DurabilityTier = v1alpha1.DurabilityTierExternalStorage
		caps.Network.ExplicitDeny = true
		caps.Network.HTTPConstraints = true
		caps.Network.CIDRs = true
		caps.Network.MultiLabelWildcard = true
		caps.Network.WebSocketOnHTTP = true
	}

	b := &FakeBackend{
		target:      target,
		name:        fmt.Sprintf("fake-%s", target),
		caps:        caps,
		runtimes:    make(map[string]backend.RuntimeStatus),
		policies:    make(map[string]backend.PolicyStatus),
		credentials: make(map[string]backend.CredentialStatus),
		gateways:    make(map[string]backend.GatewayStatus),
		storages:    make(map[string]backend.StorageStatus),
		telemetries: make(map[string]backend.TelemetryStatus),
		secrets:     make(map[string]map[string]string),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(b)
		}
	}
	return b
}

// Target returns the runtime placement target handled by this FakeBackend.
func (b *FakeBackend) Target() intent.RuntimeTarget {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.target
}

// Name returns the stable identifier for this FakeBackend.
func (b *FakeBackend) Name() string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.name
}

// Capabilities returns a deep copy of the configured capability matrix.
func (b *FakeBackend) Capabilities(_ context.Context) (backend.Capabilities, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.faults.CapabilitiesErr != nil {
		return backend.Capabilities{}, b.faults.CapabilitiesErr
	}
	return b.caps.Clone(), nil
}

// SetCapabilities updates the FakeBackend's declared capabilities at runtime.
func (b *FakeBackend) SetCapabilities(caps backend.Capabilities) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.caps = caps.Clone()
}

// SetFaults updates the FakeBackend's fault injection configuration.
func (b *FakeBackend) SetFaults(faults FakeFaults) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.faults = faults
}

// SeedSecret registers a secret name/key pair in the in-memory secret store.
// When at least one secret is seeded, ValidateSources checks that all referenced
// secret names and keys exist in the store.
func (b *FakeBackend) SeedSecret(secretName, key, value string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.secrets[secretName] == nil {
		b.secrets[secretName] = make(map[string]string)
	}
	b.secrets[secretName][key] = value
}

// History returns a snapshot of all calls recorded by the FakeBackend.
func (b *FakeBackend) History() []RecordedCall {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return slices.Clone(b.history)
}

// ResetHistory clears the recorded call history.
func (b *FakeBackend) ResetHistory() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.history = nil
}

// HasStorage reports whether durable storage currently exists for ref.
func (b *FakeBackend) HasStorage(ref backend.WorkloadRef) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.storages[ref.Key()]
	return ok
}

// HasTelemetry reports whether telemetry configuration currently exists for ref.
func (b *FakeBackend) HasTelemetry(ref backend.WorkloadRef) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.telemetries[ref.Key()]
	return ok
}

// HasCredentials reports whether credential bindings currently exist for ref.
func (b *FakeBackend) HasCredentials(ref backend.WorkloadRef) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, ok := b.credentials[ref.Key()]
	return ok
}

func (b *FakeBackend) recordCallLocked(comp backend.Component, op, key string) {
	b.history = append(b.history, RecordedCall{
		Component: comp,
		Operation: op,
		Key:       key,
	})
}

func (b *FakeBackend) Runtime() backend.RuntimeBackend             { return b }
func (b *FakeBackend) NetworkPolicy() backend.NetworkPolicyBackend { return b }
func (b *FakeBackend) Credentials() backend.CredentialBackend      { return b }
func (b *FakeBackend) ModelGateway() backend.ModelGatewayBackend   { return b }
func (b *FakeBackend) Storage() backend.StorageBackend             { return b }
func (b *FakeBackend) Telemetry() backend.TelemetryBackend         { return b }

// Preflight verifies required host or cluster prerequisites fail-closed.
func (b *FakeBackend) Preflight(_ context.Context) (backend.PreflightResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.recordCallLocked(backend.ComponentPreflight, "Preflight", "")
	if b.faults.PreflightErr != nil {
		return backend.PreflightResult{}, b.faults.PreflightErr
	}

	checks := slices.Clone(b.faults.PreflightChecks)
	if len(checks) == 0 {
		checks = []backend.PreflightCheck{
			{
				Name:     "sandbox-isolation",
				Passed:   b.caps.Isolation.VerifiedSandboxRuntime,
				Required: true,
				Message:  "sandbox runtime isolation verified",
			},
			{
				Name:     "default-deny-egress",
				Passed:   b.caps.Network.DefaultDeny,
				Required: true,
				Message:  "default-deny outbound network policy verified",
			},
		}
		if b.target == intent.TargetKubernetes {
			checks = append(checks, backend.PreflightCheck{
				Name:        "cni-network-policy-enforcement",
				Passed:      b.caps.Network.CNIEnforced,
				Required:    true,
				Message:     "CNI network policy enforcement active",
				Remediation: "install a network-policy-enforcing CNI plugin",
			})
		}
	}

	res := backend.PreflightResult{
		Target:  b.target,
		Ready:   true,
		Checks:  checks,
		Checked: time.Now().UTC(),
	}
	if len(res.FailedRequired()) > 0 {
		res.Ready = false
	}
	return res, nil
}

// Ensure creates or reconciles the isolated OpenClaw runtime in memory.
func (b *FakeBackend) Ensure(_ context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.RuntimeStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.EnsureRuntimeErr != nil {
		return backend.RuntimeStatus{}, b.faults.EnsureRuntimeErr
	}
	if desired == nil {
		return backend.RuntimeStatus{}, backend.NewError(
			b.target,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return backend.RuntimeStatus{}, err
	}
	if !b.caps.Isolation.VerifiedSandboxRuntime {
		return backend.RuntimeStatus{}, backend.NewError(
			b.target,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			"verified sandbox runtime is unavailable; unsandboxed fallback is forbidden",
			"enable a verified sandbox runtime before deploying",
			backend.ErrCapabilityUnsupported,
		)
	}
	if !b.caps.SupportsIsolationLevel(desired.Isolation.Level) {
		return backend.RuntimeStatus{}, backend.NewError(
			b.target,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("isolation level %q is not supported by backend %q", desired.Isolation.Level, b.name),
			"select a supported isolation level",
			backend.ErrCapabilityUnsupported,
		)
	}

	b.recordCallLocked(backend.ComponentRuntime, "Ensure", ref.Key())

	endpoint := fmt.Sprintf("http://%s.openclaw.local:18789", ref.Name)
	if b.target == intent.TargetKubernetes {
		ns := ref.Namespace
		if ns == "" {
			ns = "default"
		}
		endpoint = fmt.Sprintf("http://%s.%s.svc.cluster.local:18789", ref.Name, ns)
	}

	st := backend.RuntimeStatus{
		Ref:                ref,
		State:              backend.WorkloadStateRunning,
		Ready:              true,
		SandboxVerified:    true,
		Endpoint:           endpoint,
		ActiveSessions:     0,
		BrowserReady:       desired.Tools.Browser,
		ObservedGeneration: desired.Generation,
		Message:            "OpenClaw runtime is running inside verified sandbox.",
	}
	if !opts.DryRun {
		b.runtimes[ref.Key()] = st
	}
	return st, nil
}

// Delete removes the managed workload runtime cleanly and idempotently.
func (b *FakeBackend) Delete(_ context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.DeleteRuntimeErr != nil {
		return b.faults.DeleteRuntimeErr
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	b.recordCallLocked(backend.ComponentRuntime, "Delete", ref.Key())
	delete(b.runtimes, ref.Key())
	return nil
}

// Suspend pauses an active workload if supported; returns ErrCapabilityUnsupported otherwise.
func (b *FakeBackend) Suspend(_ context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.SuspendRuntimeErr != nil {
		return backend.RuntimeStatus{}, b.faults.SuspendRuntimeErr
	}
	if err := ref.Validate(); err != nil {
		return backend.RuntimeStatus{}, err
	}
	b.recordCallLocked(backend.ComponentRuntime, "Suspend", ref.Key())

	if !b.caps.Scale.SupportsIdleSuspend {
		return backend.RuntimeStatus{}, backend.NewError(
			b.target,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			"idle suspend is not supported by this backend",
			"disable idleSuspend or use a backend that supports suspension",
			backend.ErrCapabilityUnsupported,
		)
	}

	st, ok := b.runtimes[ref.Key()]
	if !ok {
		return backend.RuntimeStatus{
				Ref:   ref,
				State: backend.WorkloadStateNotFound,
			}, backend.NewError(
				b.target,
				backend.ComponentRuntime,
				backend.ErrorCodeNotFound,
				fmt.Sprintf("workload %q not found", ref.Key()),
				"ensure the workload before suspending",
				backend.ErrNotFound,
			)
	}

	st.State = backend.WorkloadStateSuspended
	st.Ready = false
	st.Message = "OpenClaw runtime is suspended."
	b.runtimes[ref.Key()] = st
	return st, nil
}

// Resume reactivates a suspended workload if supported; returns ErrCapabilityUnsupported otherwise.
func (b *FakeBackend) Resume(_ context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.ResumeRuntimeErr != nil {
		return backend.RuntimeStatus{}, b.faults.ResumeRuntimeErr
	}
	if err := ref.Validate(); err != nil {
		return backend.RuntimeStatus{}, err
	}
	b.recordCallLocked(backend.ComponentRuntime, "Resume", ref.Key())

	if !b.caps.Scale.SupportsIdleSuspend {
		return backend.RuntimeStatus{}, backend.NewError(
			b.target,
			backend.ComponentRuntime,
			backend.ErrorCodeCapabilityUnsupported,
			"resume is not supported by this backend",
			"disable idleSuspend or use a backend that supports suspension",
			backend.ErrCapabilityUnsupported,
		)
	}

	st, ok := b.runtimes[ref.Key()]
	if !ok {
		return backend.RuntimeStatus{
				Ref:   ref,
				State: backend.WorkloadStateNotFound,
			}, backend.NewError(
				b.target,
				backend.ComponentRuntime,
				backend.ErrorCodeNotFound,
				fmt.Sprintf("workload %q not found", ref.Key()),
				"ensure the workload before resuming",
				backend.ErrNotFound,
			)
	}

	st.State = backend.WorkloadStateRunning
	st.Ready = true
	st.Message = "OpenClaw runtime resumed and running."
	b.runtimes[ref.Key()] = st
	return st, nil
}

// Status inspects current runtime lifecycle state and health.
func (b *FakeBackend) Status(_ context.Context, ref backend.WorkloadRef) (backend.RuntimeStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.StatusRuntimeErr != nil {
		return backend.RuntimeStatus{}, b.faults.StatusRuntimeErr
	}
	if err := ref.Validate(); err != nil {
		return backend.RuntimeStatus{}, err
	}
	b.recordCallLocked(backend.ComponentRuntime, "Status", ref.Key())

	st, ok := b.runtimes[ref.Key()]
	if !ok {
		return backend.RuntimeStatus{
				Ref:   ref,
				State: backend.WorkloadStateNotFound,
				Ready: false,
			}, backend.NewError(
				b.target,
				backend.ComponentRuntime,
				backend.ErrorCodeNotFound,
				fmt.Sprintf("workload %q not found", ref.Key()),
				"reconcile the workload with Ensure first",
				backend.ErrNotFound,
			)
	}
	return st, nil
}

// ApplyPolicy compiles and enforces outbound network rules for the workload.
func (b *FakeBackend) ApplyPolicy(_ context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.PolicyStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.ApplyPolicyErr != nil {
		return backend.PolicyStatus{}, b.faults.ApplyPolicyErr
	}
	if desired == nil {
		return backend.PolicyStatus{}, backend.NewError(
			b.target,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return backend.PolicyStatus{}, err
	}
	if strings.ToLower(strings.TrimSpace(desired.Network.Default)) != "deny" {
		return backend.PolicyStatus{}, backend.NewError(
			b.target,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("network.default must be \"deny\", got %q", desired.Network.Default),
			"set spec.network.default to 'deny'",
			backend.ErrPolicyViolation,
		)
	}

	b.recordCallLocked(backend.ComponentNetworkPolicy, "ApplyPolicy", ref.Key())

	deniedCount := 0
	if desired.Network.Extensions != nil {
		deniedCount = len(desired.Network.Extensions.Deny)
	}

	st := backend.PolicyStatus{
		Ref:                 ref,
		Enforced:            true,
		DefaultDenyVerified: true,
		AllowedRuleCount:    len(desired.Network.Allow),
		DeniedRuleCount:     deniedCount,
		Converged:           true,
		ObservedGeneration:  desired.Generation,
		Message:             "Default-deny outbound network policy enforced and converged.",
	}
	if !opts.DryRun {
		b.policies[ref.Key()] = st
	}
	return st, nil
}

// DeletePolicy removes workload-scoped outbound network policy rules idempotently.
func (b *FakeBackend) DeletePolicy(_ context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.DeletePolicyErr != nil {
		return b.faults.DeletePolicyErr
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	b.recordCallLocked(backend.ComponentNetworkPolicy, "DeletePolicy", ref.Key())
	delete(b.policies, ref.Key())
	return nil
}

// VerifyEnforcement checks whether default-deny policy enforcement is active and converged.
func (b *FakeBackend) VerifyEnforcement(_ context.Context, ref backend.WorkloadRef) (backend.PolicyStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.VerifyEnforcementErr != nil {
		return backend.PolicyStatus{}, b.faults.VerifyEnforcementErr
	}
	if err := ref.Validate(); err != nil {
		return backend.PolicyStatus{}, err
	}
	b.recordCallLocked(backend.ComponentNetworkPolicy, "VerifyEnforcement", ref.Key())

	st, ok := b.policies[ref.Key()]
	if !ok {
		return backend.PolicyStatus{Ref: ref}, backend.NewError(
			b.target,
			backend.ComponentNetworkPolicy,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("network policy for %q not found", ref.Key()),
			"apply network policy with ApplyPolicy first",
			backend.ErrNotFound,
		)
	}
	return st, nil
}

// ValidateSources verifies that all referenced secret sources exist and are permitted.
func (b *FakeBackend) ValidateSources(_ context.Context, desired *intent.OpenClawIntent) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.ValidateSourcesErr != nil {
		return b.faults.ValidateSourcesErr
	}
	if desired == nil {
		return backend.NewError(
			b.target,
			backend.ComponentCredentials,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return err
	}
	b.recordCallLocked(backend.ComponentCredentials, "ValidateSources", ref.Key())

	for _, cred := range desired.Credentials {
		if strings.TrimSpace(cred.SecretName) == "" || strings.TrimSpace(cred.SecretKey) == "" {
			return backend.NewError(
				b.target,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("credential %q must reference non-empty secretName and secretKey", cred.Name),
				"provide secretRef.name and secretRef.key",
				intent.ErrValidation,
			)
		}
		if cred.Expose == intent.CredentialExposeEnv && !cred.UnsafeAllowEnv {
			return backend.NewError(
				b.target,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("credential %q uses expose=env without unsafeAllowEnv=true", cred.Name),
				"set unsafeAllowEnv=true or switch to expose=mediated",
				backend.ErrPolicyViolation,
			)
		}
		if cred.Expose == intent.CredentialExposeEnv && desired.Isolation.Level == intent.IsolationStrict {
			return backend.NewError(
				b.target,
				backend.ComponentCredentials,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("credential %q cannot use expose=env under strict isolation", cred.Name),
				"use expose=mediated or expose=gateway under strict isolation",
				backend.ErrPolicyViolation,
			)
		}
		if len(b.secrets) > 0 {
			keys, ok := b.secrets[cred.SecretName]
			if !ok {
				return backend.NewError(
					b.target,
					backend.ComponentCredentials,
					backend.ErrorCodeNotFound,
					fmt.Sprintf("referenced secret %q for credential %q not found", cred.SecretName, cred.Name),
					fmt.Sprintf("create secret %q before deploying", cred.SecretName),
					backend.ErrNotFound,
				)
			}
			if _, ok := keys[cred.SecretKey]; !ok {
				return backend.NewError(
					b.target,
					backend.ComponentCredentials,
					backend.ErrorCodeNotFound,
					fmt.Sprintf("referenced key %q in secret %q for credential %q not found", cred.SecretKey, cred.SecretName, cred.Name),
					fmt.Sprintf("populate key %q in secret %q", cred.SecretKey, cred.SecretName),
					backend.ErrNotFound,
				)
			}
		}
	}
	return nil
}

// BindCredentials reconciles mediated, gateway, or opted-in environment credential bindings.
func (b *FakeBackend) BindCredentials(ctx context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.CredentialStatus, error) {
	if err := b.ValidateSources(ctx, desired); err != nil {
		return backend.CredentialStatus{}, err
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.BindCredentialsErr != nil {
		return backend.CredentialStatus{}, b.faults.BindCredentialsErr
	}
	ref := backend.WorkloadRefFromIntent(desired)
	b.recordCallLocked(backend.ComponentCredentials, "BindCredentials", ref.Key())

	gatewayCount := 0
	unsafeEnv := false
	var warnings []string
	for _, cred := range desired.Credentials {
		if cred.Expose == intent.CredentialExposeGateway {
			gatewayCount++
		}
		if cred.Expose == intent.CredentialExposeEnv {
			unsafeEnv = true
			warnings = append(warnings, fmt.Sprintf("credential %q uses unsafe expose=env", cred.Name))
		}
	}

	st := backend.CredentialStatus{
		Ref:                ref,
		Mediated:           !unsafeEnv,
		UnsafeEnvActive:    unsafeEnv,
		BoundCount:         len(desired.Credentials),
		GatewayBoundCount:  gatewayCount,
		ValidatedSources:   true,
		ObservedGeneration: desired.Generation,
		Message:            "All declared credentials bound and mediated.",
		Warnings:           warnings,
	}
	if unsafeEnv {
		st.Message = "Credentials bound with unsafe environment exposure active."
	}
	if !opts.DryRun {
		b.credentials[ref.Key()] = st
	}
	return st, nil
}

// UnbindCredentials removes workload-scoped credential bindings idempotently.
func (b *FakeBackend) UnbindCredentials(_ context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.UnbindCredentialsErr != nil {
		return b.faults.UnbindCredentialsErr
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	b.recordCallLocked(backend.ComponentCredentials, "UnbindCredentials", ref.Key())
	delete(b.credentials, ref.Key())
	return nil
}

// ReconcileGateway configures model gateway governance for the workload.
func (b *FakeBackend) ReconcileGateway(_ context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.GatewayStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.ReconcileGatewayErr != nil {
		return backend.GatewayStatus{}, b.faults.ReconcileGatewayErr
	}
	if desired == nil {
		return backend.GatewayStatus{}, backend.NewError(
			b.target,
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
	if !b.caps.SupportsModelProvider(desired.Model.Provider) {
		return backend.GatewayStatus{}, backend.NewError(
			b.target,
			backend.ComponentModelGateway,
			backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("model provider %q is not supported by backend %q", desired.Model.Provider, b.name),
			"select a supported model provider",
			backend.ErrCapabilityUnsupported,
		)
	}

	b.recordCallLocked(backend.ComponentModelGateway, "ReconcileGateway", ref.Key())

	allowed := slices.Clone(desired.Model.AllowedModels)
	if len(allowed) == 0 && desired.Model.Model != "" {
		allowed = []string{desired.Model.Model}
	}

	endpoint := fmt.Sprintf("http://%s-model-gateway.local:4000", ref.Name)
	if b.target == intent.TargetKubernetes {
		ns := ref.Namespace
		if ns == "" {
			ns = "default"
		}
		endpoint = fmt.Sprintf("http://%s-litellm.%s.svc.cluster.local:4000", ref.Name, ns)
	}

	st := backend.GatewayStatus{
		Ref:                 ref,
		Ready:               true,
		Endpoint:            endpoint,
		StrictAuthVerified:  b.caps.ModelGateway.SupportsStrictAPIKeyAuth,
		DirectEgressBlocked: !desired.Model.Gateway.UnsafeAllowDirectEgress && b.caps.ModelGateway.BlocksDirectProviderEgress,
		Provider:            desired.Model.Provider,
		AllowedModels:       allowed,
		ObservedGeneration:  desired.Generation,
		Message:             "Model gateway reconciled with fail-closed API key authentication.",
	}
	if !opts.DryRun {
		b.gateways[ref.Key()] = st
	}
	return st, nil
}

// DeleteGateway removes workload-scoped model gateway configuration idempotently.
func (b *FakeBackend) DeleteGateway(_ context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.DeleteGatewayErr != nil {
		return b.faults.DeleteGatewayErr
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	b.recordCallLocked(backend.ComponentModelGateway, "DeleteGateway", ref.Key())
	delete(b.gateways, ref.Key())
	return nil
}

// GatewayStatus inspects gateway endpoint reachability and fail-closed auth health.
func (b *FakeBackend) GatewayStatus(_ context.Context, ref backend.WorkloadRef) (backend.GatewayStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.GatewayStatusErr != nil {
		return backend.GatewayStatus{}, b.faults.GatewayStatusErr
	}
	if err := ref.Validate(); err != nil {
		return backend.GatewayStatus{}, err
	}
	b.recordCallLocked(backend.ComponentModelGateway, "GatewayStatus", ref.Key())

	st, ok := b.gateways[ref.Key()]
	if !ok {
		return backend.GatewayStatus{Ref: ref}, backend.NewError(
			b.target,
			backend.ComponentModelGateway,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("model gateway for %q not found", ref.Key()),
			"reconcile the model gateway with ReconcileGateway first",
			backend.ErrNotFound,
		)
	}
	return st, nil
}

// EnsureStorage provisions and attaches durable storage according to the persistence contract.
func (b *FakeBackend) EnsureStorage(_ context.Context, desired *intent.OpenClawIntent, opts backend.ApplyOptions) (backend.StorageStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.EnsureStorageErr != nil {
		return backend.StorageStatus{}, b.faults.EnsureStorageErr
	}
	if desired == nil {
		return backend.StorageStatus{}, backend.NewError(
			b.target,
			backend.ComponentStorage,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return backend.StorageStatus{}, err
	}
	b.recordCallLocked(backend.ComponentStorage, "EnsureStorage", ref.Key())

	tier := b.caps.Storage.DurabilityTier
	if tier == "" {
		tier = v1alpha1.DurabilityTierExternalStorage
	}
	if !desired.Persistence.Enabled {
		tier = v1alpha1.DurabilityTierEphemeral
	}

	retention := desired.Persistence.Retention
	if retention == "" {
		retention = intent.RetentionRetain
	}

	st := backend.StorageStatus{
		Ref:                 ref,
		Ready:               true,
		DurabilityTier:      tier,
		DegradedDurability:  desired.Persistence.Enabled && tier == v1alpha1.DurabilityTierEphemeral,
		ZeroSecretsVerified: !desired.HasUnsafeEnvCredentials(),
		Retention:           retention,
		SizeBytes:           desired.Persistence.SizeBytes,
		ObservedGeneration:  desired.Generation,
		Message:             fmt.Sprintf("Storage ready with durability tier %s.", tier),
	}
	if !opts.DryRun {
		b.storages[ref.Key()] = st
	}
	return st, nil
}

// DeleteStorage removes workload storage according to retention policy and delete options.
func (b *FakeBackend) DeleteStorage(_ context.Context, ref backend.WorkloadRef, opts backend.DeleteOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.DeleteStorageErr != nil {
		return b.faults.DeleteStorageErr
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	b.recordCallLocked(backend.ComponentStorage, "DeleteStorage", ref.Key())

	st, exists := b.storages[ref.Key()]
	if !exists {
		return nil
	}

	retain := st.Retention == intent.RetentionRetain
	if opts.RetainStorage != nil {
		retain = *opts.RetainStorage
	}
	if !retain {
		delete(b.storages, ref.Key())
	}
	return nil
}

// DurabilityTier reports the active backend-neutral durability tier for the workload.
func (b *FakeBackend) DurabilityTier(_ context.Context, ref backend.WorkloadRef) (v1alpha1.DurabilityTier, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.DurabilityTierErr != nil {
		return "", b.faults.DurabilityTierErr
	}
	if err := ref.Validate(); err != nil {
		return "", err
	}
	b.recordCallLocked(backend.ComponentStorage, "DurabilityTier", ref.Key())

	st, ok := b.storages[ref.Key()]
	if !ok {
		return "", backend.NewError(
			b.target,
			backend.ComponentStorage,
			backend.ErrorCodeNotFound,
			fmt.Sprintf("storage for %q not found", ref.Key()),
			"provision storage with EnsureStorage first",
			backend.ErrNotFound,
		)
	}
	return st.DurabilityTier, nil
}

// ConfigureTelemetry applies OTLP telemetry export wiring for the workload.
func (b *FakeBackend) ConfigureTelemetry(_ context.Context, desired *intent.OpenClawIntent, cfg backend.TelemetryConfig, opts backend.ApplyOptions) (backend.TelemetryStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.ConfigureTelemetryErr != nil {
		return backend.TelemetryStatus{}, b.faults.ConfigureTelemetryErr
	}
	if desired == nil {
		return backend.TelemetryStatus{}, backend.NewError(
			b.target,
			backend.ComponentTelemetry,
			backend.ErrorCodePolicyViolation,
			"desired intent must not be nil",
			"provide a normalized OpenClawIntent",
			intent.ErrValidation,
		)
	}
	ref := backend.WorkloadRefFromIntent(desired)
	if err := ref.Validate(); err != nil {
		return backend.TelemetryStatus{}, err
	}
	if cfg.Enabled && !b.caps.Telemetry.SupportsOTLP {
		return backend.TelemetryStatus{}, backend.NewError(
			b.target,
			backend.ComponentTelemetry,
			backend.ErrorCodeCapabilityUnsupported,
			"OTLP telemetry export is not supported by this backend",
			"disable telemetry export or use an OTLP-capable backend",
			backend.ErrCapabilityUnsupported,
		)
	}

	b.recordCallLocked(backend.ComponentTelemetry, "ConfigureTelemetry", ref.Key())

	_ = maps.Clone(cfg.ResourceAttrs)
	st := backend.TelemetryStatus{
		Ref:            ref,
		Configured:     cfg.Enabled,
		Endpoint:       cfg.Endpoint,
		Protocol:       cfg.Protocol,
		TracesEnabled:  cfg.TracesEnabled,
		MetricsEnabled: cfg.MetricsEnabled,
		LogsEnabled:    cfg.LogsEnabled,
		Message:        "OpenTelemetry OTLP export configured.",
	}
	if !opts.DryRun {
		b.telemetries[ref.Key()] = st
	}
	return st, nil
}

// DeleteTelemetry removes workload-scoped telemetry wiring idempotently.
func (b *FakeBackend) DeleteTelemetry(_ context.Context, ref backend.WorkloadRef, _ backend.DeleteOptions) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.faults.DeleteTelemetryErr != nil {
		return b.faults.DeleteTelemetryErr
	}
	if err := ref.Validate(); err != nil {
		return err
	}
	b.recordCallLocked(backend.ComponentTelemetry, "DeleteTelemetry", ref.Key())
	delete(b.telemetries, ref.Key())
	return nil
}
