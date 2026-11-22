package backend

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Compile-time assertions verifying a minimal mock satisfies Backend, Provider,
// and all six sub-backend contracts.
var (
	_ Backend              = (*mockBackend)(nil)
	_ Provider             = (*mockBackend)(nil)
	_ RuntimeBackend       = (*mockRuntime)(nil)
	_ NetworkPolicyBackend = (*mockNetworkPolicy)(nil)
	_ CredentialBackend    = (*mockCredentials)(nil)
	_ ModelGatewayBackend  = (*mockModelGateway)(nil)
	_ StorageBackend       = (*mockStorage)(nil)
	_ TelemetryBackend     = (*mockTelemetry)(nil)
)

type mockBackend struct {
	target    intent.RuntimeTarget
	name      string
	caps      Capabilities
	capsErr   error
	runtime   RuntimeBackend
	network   NetworkPolicyBackend
	creds     CredentialBackend
	gateway   ModelGatewayBackend
	storage   StorageBackend
	telemetry TelemetryBackend
}

func newMockBackend(target intent.RuntimeTarget, name string) *mockBackend {
	return &mockBackend{
		target:    target,
		name:      name,
		caps:      PortableBaselineCapabilities(target),
		runtime:   &mockRuntime{target: target},
		network:   &mockNetworkPolicy{},
		creds:     &mockCredentials{},
		gateway:   &mockModelGateway{},
		storage:   &mockStorage{tier: v1alpha1.DurabilityTierExternalStorage},
		telemetry: &mockTelemetry{},
	}
}

func (m *mockBackend) Target() intent.RuntimeTarget { return m.target }
func (m *mockBackend) Name() string                 { return m.name }
func (m *mockBackend) Capabilities(context.Context) (Capabilities, error) {
	if m.capsErr != nil {
		return Capabilities{}, m.capsErr
	}
	return m.caps.Clone(), nil
}
func (m *mockBackend) Runtime() RuntimeBackend             { return m.runtime }
func (m *mockBackend) NetworkPolicy() NetworkPolicyBackend { return m.network }
func (m *mockBackend) Credentials() CredentialBackend      { return m.creds }
func (m *mockBackend) ModelGateway() ModelGatewayBackend   { return m.gateway }
func (m *mockBackend) Storage() StorageBackend             { return m.storage }
func (m *mockBackend) Telemetry() TelemetryBackend         { return m.telemetry }

type mockRuntime struct {
	target intent.RuntimeTarget
}

func (m *mockRuntime) Preflight(context.Context) (PreflightResult, error) {
	return PreflightResult{
		Target:  m.target,
		Ready:   true,
		Checked: time.Now().UTC(),
		Checks: []PreflightCheck{
			{Name: "sandbox-isolation", Passed: true, Required: true, Message: "verified"},
		},
	}, nil
}

func (m *mockRuntime) Ensure(_ context.Context, desired *intent.OpenClawIntent, _ ApplyOptions) (RuntimeStatus, error) {
	ref := WorkloadRefFromIntent(desired)
	return RuntimeStatus{
		Ref:                ref,
		State:              WorkloadStateRunning,
		Ready:              true,
		SandboxVerified:    true,
		ObservedGeneration: ref.Generation,
	}, nil
}

func (m *mockRuntime) Delete(context.Context, WorkloadRef, DeleteOptions) error { return nil }

func (m *mockRuntime) Suspend(_ context.Context, ref WorkloadRef) (RuntimeStatus, error) {
	return RuntimeStatus{Ref: ref, State: WorkloadStateSuspended}, nil
}

func (m *mockRuntime) Resume(_ context.Context, ref WorkloadRef) (RuntimeStatus, error) {
	return RuntimeStatus{Ref: ref, State: WorkloadStateRunning, Ready: true, SandboxVerified: true}, nil
}

func (m *mockRuntime) Status(_ context.Context, ref WorkloadRef) (RuntimeStatus, error) {
	return RuntimeStatus{Ref: ref, State: WorkloadStateRunning, Ready: true, SandboxVerified: true}, nil
}

type mockNetworkPolicy struct{}

func (*mockNetworkPolicy) ApplyPolicy(_ context.Context, desired *intent.OpenClawIntent, _ ApplyOptions) (PolicyStatus, error) {
	return PolicyStatus{
		Ref:                 WorkloadRefFromIntent(desired),
		Enforced:            true,
		DefaultDenyVerified: true,
		AllowedRuleCount:    len(desired.Network.Allow),
		Converged:           true,
		ObservedGeneration:  desired.Generation,
	}, nil
}

func (*mockNetworkPolicy) DeletePolicy(context.Context, WorkloadRef, DeleteOptions) error { return nil }

func (*mockNetworkPolicy) VerifyEnforcement(_ context.Context, ref WorkloadRef) (PolicyStatus, error) {
	return PolicyStatus{Ref: ref, Enforced: true, DefaultDenyVerified: true, Converged: true}, nil
}

type mockCredentials struct{}

func (*mockCredentials) ValidateSources(context.Context, *intent.OpenClawIntent) error { return nil }

func (*mockCredentials) BindCredentials(_ context.Context, desired *intent.OpenClawIntent, _ ApplyOptions) (CredentialStatus, error) {
	return CredentialStatus{
		Ref:                WorkloadRefFromIntent(desired),
		Mediated:           !desired.HasUnsafeEnvCredentials(),
		UnsafeEnvActive:    desired.HasUnsafeEnvCredentials(),
		BoundCount:         len(desired.Credentials),
		ValidatedSources:   true,
		ObservedGeneration: desired.Generation,
	}, nil
}

func (*mockCredentials) UnbindCredentials(context.Context, WorkloadRef, DeleteOptions) error {
	return nil
}

type mockModelGateway struct{}

func (*mockModelGateway) ReconcileGateway(_ context.Context, desired *intent.OpenClawIntent, _ ApplyOptions) (GatewayStatus, error) {
	return GatewayStatus{
		Ref:                 WorkloadRefFromIntent(desired),
		Ready:               true,
		StrictAuthVerified:  true,
		DirectEgressBlocked: desired.Model.Gateway.Required && !desired.Model.Gateway.UnsafeAllowDirectEgress,
		Provider:            desired.Model.Provider,
		AllowedModels:       slices.Clone(desired.Model.AllowedModels),
		ObservedGeneration:  desired.Generation,
	}, nil
}

func (*mockModelGateway) DeleteGateway(context.Context, WorkloadRef, DeleteOptions) error { return nil }

func (*mockModelGateway) GatewayStatus(_ context.Context, ref WorkloadRef) (GatewayStatus, error) {
	return GatewayStatus{Ref: ref, Ready: true, StrictAuthVerified: true, DirectEgressBlocked: true}, nil
}

type mockStorage struct {
	tier v1alpha1.DurabilityTier
}

func (m *mockStorage) EnsureStorage(_ context.Context, desired *intent.OpenClawIntent, _ ApplyOptions) (StorageStatus, error) {
	return StorageStatus{
		Ref:                 WorkloadRefFromIntent(desired),
		Ready:               true,
		DurabilityTier:      m.tier,
		ZeroSecretsVerified: desired.Persistence.Contract.ZeroSecretsInSnapshots,
		Retention:           desired.Persistence.Retention,
		SizeBytes:           desired.Persistence.SizeBytes,
		ObservedGeneration:  desired.Generation,
	}, nil
}

func (*mockStorage) DeleteStorage(context.Context, WorkloadRef, DeleteOptions) error { return nil }

func (m *mockStorage) DurabilityTier(context.Context, WorkloadRef) (v1alpha1.DurabilityTier, error) {
	return m.tier, nil
}

type mockTelemetry struct{}

func (*mockTelemetry) ConfigureTelemetry(_ context.Context, desired *intent.OpenClawIntent, cfg TelemetryConfig, _ ApplyOptions) (TelemetryStatus, error) {
	return TelemetryStatus{
		Ref:            WorkloadRefFromIntent(desired),
		Configured:     cfg.Enabled,
		Endpoint:       cfg.Endpoint,
		Protocol:       cfg.Protocol,
		TracesEnabled:  cfg.TracesEnabled,
		MetricsEnabled: cfg.MetricsEnabled,
		LogsEnabled:    cfg.LogsEnabled,
	}, nil
}

func (*mockTelemetry) DeleteTelemetry(context.Context, WorkloadRef, DeleteOptions) error { return nil }

func TestRegistryLifecycleAndValidation(t *testing.T) {
	reg := NewRegistry()
	local := newMockBackend(intent.TargetLocal, "local-mock")
	kube := newMockBackend(intent.TargetKubernetes, "kubernetes-mock")

	if reg.Has(intent.TargetLocal) {
		t.Fatal("expected empty registry not to have local backend")
	}

	if _, err := reg.Get(intent.TargetLocal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound for unregistered target, got %v", err)
	}

	if err := reg.Register(kube); err != nil {
		t.Fatalf("Register(kube) unexpected error: %v", err)
	}
	reg.MustRegister(local)

	if !reg.Has(intent.TargetLocal) || !reg.Has(intent.TargetKubernetes) {
		t.Fatal("expected registry to report both targets present")
	}
	if reg.Has(intent.RuntimeTarget("unknown")) {
		t.Fatal("expected invalid target Has() to be false")
	}

	gotLocal, err := reg.Get(intent.TargetLocal)
	if err != nil || gotLocal != local {
		t.Fatalf("Get(local) = (%v, %v), want (%v, nil)", gotLocal, err, local)
	}

	// Targets() and List() must be deterministically sorted by RuntimeTarget.
	wantTargets := []intent.RuntimeTarget{intent.TargetKubernetes, intent.TargetLocal}
	if got := reg.Targets(); !slices.Equal(got, wantTargets) {
		t.Fatalf("Targets() = %v, want %v", got, wantTargets)
	}

	listed := reg.List()
	if len(listed) != 2 || listed[0].Target() != intent.TargetKubernetes || listed[1].Target() != intent.TargetLocal {
		t.Fatalf("List() returned unexpected order: %v", listed)
	}

	// Duplicate registration must fail with ErrConflict.
	dup := newMockBackend(intent.TargetLocal, "local-duplicate")
	if err := reg.Register(dup); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate Register() error = %v, want ErrConflict", err)
	}

	// MustRegister must panic on duplicate.
	func() {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected MustRegister to panic on duplicate target")
			}
		}()
		reg.MustRegister(dup)
	}()

	// Invalid target on Get must fail closed.
	if _, err := reg.Get(intent.RuntimeTarget("baremetal")); !errors.Is(err, ErrPolicyViolation) || !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("Get(invalid) error = %v, want ErrPolicyViolation + intent.ErrValidation", err)
	}
}

func TestRegistryRejectsMalformedRegistrations(t *testing.T) {
	cases := []struct {
		name    string
		reg     *Registry
		backend Backend
	}{
		{
			name:    "nil registry",
			reg:     nil,
			backend: newMockBackend(intent.TargetLocal, "local-mock"),
		},
		{
			name:    "nil backend",
			reg:     NewRegistry(),
			backend: nil,
		},
		{
			name:    "invalid target",
			reg:     NewRegistry(),
			backend: newMockBackend(intent.RuntimeTarget("edge"), "edge-mock"),
		},
		{
			name:    "empty name",
			reg:     NewRegistry(),
			backend: newMockBackend(intent.TargetLocal, "   "),
		},
		{
			name: "missing runtime sub-backend",
			reg:  NewRegistry(),
			backend: func() Backend {
				b := newMockBackend(intent.TargetLocal, "local-mock")
				b.runtime = nil
				return b
			}(),
		},
		{
			name: "missing network policy sub-backend",
			reg:  NewRegistry(),
			backend: func() Backend {
				b := newMockBackend(intent.TargetLocal, "local-mock")
				b.network = nil
				return b
			}(),
		},
		{
			name: "missing credentials sub-backend",
			reg:  NewRegistry(),
			backend: func() Backend {
				b := newMockBackend(intent.TargetLocal, "local-mock")
				b.creds = nil
				return b
			}(),
		},
		{
			name: "missing model gateway sub-backend",
			reg:  NewRegistry(),
			backend: func() Backend {
				b := newMockBackend(intent.TargetLocal, "local-mock")
				b.gateway = nil
				return b
			}(),
		},
		{
			name: "missing storage sub-backend",
			reg:  NewRegistry(),
			backend: func() Backend {
				b := newMockBackend(intent.TargetLocal, "local-mock")
				b.storage = nil
				return b
			}(),
		},
		{
			name: "missing telemetry sub-backend",
			reg:  NewRegistry(),
			backend: func() Backend {
				b := newMockBackend(intent.TargetLocal, "local-mock")
				b.telemetry = nil
				return b
			}(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.reg.Register(tc.backend)
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !errors.Is(err, ErrPolicyViolation) || !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("error = %v, want ErrPolicyViolation + intent.ErrValidation", err)
			}
		})
	}

	// Nil registry read methods must be safe.
	var nilReg *Registry
	if nilReg.Has(intent.TargetLocal) {
		t.Fatal("nil registry Has() must return false")
	}
	if len(nilReg.List()) != 0 || len(nilReg.Targets()) != 0 {
		t.Fatal("nil registry List/Targets must be empty")
	}
	if _, err := nilReg.Get(intent.TargetLocal); !errors.Is(err, ErrNotFound) {
		t.Fatalf("nil registry Get(local) = %v, want ErrNotFound", err)
	}
}

func TestRegistryConcurrency(t *testing.T) {
	reg := NewRegistry()

	const workers = 16
	var wg sync.WaitGroup
	var localSuccess, kubeSuccess int
	var mu sync.Mutex

	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			target := intent.TargetLocal
			if id%2 == 1 {
				target = intent.TargetKubernetes
			}
			b := newMockBackend(target, "concurrent-mock")
			if err := reg.Register(b); err == nil {
				mu.Lock()
				if target == intent.TargetLocal {
					localSuccess++
				} else {
					kubeSuccess++
				}
				mu.Unlock()
			} else if !errors.Is(err, ErrConflict) {
				t.Errorf("unexpected error during concurrent Register: %v", err)
			}

			_ = reg.Has(target)
			_ = reg.Targets()
			_ = reg.List()
			_, _ = reg.Get(target)
		}(i)
	}
	wg.Wait()

	if localSuccess != 1 || kubeSuccess != 1 {
		t.Fatalf("expected exactly one registration per target, got local=%d kube=%d", localSuccess, kubeSuccess)
	}
	if len(reg.List()) != 2 {
		t.Fatalf("expected 2 registered backends, got %d", len(reg.List()))
	}
}

func TestCapabilitiesBaselineHelpersAndClone(t *testing.T) {
	localCaps := PortableBaselineCapabilities(intent.TargetLocal)
	if err := localCaps.Validate(); err != nil {
		t.Fatalf("local baseline Validate() error: %v", err)
	}
	if localCaps.Network.CNIEnforced {
		t.Fatal("expected local baseline CNIEnforced to be false")
	}
	if localCaps.Credentials.SupportsMemorySnapshotWithEnv {
		t.Fatal("C-03 violation: SupportsMemorySnapshotWithEnv must be false")
	}

	kubeCaps := PortableBaselineCapabilities(intent.TargetKubernetes)
	if err := kubeCaps.Validate(); err != nil {
		t.Fatalf("kubernetes baseline Validate() error: %v", err)
	}
	if !kubeCaps.Network.CNIEnforced {
		t.Fatal("expected kubernetes baseline CNIEnforced to be true")
	}

	// Protocol helper (case-insensitive & trimmed).
	if !localCaps.SupportsProtocol("HTTPS") || !localCaps.SupportsProtocol(" http ") || !localCaps.SupportsProtocol("tls") {
		t.Fatal("expected baseline to support https, http, tls")
	}
	if localCaps.SupportsProtocol("udp") || localCaps.SupportsProtocol("") {
		t.Fatal("expected baseline to reject udp and empty protocol")
	}

	// Credential helpers.
	if !localCaps.SupportsExposeMode(intent.CredentialExposeMediated) || !localCaps.SupportsExposeMode(intent.CredentialExposeGateway) {
		t.Fatal("expected baseline to support mediated and gateway expose modes")
	}
	if localCaps.SupportsExposeMode(intent.CredentialExposeEnv) || localCaps.SupportsExposeMode("") {
		t.Fatal("expected baseline not to support env or empty expose mode")
	}
	if !localCaps.SupportsInjectionLocation("HEADER") || localCaps.SupportsInjectionLocation("query") || localCaps.SupportsInjectionLocation("") {
		t.Fatal("expected baseline to support only header injection location")
	}
	if !localCaps.SupportsCredentialProvider("Default") || !localCaps.SupportsCredentialProvider("Vault") || localCaps.SupportsCredentialProvider("unknown") || localCaps.SupportsCredentialProvider("") {
		t.Fatal("unexpected credential provider support result")
	}

	// Isolation helper (including fail-closed contradictions).
	if !localCaps.SupportsIsolationLevel(intent.IsolationSandboxed) || !localCaps.SupportsIsolationLevel(intent.IsolationStrict) {
		t.Fatal("expected baseline to support sandboxed and strict isolation")
	}
	if localCaps.SupportsIsolationLevel(intent.IsolationLevel("privileged")) {
		t.Fatal("expected unrecognized isolation level to return false")
	}
	contradicted := localCaps.Clone()
	contradicted.Isolation.SupportsStrict = false
	if contradicted.SupportsIsolationLevel(intent.IsolationStrict) {
		t.Fatal("expected SupportsIsolationLevel to fail closed when SupportsStrict is false")
	}
	boolOnly := Capabilities{
		Target:    intent.TargetLocal,
		Isolation: IsolationCapabilities{SupportsSandboxed: true},
	}
	if !boolOnly.SupportsIsolationLevel(intent.IsolationSandboxed) || boolOnly.SupportsIsolationLevel(intent.IsolationStrict) {
		t.Fatal("expected boolean-only isolation capability fallback to work accurately")
	}

	// Model provider & retention helpers.
	if !localCaps.SupportsModelProvider(intent.ModelProviderAnthropic) || localCaps.SupportsModelProvider("") {
		t.Fatal("unexpected model provider support result")
	}
	if !localCaps.SupportsRetention(intent.RetentionRetain) || !localCaps.SupportsRetention(intent.RetentionDelete) || localCaps.SupportsRetention("") {
		t.Fatal("unexpected retention policy support result")
	}

	// Clone must not alias slices.
	cloned := localCaps.Clone()
	cloned.Network.Protocols[0] = "mutated"
	cloned.Credentials.SupportedExposeModes[0] = intent.CredentialExposeEnv
	if localCaps.Network.Protocols[0] == "mutated" || localCaps.Credentials.SupportedExposeModes[0] == intent.CredentialExposeEnv {
		t.Fatal("Clone() must produce independent slice copies")
	}
}

func TestCapabilitiesValidateRejections(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Capabilities)
	}{
		{
			name: "invalid target",
			mutate: func(c *Capabilities) {
				c.Target = intent.RuntimeTarget("invalid")
			},
		},
		{
			name: "C-03 memory snapshot with env credentials",
			mutate: func(c *Capabilities) {
				c.Credentials.SupportsMemorySnapshotWithEnv = true
			},
		},
		{
			name: "snapshots enabled without zero-secret invariant",
			mutate: func(c *Capabilities) {
				c.Storage.SupportsSnapshots = true
				c.Storage.ZeroSecretsInSnapshots = false
			},
		},
		{
			name: "negative max sessions limit",
			mutate: func(c *Capabilities) {
				c.Scale.MaxSessionsLimit = -1
			},
		},
		{
			name: "isolation sandboxed contradiction",
			mutate: func(c *Capabilities) {
				c.Isolation.SupportsSandboxed = false
			},
		},
		{
			name: "isolation strict contradiction",
			mutate: func(c *Capabilities) {
				c.Isolation.SupportsStrict = false
			},
		},
		{
			name: "unrecognized isolation level",
			mutate: func(c *Capabilities) {
				c.Isolation.IsolationLevels = append(c.Isolation.IsolationLevels, intent.IsolationLevel("none"))
			},
		},
		{
			name: "empty protocol",
			mutate: func(c *Capabilities) {
				c.Network.Protocols = append(c.Network.Protocols, " ")
			},
		},
		{
			name: "unrecognized expose mode",
			mutate: func(c *Capabilities) {
				c.Credentials.SupportedExposeModes = append(c.Credentials.SupportedExposeModes, intent.CredentialExposeMode("file"))
			},
		},
		{
			name: "empty injection location",
			mutate: func(c *Capabilities) {
				c.Credentials.SupportedInjectionLocations = append(c.Credentials.SupportedInjectionLocations, "")
			},
		},
		{
			name: "unrecognized model provider",
			mutate: func(c *Capabilities) {
				c.ModelGateway.SupportedProviders = append(c.ModelGateway.SupportedProviders, intent.ModelProvider("unknown"))
			},
		},
		{
			name: "unrecognized retention policy",
			mutate: func(c *Capabilities) {
				c.Storage.SupportedRetentionPolicies = append(c.Storage.SupportedRetentionPolicies, intent.RetentionPolicy("archive"))
			},
		},
		{
			name: "unrecognized durability tier",
			mutate: func(c *Capabilities) {
				c.Storage.DurabilityTier = v1alpha1.DurabilityTier("Magic")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			caps := PortableBaselineCapabilities(intent.TargetKubernetes)
			tc.mutate(&caps)
			err := caps.Validate()
			if err == nil {
				t.Fatalf("expected Validate() error for %s, got nil", tc.name)
			}
			if !errors.Is(err, ErrPolicyViolation) || !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("Validate() error = %v, want ErrPolicyViolation + intent.ErrValidation", err)
			}
		})
	}
}

func TestBackendErrorTaxonomyAndWrapping(t *testing.T) {
	rootCause := errors.New("connection refused")

	codeCases := []struct {
		code       ErrorCode
		sentinel   error
		failClosed bool
		retryable  bool
	}{
		{ErrorCodeNotFound, ErrNotFound, false, false},
		{ErrorCodeBackendUnavailable, ErrBackendUnavailable, false, true},
		{ErrorCodeCapabilityUnsupported, ErrCapabilityUnsupported, true, false},
		{ErrorCodePolicyViolation, ErrPolicyViolation, true, false},
		{ErrorCodeConflict, ErrConflict, false, false},
		{ErrorCodeTransient, ErrTransient, false, true},
	}

	for _, tc := range codeCases {
		t.Run(string(tc.code), func(t *testing.T) {
			err := NewError(intent.TargetKubernetes, ComponentNetworkPolicy, tc.code, "operation failed", "check cluster policy", rootCause)

			if !errors.Is(err, tc.sentinel) {
				t.Fatalf("errors.Is(%v, %v) = false, want true", err, tc.sentinel)
			}
			if !errors.Is(err, rootCause) {
				t.Fatalf("errors.Is(%v, rootCause) = false, want true", err)
			}
			if tc.code == ErrorCodeCapabilityUnsupported && !errors.Is(err, intent.ErrCapability) {
				t.Fatalf("ErrCapabilityUnsupported must satisfy errors.Is(err, intent.ErrCapability)")
			}

			var be *BackendError
			if !errors.As(err, &be) {
				t.Fatalf("errors.As failed for %v", err)
			}
			if be.Target != intent.TargetKubernetes || be.Component != ComponentNetworkPolicy || be.Remediation != "check cluster policy" {
				t.Fatalf("unexpected BackendError fields: %+v", be)
			}
			msg := be.Error()
			for _, want := range []string{string(tc.code), "target=kubernetes", "component=network", "operation failed", "connection refused", "remediation: check cluster policy"} {
				if !strings.Contains(msg, want) {
					t.Errorf("BackendError.Error() = %q, missing %q", msg, want)
				}
			}

			if got := IsFailClosed(err); got != tc.failClosed {
				t.Errorf("IsFailClosed() = %v, want %v", got, tc.failClosed)
			}
			if got := IsRetryable(err); got != tc.retryable {
				t.Errorf("IsRetryable() = %v, want %v", got, tc.retryable)
			}
		})
	}

	var nilErr *BackendError
	if nilErr.Error() != "<nil>" || nilErr.Unwrap() != nil {
		t.Fatal("nil *BackendError must format and unwrap safely")
	}
	if IsFailClosed(nil) || IsRetryable(nil) {
		t.Fatal("nil error must be neither fail-closed nor retryable")
	}
	// A transient error wrapping a fail-closed cause must still be treated as fail-closed, not retryable.
	mixed := NewError(intent.TargetLocal, ComponentRuntime, ErrorCodeTransient, "wrapped", "", intent.ErrCapability)
	if !IsFailClosed(mixed) || IsRetryable(mixed) {
		t.Fatal("mixed transient + ErrCapability error must fail closed and not retry")
	}
}

func TestWorkloadRefAndPreflightHelpers(t *testing.T) {
	if got := WorkloadRefFromIntent(nil); got != (WorkloadRef{}) {
		t.Fatalf("WorkloadRefFromIntent(nil) = %+v, want zero value", got)
	}

	in := &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "agents",
		Generation: 4,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
	}
	ref := WorkloadRefFromIntent(in)
	if ref.Key() != "agents/personal" {
		t.Fatalf("Key() = %q, want agents/personal", ref.Key())
	}
	if err := ref.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}

	localRef := WorkloadRef{Name: "dev", Target: intent.TargetLocal}
	if localRef.Key() != "dev" {
		t.Fatalf("Key() = %q, want dev", localRef.Key())
	}
	if err := localRef.Validate(); err != nil {
		t.Fatalf("Validate() unexpected error: %v", err)
	}

	if err := (WorkloadRef{}).Validate(); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("empty WorkloadRef Validate() = %v, want ErrPolicyViolation", err)
	}
	if err := (WorkloadRef{Name: "x", Target: "bad"}).Validate(); !errors.Is(err, ErrPolicyViolation) {
		t.Fatalf("invalid target WorkloadRef Validate() = %v, want ErrPolicyViolation", err)
	}

	pf := PreflightResult{
		Target: intent.TargetKubernetes,
		Ready:  false,
		Checks: []PreflightCheck{
			{Name: "sandbox-runtime", Passed: false, Required: true, Message: "missing sandbox runtime"},
			{Name: "optional-telemetry", Passed: false, Required: false, Message: "otlp endpoint unset"},
			{Name: "cni-enforcement", Passed: true, Required: true, Message: "ok"},
		},
	}
	failed := pf.FailedRequired()
	if len(failed) != 1 || failed[0].Name != "sandbox-runtime" {
		t.Fatalf("FailedRequired() = %+v, want [sandbox-runtime]", failed)
	}
}

func TestMockBackendEndToEndContractFlow(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry()
	b := newMockBackend(intent.TargetLocal, "local-mock")
	reg.MustRegister(b)

	got, err := reg.Get(intent.TargetLocal)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}

	caps, err := got.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities() error: %v", err)
	}
	if err := caps.Validate(); err != nil {
		t.Fatalf("Capabilities().Validate() error: %v", err)
	}

	pf, err := got.Runtime().Preflight(ctx)
	if err != nil || !pf.Ready || len(pf.FailedRequired()) != 0 {
		t.Fatalf("Preflight() = (%+v, %v), want ready", pf, err)
	}

	desired := &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "default",
		Generation: 1,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
		},
		Model: intent.ModelIntent{
			Provider:      intent.ModelProviderAnthropic,
			Model:         "claude-sonnet",
			AllowedModels: []string{"claude-sonnet"},
			Gateway:       intent.ModelGatewayIntent{Required: true},
		},
		Persistence: intent.PersistenceIntent{
			Enabled:   true,
			SizeBytes: 20 << 30,
			Retention: intent.RetentionRetain,
			Contract:  intent.PersistenceContractIntent{ZeroSecretsInSnapshots: true},
		},
	}
	ref := WorkloadRefFromIntent(desired)

	if err := got.Credentials().ValidateSources(ctx, desired); err != nil {
		t.Fatalf("ValidateSources() error: %v", err)
	}
	stStatus, err := got.Storage().EnsureStorage(ctx, desired, ApplyOptions{})
	if err != nil || !stStatus.Ready || stStatus.DurabilityTier != v1alpha1.DurabilityTierExternalStorage {
		t.Fatalf("EnsureStorage() = (%+v, %v)", stStatus, err)
	}
	tier, err := got.Storage().DurabilityTier(ctx, ref)
	if err != nil || tier != v1alpha1.DurabilityTierExternalStorage {
		t.Fatalf("DurabilityTier() = (%q, %v)", tier, err)
	}
	polStatus, err := got.NetworkPolicy().ApplyPolicy(ctx, desired, ApplyOptions{})
	if err != nil || !polStatus.Enforced || !polStatus.DefaultDenyVerified {
		t.Fatalf("ApplyPolicy() = (%+v, %v)", polStatus, err)
	}
	credStatus, err := got.Credentials().BindCredentials(ctx, desired, ApplyOptions{})
	if err != nil || !credStatus.Mediated || credStatus.UnsafeEnvActive {
		t.Fatalf("BindCredentials() = (%+v, %v)", credStatus, err)
	}
	gwStatus, err := got.ModelGateway().ReconcileGateway(ctx, desired, ApplyOptions{})
	if err != nil || !gwStatus.Ready || !gwStatus.StrictAuthVerified || !gwStatus.DirectEgressBlocked {
		t.Fatalf("ReconcileGateway() = (%+v, %v)", gwStatus, err)
	}
	telStatus, err := got.Telemetry().ConfigureTelemetry(ctx, desired, TelemetryConfig{
		Enabled:       true,
		Endpoint:      "http://127.0.0.1:4318",
		Protocol:      "http/protobuf",
		TracesEnabled: true,
	}, ApplyOptions{})
	if err != nil || !telStatus.Configured {
		t.Fatalf("ConfigureTelemetry() = (%+v, %v)", telStatus, err)
	}
	rtStatus, err := got.Runtime().Ensure(ctx, desired, ApplyOptions{})
	if err != nil || !rtStatus.Ready || !rtStatus.SandboxVerified {
		t.Fatalf("Ensure() = (%+v, %v)", rtStatus, err)
	}
	if _, err := got.Runtime().Suspend(ctx, ref); err != nil {
		t.Fatalf("Suspend() error: %v", err)
	}
	if _, err := got.Runtime().Resume(ctx, ref); err != nil {
		t.Fatalf("Resume() error: %v", err)
	}
	if _, err := got.Runtime().Status(ctx, ref); err != nil {
		t.Fatalf("Status() error: %v", err)
	}
	if _, err := got.NetworkPolicy().VerifyEnforcement(ctx, ref); err != nil {
		t.Fatalf("VerifyEnforcement() error: %v", err)
	}
	if _, err := got.ModelGateway().GatewayStatus(ctx, ref); err != nil {
		t.Fatalf("GatewayStatus() error: %v", err)
	}

	// Clean teardown across all sub-backends.
	if err := got.Runtime().Delete(ctx, ref, DeleteOptions{}); err != nil {
		t.Fatalf("Runtime.Delete() error: %v", err)
	}
	if err := got.Telemetry().DeleteTelemetry(ctx, ref, DeleteOptions{}); err != nil {
		t.Fatalf("Telemetry.DeleteTelemetry() error: %v", err)
	}
	if err := got.ModelGateway().DeleteGateway(ctx, ref, DeleteOptions{}); err != nil {
		t.Fatalf("ModelGateway.DeleteGateway() error: %v", err)
	}
	if err := got.Credentials().UnbindCredentials(ctx, ref, DeleteOptions{}); err != nil {
		t.Fatalf("Credentials.UnbindCredentials() error: %v", err)
	}
	if err := got.NetworkPolicy().DeletePolicy(ctx, ref, DeleteOptions{}); err != nil {
		t.Fatalf("NetworkPolicy.DeletePolicy() error: %v", err)
	}
	if err := got.Storage().DeleteStorage(ctx, ref, DeleteOptions{}); err != nil {
		t.Fatalf("Storage.DeleteStorage() error: %v", err)
	}
}
