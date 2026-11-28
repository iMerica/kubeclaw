package conformance

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/policy/capability"
	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
	"github.com/iMerica/kubeclaw/internal/status"
)

// NamedCase defines a single conformance test case.
// Portable cases encode required cross-backend semantics once; non-portable
// cases exercise target-specific hooks separately via RunTargetSuite.
type NamedCase struct {
	Name     string
	Portable bool
	Run      func(t *testing.T, ctx context.Context, b backend.Backend)
}

// SuiteConfig configures the shared backend conformance harness.
type SuiteConfig struct {
	Backend           backend.Backend
	Target            intent.RuntimeTarget
	TargetSpecific    []NamedCase
	SkipSuspendResume bool
}

// PortableCases returns the canonical set of portable backend conformance test cases.
// Every backend implementation (local Docker Sandbox in Wave 3, production Kubernetes
// in Wave 4, and FakeBackend) must pass this exact suite without target-specific branching.
func PortableCases(cfg SuiteConfig) []NamedCase {
	target := cfg.Target
	if target == "" && cfg.Backend != nil {
		target = cfg.Backend.Target()
	}

	return []NamedCase{
		{
			Name:     "PreflightAndCapabilities",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runPreflightAndCapabilitiesCase(t, ctx, b, target)
			},
		},
		{
			Name:     "Lifecycle",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runLifecycleCase(t, ctx, b, target, cfg.SkipSuspendResume)
			},
		},
		{
			Name:     "NetworkPolicy",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runNetworkPolicyCase(t, ctx, b, target)
			},
		},
		{
			Name:     "Credentials",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runCredentialsCase(t, ctx, b, target)
			},
		},
		{
			Name:     "ModelGateway",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runModelGatewayCase(t, ctx, b, target)
			},
		},
		{
			Name:     "Storage",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runStorageCase(t, ctx, b, target)
			},
		},
		{
			Name:     "Telemetry",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runTelemetryCase(t, ctx, b, target)
			},
		},
		{
			Name:     "FailClosedCapabilityNegotiation",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runFailClosedCapabilityNegotiationCase(t, ctx, b, target)
			},
		},
		{
			Name:     "OwnershipAndCleanupIntegration",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runOwnershipAndCleanupCase(t, ctx, b, target)
			},
		},
		{
			Name:     "StatusRollup",
			Portable: true,
			Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
				runStatusRollupCase(t, ctx, b, target)
			},
		},
	}
}

// RunPortableSuite executes the full reusable portable conformance suite against
// cfg.Backend. Target-specific cases in cfg.TargetSpecific are strictly excluded
// here and executed separately via RunTargetSuite.
func RunPortableSuite(t *testing.T, cfg SuiteConfig) {
	t.Helper()
	if cfg.Backend == nil {
		t.Fatal("SuiteConfig.Backend must not be nil")
	}
	if cfg.Target == "" {
		cfg.Target = cfg.Backend.Target()
	}
	if !backend.IsValidTarget(cfg.Target) {
		t.Fatalf("SuiteConfig.Target %q is not a valid runtime target", cfg.Target)
	}

	cases := PortableCases(cfg)
	for _, tc := range cases {
		tc := tc
		if !tc.Portable {
			t.Fatalf("PortableCases returned non-portable case %q", tc.Name)
		}
		t.Run(tc.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			tc.Run(t, ctx, cfg.Backend)
		})
	}
}

// RunTargetSuite executes optional target-specific conformance cases cleanly
// separated from the portable suite. It fails if any target-specific case is
// erroneously marked Portable: true.
func RunTargetSuite(t *testing.T, cfg SuiteConfig) {
	t.Helper()
	if cfg.Backend == nil {
		t.Fatal("SuiteConfig.Backend must not be nil")
	}
	for _, tc := range cfg.TargetSpecific {
		tc := tc
		if tc.Portable {
			t.Fatalf("TargetSpecific case %q must have Portable=false to preserve portable/target separation", tc.Name)
		}
		if tc.Run == nil {
			t.Fatalf("TargetSpecific case %q has nil Run function", tc.Name)
		}
		t.Run("TargetSpecific/"+tc.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			tc.Run(t, ctx, cfg.Backend)
		})
	}
}

// CanonicalPortableOpenClaw returns a canonical, portable v1alpha1.OpenClaw resource
// valid for both local and kubernetes runtime targets.
func CanonicalPortableOpenClaw(name string, target intent.RuntimeTarget) *v1alpha1.OpenClaw {
	tr := true
	fl := false
	minReady := int32(1)
	maxSessions := int32(100)
	port443 := int32(443)

	return &v1alpha1.OpenClaw{
		TypeMeta: metav1.TypeMeta{
			APIVersion: v1alpha1.GroupVersion.String(),
			Kind:       v1alpha1.OpenClawKind,
		},
		ObjectMeta: metav1.ObjectMeta{
			Name:       name,
			Namespace:  "conformance",
			Generation: 3,
		},
		Spec: v1alpha1.OpenClawSpec{
			Runtime: v1alpha1.RuntimeSpec{
				Target: v1alpha1.RuntimeTarget(target),
			},
			Model: v1alpha1.ModelSpec{
				Provider: v1alpha1.ModelProviderAnthropic,
				Model:    "claude-sonnet",
			},
			Isolation: v1alpha1.IsolationSpec{
				Level: v1alpha1.IsolationLevelSandboxed,
			},
			Persistence: v1alpha1.PersistenceSpec{
				Enabled:   &tr,
				Size:      "20Gi",
				Retention: v1alpha1.RetentionPolicyRetain,
			},
			Network: v1alpha1.NetworkSpec{
				Default: "deny",
				Allow: []v1alpha1.NetworkAllowRule{
					{
						Host:     "api.github.com",
						Port:     &port443,
						Protocol: "https",
					},
					{
						Host:     "*.slack.com",
						Port:     &port443,
						Protocol: "https",
					},
				},
			},
			Credentials: map[string]v1alpha1.CredentialSpec{
				"anthropic": {
					Source: v1alpha1.CredentialSource{
						SecretRef: &v1alpha1.SecretKeyRef{
							Name: "anthropic-api-key",
							Key:  "api-key",
						},
					},
					Expose: v1alpha1.CredentialExposeGateway,
				},
				"github": {
					Source: v1alpha1.CredentialSource{
						SecretRef: &v1alpha1.SecretKeyRef{
							Name: "github-token",
							Key:  "token",
						},
					},
					Expose: v1alpha1.CredentialExposeMediated,
					Env:    "GITHUB_TOKEN",
					Hosts:  []string{"api.github.com"},
					Inject: &v1alpha1.CredentialInjection{
						Location: "header",
						Header:   "Authorization",
						Prefix:   "Bearer ",
					},
				},
			},
			Tools: v1alpha1.ToolsSpec{
				Shell:   &tr,
				Browser: &tr,
				Git:     &tr,
			},
			Scale: v1alpha1.ScaleSpec{
				MinReady:    &minReady,
				MaxSessions: &maxSessions,
				IdleSuspend: &fl,
			},
		},
	}
}

// CanonicalPortableIntent normalizes CanonicalPortableOpenClaw into a validated OpenClawIntent.
func CanonicalPortableIntent(t *testing.T, name string, target intent.RuntimeTarget) (*v1alpha1.OpenClaw, *intent.OpenClawIntent) {
	t.Helper()
	oc := CanonicalPortableOpenClaw(name, target)
	norm, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("normalize canonical portable OpenClaw (%s, target=%s): %v", name, target, err)
	}
	return oc, norm
}

func runPreflightAndCapabilitiesCase(t *testing.T, ctx context.Context, b backend.Backend, expectedTarget intent.RuntimeTarget) {
	t.Helper()

	if strings.TrimSpace(b.Name()) == "" {
		t.Fatal("Backend.Name() must return a non-empty identifier")
	}
	if b.Target() != expectedTarget {
		t.Fatalf("Backend.Target() = %q, want %q", b.Target(), expectedTarget)
	}
	if b.Runtime() == nil || b.NetworkPolicy() == nil || b.Credentials() == nil ||
		b.ModelGateway() == nil || b.Storage() == nil || b.Telemetry() == nil {
		t.Fatal("Backend must return non-nil implementations for all 6 sub-backends")
	}

	caps, err := b.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Backend.Capabilities(ctx) failed: %v", err)
	}
	if err := caps.Validate(); err != nil {
		t.Fatalf("Capabilities.Validate() failed: %v", err)
	}
	if caps.Target != expectedTarget {
		t.Fatalf("Capabilities.Target = %q, want %q", caps.Target, expectedTarget)
	}
	// Security invariant C-03: environment credentials must never coexist with memory snapshots.
	if caps.Credentials.SupportsMemorySnapshotWithEnv {
		t.Fatal("Capabilities.Credentials.SupportsMemorySnapshotWithEnv must always be false (C-03)")
	}
	if !caps.Isolation.VerifiedSandboxRuntime {
		t.Fatal("Capabilities.Isolation.VerifiedSandboxRuntime must be true (unsandboxed fallback forbidden)")
	}
	if !caps.Network.DefaultDeny {
		t.Fatal("Capabilities.Network.DefaultDeny must be true")
	}

	preflight, err := b.Runtime().Preflight(ctx)
	if err != nil {
		t.Fatalf("Runtime.Preflight(ctx) failed: %v", err)
	}
	if preflight.Target != expectedTarget {
		t.Fatalf("PreflightResult.Target = %q, want %q", preflight.Target, expectedTarget)
	}
	if !preflight.Ready {
		t.Fatalf("PreflightResult.Ready = false (failed required: %+v)", preflight.FailedRequired())
	}
	if failed := preflight.FailedRequired(); len(failed) > 0 {
		t.Fatalf("PreflightResult has failed required checks: %+v", failed)
	}
}

func runLifecycleCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget, skipSuspendResume bool) {
	t.Helper()

	oc, desired := CanonicalPortableIntent(t, "conformance-lifecycle", target)
	ref := backend.WorkloadRefFromIntent(desired)
	opts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentRuntime),
	}

	st, err := b.Runtime().Ensure(ctx, desired, opts)
	if err != nil {
		t.Fatalf("Runtime.Ensure failed: %v", err)
	}
	assertRuntimeRunningAndReady(t, st, ref, desired.Generation)

	observed, err := b.Runtime().Status(ctx, ref)
	if err != nil {
		t.Fatalf("Runtime.Status after Ensure failed: %v", err)
	}
	assertRuntimeRunningAndReady(t, observed, ref, desired.Generation)

	// Idempotent re-Ensure at the same generation.
	stAgain, err := b.Runtime().Ensure(ctx, desired, opts)
	if err != nil {
		t.Fatalf("idempotent Runtime.Ensure failed: %v", err)
	}
	assertRuntimeRunningAndReady(t, stAgain, ref, desired.Generation)

	if !skipSuspendResume {
		caps, err := b.Capabilities(ctx)
		if err != nil {
			t.Fatalf("Backend.Capabilities failed: %v", err)
		}
		suspended, suspendErr := b.Runtime().Suspend(ctx, ref)
		if caps.Scale.SupportsIdleSuspend {
			if suspendErr != nil {
				t.Fatalf("Runtime.Suspend failed despite SupportsIdleSuspend=true: %v", suspendErr)
			}
			if suspended.State != backend.WorkloadStateSuspended {
				t.Fatalf("Runtime.Suspend state = %q, want %q", suspended.State, backend.WorkloadStateSuspended)
			}
			resumed, resumeErr := b.Runtime().Resume(ctx, ref)
			if resumeErr != nil {
				t.Fatalf("Runtime.Resume failed despite SupportsIdleSuspend=true: %v", resumeErr)
			}
			assertRuntimeRunningAndReady(t, resumed, ref, desired.Generation)
		} else {
			if !errors.Is(suspendErr, backend.ErrCapabilityUnsupported) || !errors.Is(suspendErr, intent.ErrCapability) {
				t.Fatalf("Runtime.Suspend when SupportsIdleSuspend=false returned %v, want ErrCapabilityUnsupported/intent.ErrCapability", suspendErr)
			}
			_, resumeErr := b.Runtime().Resume(ctx, ref)
			if !errors.Is(resumeErr, backend.ErrCapabilityUnsupported) || !errors.Is(resumeErr, intent.ErrCapability) {
				t.Fatalf("Runtime.Resume when SupportsIdleSuspend=false returned %v, want ErrCapabilityUnsupported/intent.ErrCapability", resumeErr)
			}
		}
	}

	if err := b.Runtime().Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Runtime.Delete failed: %v", err)
	}

	afterDel, statusErr := b.Runtime().Status(ctx, ref)
	if statusErr == nil && afterDel.State != backend.WorkloadStateNotFound {
		t.Fatalf("Runtime.Status after Delete returned state=%q without ErrNotFound", afterDel.State)
	}
	if statusErr != nil && !errors.Is(statusErr, backend.ErrNotFound) {
		t.Fatalf("Runtime.Status after Delete returned unexpected error: %v (want ErrNotFound)", statusErr)
	}

	// Idempotent re-Delete must succeed cleanly.
	if err := b.Runtime().Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent Runtime.Delete failed: %v", err)
	}
}

func assertRuntimeRunningAndReady(t *testing.T, st backend.RuntimeStatus, ref backend.WorkloadRef, gen int64) {
	t.Helper()
	if st.Ref.Key() != ref.Key() {
		t.Fatalf("RuntimeStatus.Ref = %q, want %q", st.Ref.Key(), ref.Key())
	}
	if st.State != backend.WorkloadStateRunning {
		t.Fatalf("RuntimeStatus.State = %q, want %q", st.State, backend.WorkloadStateRunning)
	}
	if !st.Ready {
		t.Fatal("RuntimeStatus.Ready = false, want true")
	}
	if !st.SandboxVerified {
		t.Fatal("RuntimeStatus.SandboxVerified = false, want true")
	}
	if st.ObservedGeneration != gen {
		t.Fatalf("RuntimeStatus.ObservedGeneration = %d, want %d", st.ObservedGeneration, gen)
	}
}

func runNetworkPolicyCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	oc, desired := CanonicalPortableIntent(t, "conformance-network", target)
	ref := backend.WorkloadRefFromIntent(desired)
	opts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentNetworkPolicy),
	}

	applied, err := b.NetworkPolicy().ApplyPolicy(ctx, desired, opts)
	if err != nil {
		t.Fatalf("NetworkPolicy.ApplyPolicy failed: %v", err)
	}
	assertPolicyEnforced(t, applied, len(desired.Network.Allow), desired.Generation)

	verified, err := b.NetworkPolicy().VerifyEnforcement(ctx, ref)
	if err != nil {
		t.Fatalf("NetworkPolicy.VerifyEnforcement failed: %v", err)
	}
	assertPolicyEnforced(t, verified, len(desired.Network.Allow), desired.Generation)

	if err := b.NetworkPolicy().DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("NetworkPolicy.DeletePolicy failed: %v", err)
	}
	// Idempotent second DeletePolicy.
	if err := b.NetworkPolicy().DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent NetworkPolicy.DeletePolicy failed: %v", err)
	}
}

func assertPolicyEnforced(t *testing.T, st backend.PolicyStatus, wantAllowed int, wantGen int64) {
	t.Helper()
	if !st.Enforced {
		t.Fatal("PolicyStatus.Enforced = false, want true")
	}
	if !st.DefaultDenyVerified {
		t.Fatal("PolicyStatus.DefaultDenyVerified = false, want true")
	}
	if !st.Converged {
		t.Fatal("PolicyStatus.Converged = false, want true")
	}
	if st.AllowedRuleCount != wantAllowed {
		t.Fatalf("PolicyStatus.AllowedRuleCount = %d, want %d", st.AllowedRuleCount, wantAllowed)
	}
	if st.ObservedGeneration != wantGen {
		t.Fatalf("PolicyStatus.ObservedGeneration = %d, want %d", st.ObservedGeneration, wantGen)
	}
}

func runCredentialsCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	oc, desired := CanonicalPortableIntent(t, "conformance-credentials", target)
	ref := backend.WorkloadRefFromIntent(desired)
	opts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentCredentials),
	}

	if err := b.Credentials().ValidateSources(ctx, desired); err != nil {
		t.Fatalf("Credentials.ValidateSources failed: %v", err)
	}

	credStatus, err := b.Credentials().BindCredentials(ctx, desired, opts)
	if err != nil {
		t.Fatalf("Credentials.BindCredentials failed: %v", err)
	}
	if !credStatus.Mediated {
		t.Fatal("CredentialStatus.Mediated = false, want true for mediated+gateway credentials")
	}
	if credStatus.UnsafeEnvActive {
		t.Fatal("CredentialStatus.UnsafeEnvActive = true, want false")
	}
	if !credStatus.ValidatedSources {
		t.Fatal("CredentialStatus.ValidatedSources = false, want true")
	}
	if credStatus.BoundCount != len(desired.Credentials) {
		t.Fatalf("CredentialStatus.BoundCount = %d, want %d", credStatus.BoundCount, len(desired.Credentials))
	}
	if credStatus.GatewayBoundCount != 1 {
		t.Fatalf("CredentialStatus.GatewayBoundCount = %d, want 1", credStatus.GatewayBoundCount)
	}
	if credStatus.ObservedGeneration != desired.Generation {
		t.Fatalf("CredentialStatus.ObservedGeneration = %d, want %d", credStatus.ObservedGeneration, desired.Generation)
	}

	if err := b.Credentials().UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Credentials.UnbindCredentials failed: %v", err)
	}
	// Idempotent re-UnbindCredentials.
	if err := b.Credentials().UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent Credentials.UnbindCredentials failed: %v", err)
	}
}

func runModelGatewayCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	oc, desired := CanonicalPortableIntent(t, "conformance-gateway", target)
	ref := backend.WorkloadRefFromIntent(desired)
	opts := backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentModelGateway),
	}

	gwStatus, err := b.ModelGateway().ReconcileGateway(ctx, desired, opts)
	if err != nil {
		t.Fatalf("ModelGateway.ReconcileGateway failed: %v", err)
	}
	assertGatewayHealthy(t, gwStatus, desired.Model.Provider, desired.Generation)

	observed, err := b.ModelGateway().GatewayStatus(ctx, ref)
	if err != nil {
		t.Fatalf("ModelGateway.GatewayStatus failed: %v", err)
	}
	assertGatewayHealthy(t, observed, desired.Model.Provider, desired.Generation)

	if err := b.ModelGateway().DeleteGateway(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("ModelGateway.DeleteGateway failed: %v", err)
	}
	if err := b.ModelGateway().DeleteGateway(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent ModelGateway.DeleteGateway failed: %v", err)
	}
}

func assertGatewayHealthy(t *testing.T, st backend.GatewayStatus, wantProvider intent.ModelProvider, wantGen int64) {
	t.Helper()
	if !st.Ready {
		t.Fatal("GatewayStatus.Ready = false, want true")
	}
	if !st.StrictAuthVerified {
		t.Fatal("GatewayStatus.StrictAuthVerified = false, want true (C-07)")
	}
	if !st.DirectEgressBlocked {
		t.Fatal("GatewayStatus.DirectEgressBlocked = false, want true (C-02)")
	}
	if st.Provider != wantProvider {
		t.Fatalf("GatewayStatus.Provider = %q, want %q", st.Provider, wantProvider)
	}
	if strings.TrimSpace(st.Endpoint) == "" {
		t.Fatal("GatewayStatus.Endpoint must be non-empty")
	}
	if st.ObservedGeneration != wantGen {
		t.Fatalf("GatewayStatus.ObservedGeneration = %d, want %d", st.ObservedGeneration, wantGen)
	}
}

func runStorageCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	// 1. Retention = retain
	ocRetain, retainIntent := CanonicalPortableIntent(t, "conformance-storage-retain", target)
	retainIntent.Persistence.Retention = intent.RetentionRetain
	retainRef := backend.WorkloadRefFromIntent(retainIntent)

	stRetain, err := b.Storage().EnsureStorage(ctx, retainIntent, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(ocRetain), backend.ComponentStorage),
	})
	if err != nil {
		t.Fatalf("Storage.EnsureStorage (retain) failed: %v", err)
	}
	if !stRetain.Ready {
		t.Fatal("StorageStatus.Ready = false, want true")
	}
	if !stRetain.ZeroSecretsVerified {
		t.Fatal("StorageStatus.ZeroSecretsVerified = false, want true (C-04)")
	}
	if !isValidDurabilityTier(stRetain.DurabilityTier) {
		t.Fatalf("StorageStatus.DurabilityTier = %q, want valid non-empty durability tier", stRetain.DurabilityTier)
	}

	tier, err := b.Storage().DurabilityTier(ctx, retainRef)
	if err != nil {
		t.Fatalf("Storage.DurabilityTier failed: %v", err)
	}
	if tier != stRetain.DurabilityTier {
		t.Fatalf("Storage.DurabilityTier() = %q, want %q", tier, stRetain.DurabilityTier)
	}

	retainFlag := true
	if err := b.Storage().DeleteStorage(ctx, retainRef, backend.DeleteOptions{RetainStorage: &retainFlag}); err != nil {
		t.Fatalf("Storage.DeleteStorage with RetainStorage=true failed: %v", err)
	}
	// When retained, DurabilityTier should still be queryable.
	if _, err := b.Storage().DurabilityTier(ctx, retainRef); err != nil {
		t.Fatalf("Storage.DurabilityTier after RetainStorage=true delete failed: %v", err)
	}
	// Clean up retained storage explicitly with RetainStorage=false.
	deleteFlag := false
	if err := b.Storage().DeleteStorage(ctx, retainRef, backend.DeleteOptions{RetainStorage: &deleteFlag}); err != nil {
		t.Fatalf("Storage.DeleteStorage cleanup with RetainStorage=false failed: %v", err)
	}

	// 2. Retention = delete
	ocDel := CanonicalPortableOpenClaw("conformance-storage-delete", target)
	ocDel.Spec.Persistence.Retention = v1alpha1.RetentionPolicyDelete
	deleteIntent, err := intent.Normalize(ocDel)
	if err != nil {
		t.Fatalf("normalize delete storage intent: %v", err)
	}
	deleteRef := backend.WorkloadRefFromIntent(deleteIntent)

	stDel, err := b.Storage().EnsureStorage(ctx, deleteIntent, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(ocDel), backend.ComponentStorage),
	})
	if err != nil {
		t.Fatalf("Storage.EnsureStorage (delete) failed: %v", err)
	}
	if stDel.Retention != intent.RetentionDelete {
		t.Fatalf("StorageStatus.Retention = %q, want %q", stDel.Retention, intent.RetentionDelete)
	}
	if err := b.Storage().DeleteStorage(ctx, deleteRef, backend.DeleteOptions{RetainStorage: &deleteFlag}); err != nil {
		t.Fatalf("Storage.DeleteStorage (delete policy) failed: %v", err)
	}
	if _, err := b.Storage().DurabilityTier(ctx, deleteRef); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("Storage.DurabilityTier after DeleteStorage(RetainStorage=false) = %v, want ErrNotFound", err)
	}
	// Idempotent second DeleteStorage.
	if err := b.Storage().DeleteStorage(ctx, deleteRef, backend.DeleteOptions{RetainStorage: &deleteFlag}); err != nil {
		t.Fatalf("idempotent Storage.DeleteStorage failed: %v", err)
	}
}

func isValidDurabilityTier(tier v1alpha1.DurabilityTier) bool {
	switch tier {
	case v1alpha1.DurabilityTierExternalStorage,
		v1alpha1.DurabilityTierSyncCheckpoint,
		v1alpha1.DurabilityTierEphemeral:
		return true
	default:
		return false
	}
}

func runTelemetryCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	oc, desired := CanonicalPortableIntent(t, "conformance-telemetry", target)
	ref := backend.WorkloadRefFromIntent(desired)
	cfg := backend.TelemetryConfig{
		Enabled:        true,
		Endpoint:       "http://otel-collector.observability:4317",
		Protocol:       "grpc",
		ServiceName:    ref.Name,
		ResourceAttrs:  map[string]string{"openclaw.target": string(target)},
		TracesEnabled:  true,
		MetricsEnabled: true,
		LogsEnabled:    true,
	}

	telStatus, err := b.Telemetry().ConfigureTelemetry(ctx, desired, cfg, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(oc), backend.ComponentTelemetry),
	})
	if err != nil {
		t.Fatalf("Telemetry.ConfigureTelemetry failed: %v", err)
	}
	if !telStatus.Configured {
		t.Fatal("TelemetryStatus.Configured = false, want true")
	}
	if telStatus.Endpoint != cfg.Endpoint {
		t.Fatalf("TelemetryStatus.Endpoint = %q, want %q", telStatus.Endpoint, cfg.Endpoint)
	}

	if err := b.Telemetry().DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Telemetry.DeleteTelemetry failed: %v", err)
	}
	if err := b.Telemetry().DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent Telemetry.DeleteTelemetry failed: %v", err)
	}
}

func runFailClosedCapabilityNegotiationCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	// 1. Portable intent compiles and passes capability negotiation on any compliant backend.
	_, portableIntent := CanonicalPortableIntent(t, "conformance-negotiate-ok", target)
	comp := compiler.NewCompiler()
	plan, err := comp.Compile(portableIntent)
	if err != nil {
		t.Fatalf("compiler.Compile(portableIntent) failed: %v", err)
	}
	if err := capability.Negotiate(ctx, b, plan); err != nil {
		t.Fatalf("capability.Negotiate(portablePlan) failed: %v", err)
	}

	// 2. Non-portable network.extensions on kubernetes target fails closed during normalization
	// with intent.ErrCapability, and a plan requiring unsupported capabilities fails closed
	// during capability negotiation with intent.ErrCapability / backend.ErrCapabilityUnsupported.
	ocWithExt := CanonicalPortableOpenClaw("conformance-nonportable-ext", intent.TargetKubernetes)
	ocWithExt.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{
		CIDRs: []string{"10.0.0.0/8"},
	}
	_, normErr := intent.Normalize(ocWithExt)
	if normErr == nil {
		t.Fatal("expected intent.Normalize with network.extensions on kubernetes to fail closed, got nil")
	}
	if !errors.Is(normErr, intent.ErrCapability) || !backend.IsFailClosed(normErr) {
		t.Fatalf("expected intent.ErrCapability fail-closed error for network.extensions on kubernetes, got: %v", normErr)
	}

	// 3. Plan requesting a capability beyond the backend's declared limits (e.g. MaxSessions exceeding limit
	// or mismatched target) fails closed in capability.Negotiate with intent.ErrCapability.
	caps, err := b.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Backend.Capabilities failed: %v", err)
	}
	excessIntent := *portableIntent
	if caps.Scale.MaxSessionsLimit > 0 {
		excessIntent.Scale.MaxSessions = caps.Scale.MaxSessionsLimit + 100
	} else {
		// If MaxSessionsLimit is 0, induce a capability mismatch via unsupported network extension against baseline caps.
		excessIntent.Network.Extensions = &intent.NetworkExtensionsIntent{
			CIDRs: []string{"10.240.0.0/16"},
		}
	}
	excessPlan, err := comp.Compile(&excessIntent)
	if err != nil {
		t.Fatalf("compiler.Compile(excessIntent) failed: %v", err)
	}

	// Validate against portable baseline capabilities where CIDRs=false and MaxSessionsLimit=100.
	baselineCaps := backend.PortableBaselineCapabilities(target)
	negErr := capability.ValidatePlanCapabilities(excessPlan, baselineCaps)
	if negErr == nil {
		t.Fatal("expected capability.ValidatePlanCapabilities to fail closed on unsupported plan requirements, got nil")
	}
	if !errors.Is(negErr, intent.ErrCapability) || !errors.Is(negErr, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected negotiation error to wrap intent.ErrCapability and backend.ErrCapabilityUnsupported, got: %v", negErr)
	}
	if !backend.IsFailClosed(negErr) {
		t.Fatalf("backend.IsFailClosed(%v) = false, want true", negErr)
	}
}

func runOwnershipAndCleanupCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	cleaner := ownership.NewCleaner()

	// 1. Cleanup with RetentionRetain retains storage while deleting all other components in reverse order.
	_, retainIntent := CanonicalPortableIntent(t, "conformance-cleanup-retain", target)
	retainIntent.Persistence.Retention = intent.RetentionRetain
	retainRef := backend.WorkloadRefFromIntent(retainIntent)
	provisionAllComponents(t, ctx, b, retainIntent)

	reportRetain, err := cleaner.Cleanup(ctx, b, retainRef, intent.RetentionRetain, ownership.CleanupPolicy{
		RetainStorage: true,
	})
	if err != nil {
		t.Fatalf("ownership.Cleaner.Cleanup (retain) failed: %v", err)
	}
	if !reportRetain.Complete() {
		t.Fatalf("CleanupReport.Complete() = false, errors: %+v", reportRetain.Errors)
	}
	wantDeletedRetain := []backend.Component{
		backend.ComponentTelemetry,
		backend.ComponentRuntime,
		backend.ComponentModelGateway,
		backend.ComponentCredentials,
		backend.ComponentNetworkPolicy,
	}
	if !slices.Equal(reportRetain.Deleted, wantDeletedRetain) {
		t.Fatalf("CleanupReport.Deleted (retain) = %v, want deterministic reverse order %v", reportRetain.Deleted, wantDeletedRetain)
	}
	if !slices.Equal(reportRetain.Retained, []backend.Component{backend.ComponentStorage}) {
		t.Fatalf("CleanupReport.Retained = %v, want [storage]", reportRetain.Retained)
	}
	if _, err := b.Storage().DurabilityTier(ctx, retainRef); err != nil {
		t.Fatalf("expected retained storage to remain present after Cleanup(RetainStorage=true), got: %v", err)
	}
	// Clean up the retained storage before proceeding.
	delFalse := false
	_ = b.Storage().DeleteStorage(ctx, retainRef, backend.DeleteOptions{RetainStorage: &delFalse})

	// 2. Cleanup with RetentionDelete removes all 6 components in deterministic reverse order.
	ocDel := CanonicalPortableOpenClaw("conformance-cleanup-delete", target)
	ocDel.Spec.Persistence.Retention = v1alpha1.RetentionPolicyDelete
	deleteIntent, err := intent.Normalize(ocDel)
	if err != nil {
		t.Fatalf("normalize delete cleanup intent: %v", err)
	}
	deleteRef := backend.WorkloadRefFromIntent(deleteIntent)
	provisionAllComponents(t, ctx, b, deleteIntent)

	reportDelete, err := cleaner.Cleanup(ctx, b, deleteRef, intent.RetentionDelete, ownership.CleanupPolicy{
		RetainStorage: false,
	})
	if err != nil {
		t.Fatalf("ownership.Cleaner.Cleanup (delete) failed: %v", err)
	}
	wantDeletedAll := []backend.Component{
		backend.ComponentTelemetry,
		backend.ComponentRuntime,
		backend.ComponentModelGateway,
		backend.ComponentCredentials,
		backend.ComponentNetworkPolicy,
		backend.ComponentStorage,
	}
	if !slices.Equal(reportDelete.Deleted, wantDeletedAll) {
		t.Fatalf("CleanupReport.Deleted (delete) = %v, want deterministic reverse order %v", reportDelete.Deleted, wantDeletedAll)
	}
	if len(reportDelete.Retained) != 0 {
		t.Fatalf("CleanupReport.Retained (delete) = %v, want empty", reportDelete.Retained)
	}
	if _, err := b.Storage().DurabilityTier(ctx, deleteRef); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("expected deleted storage to return ErrNotFound, got: %v", err)
	}
}

func provisionAllComponents(t *testing.T, ctx context.Context, b backend.Backend, in *intent.OpenClawIntent) {
	t.Helper()
	ref := backend.WorkloadRefFromIntent(in)
	owner := ownership.OwnerRef{
		Namespace:  ref.Namespace,
		Name:       ref.Name,
		UID:        "uid-" + ref.Name,
		Generation: ref.Generation,
		Target:     string(ref.Target),
	}
	if _, err := b.Storage().EnsureStorage(ctx, in, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(owner, backend.ComponentStorage),
	}); err != nil {
		t.Fatalf("provision EnsureStorage: %v", err)
	}
	if _, err := b.NetworkPolicy().ApplyPolicy(ctx, in, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(owner, backend.ComponentNetworkPolicy),
	}); err != nil {
		t.Fatalf("provision ApplyPolicy: %v", err)
	}
	if _, err := b.Credentials().BindCredentials(ctx, in, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(owner, backend.ComponentCredentials),
	}); err != nil {
		t.Fatalf("provision BindCredentials: %v", err)
	}
	if _, err := b.ModelGateway().ReconcileGateway(ctx, in, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(owner, backend.ComponentModelGateway),
	}); err != nil {
		t.Fatalf("provision ReconcileGateway: %v", err)
	}
	if _, err := b.Runtime().Ensure(ctx, in, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(owner, backend.ComponentRuntime),
	}); err != nil {
		t.Fatalf("provision Runtime.Ensure: %v", err)
	}
	if _, err := b.Telemetry().ConfigureTelemetry(ctx, in, backend.TelemetryConfig{
		Enabled:     true,
		Endpoint:    "http://otel:4317",
		Protocol:    "grpc",
		ServiceName: ref.Name,
	}, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(owner, backend.ComponentTelemetry),
	}); err != nil {
		t.Fatalf("provision ConfigureTelemetry: %v", err)
	}
}

func runStatusRollupCase(t *testing.T, ctx context.Context, b backend.Backend, target intent.RuntimeTarget) {
	t.Helper()

	now := metav1.NewTime(time.Unix(1700000000, 0).UTC())

	// 1. Mediated/gateway credentials produce Ready=True, CredentialsMediated=True, Phase=Ready.
	ocNormal, normIntent := CanonicalPortableIntent(t, "conformance-status-normal", target)
	normalRef := backend.WorkloadRefFromIntent(normIntent)
	defer func() {
		_, _ = ownership.NewCleaner().Cleanup(ctx, b, normalRef, intent.RetentionDelete, ownership.CleanupPolicy{})
	}()

	stObj := buildObservedOpenClawStatus(t, ctx, b, ocNormal, normIntent, now)
	readyCond, ok := status.GetCondition(&stObj, status.ConditionReady)
	if !ok || readyCond.Status != metav1.ConditionTrue {
		t.Fatalf("normal status Ready condition = %+v, want True", readyCond)
	}
	credCond, ok := status.GetCondition(&stObj, status.ConditionCredentialsMediated)
	if !ok || credCond.Status != metav1.ConditionTrue {
		t.Fatalf("normal status CredentialsMediated condition = %+v, want True", credCond)
	}
	if stObj.Phase != v1alpha1.OpenClawPhaseReady {
		t.Fatalf("normal status Phase = %q, want %q", stObj.Phase, v1alpha1.OpenClawPhaseReady)
	}

	// 2. Opted-in expose: env (with unsafeAllowEnv: true under sandboxed isolation) produces
	// CredentialsMediated=False (ReasonUnsafeEnvCredentialsActive), Ready=True, Phase=Degraded.
	ocUnsafe := CanonicalPortableOpenClaw("conformance-status-unsafe-env", target)
	ocUnsafe.Spec.Credentials["legacy"] = v1alpha1.CredentialSpec{
		Source: v1alpha1.CredentialSource{
			SecretRef: &v1alpha1.SecretKeyRef{
				Name: "legacy-secret",
				Key:  "token",
			},
		},
		Expose:         v1alpha1.CredentialExposeEnv,
		Env:            "LEGACY_TOKEN",
		UnsafeAllowEnv: true,
	}
	unsafeIntent, err := intent.Normalize(ocUnsafe)
	if err != nil {
		t.Fatalf("normalize unsafe env OpenClaw: %v", err)
	}
	unsafeRef := backend.WorkloadRefFromIntent(unsafeIntent)
	defer func() {
		_, _ = ownership.NewCleaner().Cleanup(ctx, b, unsafeRef, intent.RetentionDelete, ownership.CleanupPolicy{})
	}()

	unsafeStatus := buildObservedOpenClawStatus(t, ctx, b, ocUnsafe, unsafeIntent, now)
	unsafeCredCond, ok := status.GetCondition(&unsafeStatus, status.ConditionCredentialsMediated)
	if !ok || unsafeCredCond.Status != metav1.ConditionFalse || unsafeCredCond.Reason != status.ReasonUnsafeEnvCredentialsActive {
		t.Fatalf("unsafe env status CredentialsMediated = %+v, want False/%s", unsafeCredCond, status.ReasonUnsafeEnvCredentialsActive)
	}
	unsafeReadyCond, ok := status.GetCondition(&unsafeStatus, status.ConditionReady)
	if !ok || unsafeReadyCond.Status != metav1.ConditionTrue {
		t.Fatalf("unsafe env status Ready = %+v, want True", unsafeReadyCond)
	}
	if unsafeStatus.Phase != v1alpha1.OpenClawPhaseDegraded {
		t.Fatalf("unsafe env status Phase = %q, want %q", unsafeStatus.Phase, v1alpha1.OpenClawPhaseDegraded)
	}
}

func buildObservedOpenClawStatus(
	t *testing.T,
	ctx context.Context,
	b backend.Backend,
	oc *v1alpha1.OpenClaw,
	in *intent.OpenClawIntent,
	now metav1.Time,
) v1alpha1.OpenClawStatus {
	t.Helper()

	stOut := v1alpha1.OpenClawStatus{
		ObservedGeneration: in.Generation,
		Target:             v1alpha1.RuntimeTarget(in.Runtime.Target),
	}

	status.RecordCapabilityError(&stOut, nil, in.Generation, now)

	storageSt, err := b.Storage().EnsureStorage(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("StatusRollup EnsureStorage: %v", err)
	}
	stOut.DurabilityTier = storageSt.DurabilityTier
	storageReason := status.ReasonReady
	if storageSt.DegradedDurability {
		storageReason = status.ReasonDegradedDurability
	}
	status.SetCondition(&stOut, metav1.Condition{
		Type:               status.ConditionStorageReady,
		Status:             boolToConditionStatus(storageSt.Ready),
		ObservedGeneration: in.Generation,
		Reason:             storageReason,
		Message:            storageSt.Message,
	}, now)

	polSt, err := b.NetworkPolicy().ApplyPolicy(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("StatusRollup ApplyPolicy: %v", err)
	}
	status.SetCondition(&stOut, metav1.Condition{
		Type:               status.ConditionPolicyEnforced,
		Status:             boolToConditionStatus(polSt.Enforced && polSt.DefaultDenyVerified && polSt.Converged),
		ObservedGeneration: in.Generation,
		Reason:             status.ReasonReady,
		Message:            polSt.Message,
	}, now)

	credSt, err := b.Credentials().BindCredentials(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("StatusRollup BindCredentials: %v", err)
	}
	credCond := status.EvaluateCredentialsCondition(oc.Spec, in.Generation, now)
	if !credSt.Mediated && credSt.UnsafeEnvActive && credCond.Status != metav1.ConditionFalse {
		t.Fatal("EvaluateCredentialsCondition disagrees with CredentialStatus.UnsafeEnvActive")
	}
	status.SetCondition(&stOut, credCond, now)

	gwSt, err := b.ModelGateway().ReconcileGateway(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("StatusRollup ReconcileGateway: %v", err)
	}
	status.SetCondition(&stOut, metav1.Condition{
		Type:               status.ConditionModelGatewayReady,
		Status:             boolToConditionStatus(gwSt.Ready && gwSt.StrictAuthVerified && gwSt.DirectEgressBlocked),
		ObservedGeneration: in.Generation,
		Reason:             status.ReasonReady,
		Message:            gwSt.Message,
	}, now)

	rtSt, err := b.Runtime().Ensure(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("StatusRollup Runtime.Ensure: %v", err)
	}
	stOut.Endpoint = rtSt.Endpoint
	status.SetCondition(&stOut, metav1.Condition{
		Type:               status.ConditionSandboxVerified,
		Status:             boolToConditionStatus(rtSt.Ready && rtSt.SandboxVerified),
		ObservedGeneration: in.Generation,
		Reason:             status.ReasonReady,
		Message:            fmt.Sprintf("Sandbox verified (%s)", rtSt.Message),
	}, now)

	readyCond := status.ComputeReadyCondition(&stOut, in.Generation, now)
	status.SetCondition(&stOut, readyCond, now)
	stOut.Phase = status.ComputePhase(&stOut)
	return stOut
}

func boolToConditionStatus(ok bool) metav1.ConditionStatus {
	if ok {
		return metav1.ConditionTrue
	}
	return metav1.ConditionFalse
}
