package conformance_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/policy/capability"
	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestPortableSuite_FakeBackend_Local(t *testing.T) {
	b := conformance.NewFakeBackend(intent.TargetLocal, conformance.WithIdleSuspendSupport(true))
	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: b,
		Target:  intent.TargetLocal,
	})
}

func TestPortableSuite_FakeBackend_Kubernetes(t *testing.T) {
	b := conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(false))
	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: b,
		Target:  intent.TargetKubernetes,
	})
}

func TestTargetSuite_SeparationFromPortableSuite(t *testing.T) {
	b := conformance.NewFakeBackend(intent.TargetLocal)
	var targetHookRan bool

	cfg := conformance.SuiteConfig{
		Backend: b,
		Target:  intent.TargetLocal,
		TargetSpecific: []conformance.NamedCase{
			{
				Name:     "LocalDockerSandboxCustomCheck",
				Portable: false,
				Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
					targetHookRan = true
					if b.Target() != intent.TargetLocal {
						t.Fatalf("expected target local, got %s", b.Target())
					}
					caps, err := b.Capabilities(ctx)
					if err != nil {
						t.Fatalf("Capabilities: %v", err)
					}
					if !caps.Network.HTTPConstraints {
						t.Fatal("expected local target hook to see HTTPConstraints=true")
					}
				},
			},
		},
	}

	conformance.RunPortableSuite(t, cfg)
	if targetHookRan {
		t.Fatal("RunPortableSuite must not execute TargetSpecific cases")
	}

	conformance.RunTargetSuite(t, cfg)
	if !targetHookRan {
		t.Fatal("RunTargetSuite did not execute TargetSpecific case")
	}
}

func TestFakeBackend_RegistryAndConcurrency(t *testing.T) {
	reg := backend.NewRegistry()
	localBackend := conformance.NewFakeBackend(intent.TargetLocal)
	k8sBackend := conformance.NewFakeBackend(intent.TargetKubernetes)

	if err := reg.Register(localBackend); err != nil {
		t.Fatalf("Register(localBackend) failed: %v", err)
	}
	if err := reg.Register(k8sBackend); err != nil {
		t.Fatalf("Register(k8sBackend) failed: %v", err)
	}

	// Exercise concurrent operations on FakeBackend with -race.
	ctx := context.Background()
	_, desired := conformance.CanonicalPortableIntent(t, "concurrent-workload", intent.TargetLocal)
	ref := backend.WorkloadRefFromIntent(desired)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = localBackend.Capabilities(ctx)
			_, _ = localBackend.Runtime().Preflight(ctx)
			_, _ = localBackend.Storage().EnsureStorage(ctx, desired, backend.ApplyOptions{})
			_, _ = localBackend.NetworkPolicy().ApplyPolicy(ctx, desired, backend.ApplyOptions{})
			_, _ = localBackend.Credentials().BindCredentials(ctx, desired, backend.ApplyOptions{})
			_, _ = localBackend.ModelGateway().ReconcileGateway(ctx, desired, backend.ApplyOptions{})
			_, _ = localBackend.Runtime().Ensure(ctx, desired, backend.ApplyOptions{})
			_, _ = localBackend.Runtime().Status(ctx, ref)
			_ = localBackend.History()
		}()
	}
	wg.Wait()
}

func TestFakeBackend_FaultInjectionAndFailClosedInvariants(t *testing.T) {
	ctx := context.Background()

	// 1. Fault injection hooks propagate structured errors.
	injectedErr := backend.NewError(
		intent.TargetKubernetes,
		backend.ComponentPreflight,
		backend.ErrorCodeBackendUnavailable,
		"cluster API unreachable",
		"check kubeconfig",
		backend.ErrBackendUnavailable,
	)
	b := conformance.NewFakeBackend(
		intent.TargetKubernetes,
		conformance.WithFaults(conformance.FakeFaults{
			PreflightErr: injectedErr,
		}),
	)
	if _, err := b.Runtime().Preflight(ctx); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("Preflight with fault hook returned %v, want ErrBackendUnavailable", err)
	}

	// 2. Unverified sandbox runtime fails closed on Runtime.Ensure (no unsandboxed fallback).
	unverifiedCaps := backend.PortableBaselineCapabilities(intent.TargetLocal)
	unverifiedCaps.Isolation.VerifiedSandboxRuntime = false
	bUnverified := conformance.NewFakeBackend(
		intent.TargetLocal,
		conformance.WithFakeCapabilities(unverifiedCaps),
	)
	_, desired := conformance.CanonicalPortableIntent(t, "fail-closed-sandbox", intent.TargetLocal)
	if _, err := bUnverified.Runtime().Ensure(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("Ensure with VerifiedSandboxRuntime=false returned %v, want ErrCapabilityUnsupported", err)
	}

	// 3. Seeded secret store fails closed when a referenced secret is missing.
	bSecrets := conformance.NewFakeBackend(intent.TargetLocal)
	bSecrets.SeedSecret("anthropic-api-key", "api-key", "REDACTED")
	// github-token is intentionally omitted.
	if err := bSecrets.Credentials().ValidateSources(ctx, desired); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("ValidateSources with missing secret returned %v, want ErrNotFound", err)
	}
	bSecrets.SeedSecret("github-token", "token", "REDACTED")
	if err := bSecrets.Credentials().ValidateSources(ctx, desired); err != nil {
		t.Fatalf("ValidateSources with all secrets seeded failed: %v", err)
	}

	// 4. Capabilities with SupportsMemorySnapshotWithEnv=true fails closed in capability negotiation (C-03).
	badCaps := backend.PortableBaselineCapabilities(intent.TargetLocal)
	badCaps.Credentials.SupportsMemorySnapshotWithEnv = true
	bBadCaps := conformance.NewFakeBackend(intent.TargetLocal, conformance.WithFakeCapabilities(badCaps))
	plan, err := compiler.NewCompiler().Compile(desired)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if err := capability.Negotiate(ctx, bBadCaps, plan); !errors.Is(err, intent.ErrCapability) {
		t.Fatalf("Negotiate with SupportsMemorySnapshotWithEnv=true returned %v, want intent.ErrCapability", err)
	}

	// 5. Durability tier override is reflected in EnsureStorage and DurabilityTier.
	bSyncTier := conformance.NewFakeBackend(
		intent.TargetLocal,
		conformance.WithDurabilityTier(v1alpha1.DurabilityTierSyncCheckpoint),
	)
	st, err := bSyncTier.Storage().EnsureStorage(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("EnsureStorage failed: %v", err)
	}
	if st.DurabilityTier != v1alpha1.DurabilityTierSyncCheckpoint {
		t.Fatalf("EnsureStorage DurabilityTier = %q, want %q", st.DurabilityTier, v1alpha1.DurabilityTierSyncCheckpoint)
	}
}
