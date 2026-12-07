package conformance_test

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/policy/capability"
	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve caller path")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestSharedPortableSuite_LocalAndKubernetesBackends(t *testing.T) {
	targets := []struct {
		target      intent.RuntimeTarget
		idleSuspend bool
	}{
		{target: intent.TargetLocal, idleSuspend: true},
		{target: intent.TargetKubernetes, idleSuspend: false},
	}

	for _, tc := range targets {
		tc := tc
		t.Run(string(tc.target), func(t *testing.T) {
			fake := conformance.NewFakeBackend(
				tc.target,
				conformance.WithIdleSuspendSupport(tc.idleSuspend),
			)
			cfg := conformance.SuiteConfig{
				Backend: fake,
				Target:  tc.target,
				TargetSpecific: []conformance.NamedCase{
					{
						Name:     "TargetIdentityAndCNICheck",
						Portable: false,
						Run: func(t *testing.T, ctx context.Context, b backend.Backend) {
							caps, err := b.Capabilities(ctx)
							if err != nil {
								t.Fatalf("Capabilities: %v", err)
							}
							wantCNI := tc.target == intent.TargetKubernetes
							if caps.Network.CNIEnforced != wantCNI {
								t.Fatalf("Capabilities.Network.CNIEnforced = %v, want %v", caps.Network.CNIEnforced, wantCNI)
							}
						},
					},
				},
			}

			conformance.RunPortableSuite(t, cfg)
			conformance.RunTargetSuite(t, cfg)
		})
	}
}

func TestCanonicalExamples_EndToEndThroughSharedPipelineAndFakeBackend(t *testing.T) {
	root := repoRoot(t)
	examples := []struct {
		name       string
		relPath    string
		wantTarget intent.RuntimeTarget
	}{
		{
			name:       "LocalCanonicalExample",
			relPath:    filepath.Join("examples", "kubeclaw.local.yaml"),
			wantTarget: intent.TargetLocal,
		},
		{
			name:       "ProductionCanonicalExample",
			relPath:    filepath.Join("examples", "kubeclaw.production.yaml"),
			wantTarget: intent.TargetKubernetes,
		},
	}

	comp := compiler.NewCompiler(compiler.WithTelemetry(backend.TelemetryConfig{
		Enabled:        true,
		Endpoint:       "http://otel-collector:4317",
		Protocol:       "grpc",
		TracesEnabled:  true,
		MetricsEnabled: true,
		LogsEnabled:    true,
	}))

	for _, ex := range examples {
		ex := ex
		t.Run(ex.name, func(t *testing.T) {
			ctx := context.Background()
			path := filepath.Join(root, ex.relPath)

			oc, err := configfile.LoadFile(path)
			if err != nil {
				t.Fatalf("configfile.LoadFile(%s) failed: %v", path, err)
			}

			norm, err := intent.Normalize(oc)
			if err != nil {
				t.Fatalf("intent.Normalize(%s) failed: %v", path, err)
			}
			if norm.Runtime.Target != ex.wantTarget {
				t.Fatalf("normalized target = %q, want %q", norm.Runtime.Target, ex.wantTarget)
			}

			applyPlan, err := comp.Compile(norm)
			if err != nil {
				t.Fatalf("compiler.Compile(%s) failed: %v", path, err)
			}

			fake := conformance.NewFakeBackend(ex.wantTarget)
			fake.SeedSecret("anthropic-api-key", "api-key", "REDACTED")
			fake.SeedSecret("github-token", "token", "REDACTED")

			if err := capability.Negotiate(ctx, fake, applyPlan); err != nil {
				t.Fatalf("capability.Negotiate(%s) failed: %v", path, err)
			}

			ref := backend.WorkloadRefFromIntent(norm)
			owner := ownership.OwnerRefFromOpenClaw(oc)
			if owner.Namespace == "" {
				owner.Namespace = "default"
			}
			if owner.UID == "" {
				owner.UID = "uid-" + oc.Name
			}

			// Execute compiled plan stages against FakeBackend in canonical apply order.
			for _, op := range applyPlan.Operations {
				opts := backend.ApplyOptions{
					OwnershipLabels: ownership.Labels(owner, op.Component),
				}
				switch op.Kind {
				case compiler.OperationEnsureStorage:
					if _, err := fake.Storage().EnsureStorage(ctx, norm, opts); err != nil {
						t.Fatalf("EnsureStorage failed: %v", err)
					}
				case compiler.OperationApplyNetworkPolicy:
					if _, err := fake.NetworkPolicy().ApplyPolicy(ctx, norm, opts); err != nil {
						t.Fatalf("ApplyPolicy failed: %v", err)
					}
				case compiler.OperationBindCredentials:
					if _, err := fake.Credentials().BindCredentials(ctx, norm, opts); err != nil {
						t.Fatalf("BindCredentials failed: %v", err)
					}
				case compiler.OperationReconcileModelGateway:
					if _, err := fake.ModelGateway().ReconcileGateway(ctx, norm, opts); err != nil {
						t.Fatalf("ReconcileGateway failed: %v", err)
					}
				case compiler.OperationEnsureRuntime:
					if _, err := fake.Runtime().Ensure(ctx, norm, opts); err != nil {
						t.Fatalf("Runtime.Ensure failed: %v", err)
					}
				case compiler.OperationConfigureTelemetry:
					if _, err := fake.Telemetry().ConfigureTelemetry(ctx, norm, op.Spec.Telemetry.Config, opts); err != nil {
						t.Fatalf("ConfigureTelemetry failed: %v", err)
					}
				default:
					t.Fatalf("unexpected operation kind %q in apply plan", op.Kind)
				}
			}

			rtStatus, err := fake.Runtime().Status(ctx, ref)
			if err != nil {
				t.Fatalf("Runtime.Status failed: %v", err)
			}
			if !rtStatus.Ready || !rtStatus.SandboxVerified {
				t.Fatalf("unexpected Runtime.Status: %+v", rtStatus)
			}

			// Verify promotion parity: switching target between local and kubernetes on the
			// portable example succeeds without rewriting policy, credentials, model, or storage.
			otherTarget := v1alpha1.RuntimeTargetKubernetes
			if ex.wantTarget == intent.TargetKubernetes {
				otherTarget = v1alpha1.RuntimeTargetLocal
			}
			promoted, err := configfile.WithTarget(oc, otherTarget)
			if err != nil {
				t.Fatalf("configfile.WithTarget(%s -> %s) failed: %v", ex.wantTarget, otherTarget, err)
			}
			promotedIntent, err := intent.Normalize(promoted)
			if err != nil {
				t.Fatalf("intent.Normalize(promoted) failed: %v", err)
			}
			promotedPlan, err := comp.Compile(promotedIntent)
			if err != nil {
				t.Fatalf("compiler.Compile(promoted) failed: %v", err)
			}
			otherFake := conformance.NewFakeBackend(intent.RuntimeTarget(otherTarget))
			if err := capability.Negotiate(ctx, otherFake, promotedPlan); err != nil {
				t.Fatalf("capability.Negotiate(promoted) failed: %v", err)
			}

			// Verify non-portable extension promotion to kubernetes fails closed.
			withExt := oc.DeepCopy()
			withExt.Spec.Runtime.Target = v1alpha1.RuntimeTargetKubernetes
			withExt.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{
				CIDRs: []string{"192.168.1.0/24"},
			}
			if _, err := intent.Normalize(withExt); !errors.Is(err, intent.ErrCapability) {
				t.Fatalf("expected Normalize(extensions -> kubernetes) to fail closed with intent.ErrCapability, got: %v", err)
			}

			// Verify reverse-order teardown preserves storage when retention=retain.
			report, err := ownership.NewCleaner().Cleanup(ctx, fake, ref, norm.Persistence.Retention, ownership.CleanupPolicy{
				RetainStorage: true,
			})
			if err != nil {
				t.Fatalf("Cleaner.Cleanup failed: %v", err)
			}
			if !report.Complete() || !fake.HasStorage(ref) {
				t.Fatalf("expected retained storage after cleanup; report=%+v, hasStorage=%v", report, fake.HasStorage(ref))
			}
		})
	}
}
