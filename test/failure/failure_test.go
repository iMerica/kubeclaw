package failure

import (
	"context"
	"errors"
	"testing"
)

func TestFailureInjection_AllComponents(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name               string
		component          Component
		checkWhileDown     func(t *testing.T, c *PlatformCluster)
		expectReconcileInc bool
		expectReschedInc   bool
	}{
		{
			name:               "ControllerKill_RetryableAndPolicyHolds",
			component:          ComponentController,
			expectReconcileInc: true,
			checkWhileDown: func(t *testing.T, c *PlatformCluster) {
				if err := c.ReconcileIntent(ctx); !errors.Is(err, ErrRetryableControlPlane) {
					t.Fatalf("ReconcileIntent = %v, want %v", err, ErrRetryableControlPlane)
				}
				// Existing policy enforcement and workload state continue unaffected.
				if err := c.CheckEgress(ctx, "evil.example.com"); err == nil {
					t.Fatal("default-deny egress weakened while controller was down")
				}
				if got, err := c.ReadDurable(ctx, "session-1"); err != nil || got != "durable-payload" {
					t.Fatalf("ReadDurable while controller down = (%q, %v), want durable-payload", got, err)
				}
			},
		},
		{
			name:             "RuntimeWorkerKill_RetryableAndDurableSurvives",
			component:        ComponentRuntimeWorker,
			expectReschedInc: true,
			checkWhileDown: func(t *testing.T, c *PlatformCluster) {
				if _, err := c.ReadDurable(ctx, "session-1"); !errors.Is(err, ErrRetryableCompute) {
					t.Fatalf("ReadDurable = %v, want %v", err, ErrRetryableCompute)
				}
			},
		},
		{
			name:             "NodeKill_ReschedulesAndDurableSurvives",
			component:        ComponentNode,
			expectReschedInc: true,
			checkWhileDown: func(t *testing.T, c *PlatformCluster) {
				if err := c.WriteDurable(ctx, "session-2", "x"); !errors.Is(err, ErrRetryableCompute) {
					t.Fatalf("WriteDurable = %v, want %v", err, ErrRetryableCompute)
				}
			},
		},
		{
			name:      "EgressEnforcerKill_FailsClosed",
			component: ComponentEgressEnforcer,
			checkWhileDown: func(t *testing.T, c *PlatformCluster) {
				// Even previously allowed hosts MUST be denied when egress enforcer is down.
				if err := c.CheckEgress(ctx, "api.github.com"); !errors.Is(err, ErrEgressDeniedFailClosed) {
					t.Fatalf("CheckEgress(allowed) = %v, want %v", err, ErrEgressDeniedFailClosed)
				}
				if _, err := c.FetchCredential(ctx, "github", "api.github.com"); !errors.Is(err, ErrEgressDeniedFailClosed) {
					t.Fatalf("FetchCredential = %v, want %v", err, ErrEgressDeniedFailClosed)
				}
			},
		},
		{
			name:      "CredentialProviderKill_FailsClosed",
			component: ComponentCredentialProvider,
			checkWhileDown: func(t *testing.T, c *PlatformCluster) {
				if _, err := c.FetchCredential(ctx, "github", "api.github.com"); !errors.Is(err, ErrCredentialFailClosed) {
					t.Fatalf("FetchCredential = %v, want %v", err, ErrCredentialFailClosed)
				}
			},
		},
		{
			name:      "ModelGatewayKill_FailsClosedNoDirectFallback",
			component: ComponentModelGateway,
			checkWhileDown: func(t *testing.T, c *PlatformCluster) {
				if err := c.CallModel(ctx, "claude-sonnet"); !errors.Is(err, ErrModelGatewayFailClosed) {
					t.Fatalf("CallModel = %v, want %v", err, ErrModelGatewayFailClosed)
				}
				// Direct provider egress must remain denied.
				if err := c.CheckEgress(ctx, "api.anthropic.com"); err == nil {
					t.Fatal("direct provider egress allowed while model gateway was down")
				}
			},
		},
	}

	if len(cases) != len(AllComponents()) {
		t.Fatalf("test cases (%d) must cover all %d required components", len(cases), len(AllComponents()))
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cluster := NewPlatformCluster([]string{"api.github.com"})
			if err := cluster.WriteDurable(ctx, "session-1", "durable-payload"); err != nil {
				t.Fatalf("seed durable state: %v", err)
			}

			recBefore, resBefore := cluster.RecoveryCounts()
			cluster.Kill(tc.component)

			// Verify documented fail-closed or retryable behavior while down.
			tc.checkWhileDown(t, cluster)

			// Restore and verify automated recovery + intact durable state + intact security.
			cluster.Restore(tc.component)
			recAfter, resAfter := cluster.RecoveryCounts()
			if tc.expectReconcileInc && recAfter <= recBefore {
				t.Fatalf("expected automated controller reconcile on restore of %s", tc.component)
			}
			if tc.expectReschedInc && resAfter <= resBefore {
				t.Fatalf("expected automated reschedule on restore of %s", tc.component)
			}

			got, err := cluster.ReadDurable(ctx, "session-1")
			if err != nil || got != "durable-payload" {
				t.Fatalf("durable state after recovery = (%q, %v), want durable-payload", got, err)
			}
			if err := cluster.CheckEgress(ctx, "api.github.com"); err != nil {
				t.Fatalf("allowed egress failed after recovery: %v", err)
			}
			if err := cluster.CheckEgress(ctx, "evil.example.com"); err == nil {
				t.Fatal("disallowed egress succeeded after recovery")
			}
			if _, err := cluster.FetchCredential(ctx, "github", "api.github.com"); err != nil {
				t.Fatalf("credential mediation failed after recovery: %v", err)
			}
			if err := cluster.CallModel(ctx, "claude-sonnet"); err != nil {
				t.Fatalf("model gateway failed after recovery: %v", err)
			}
		})
	}
}
