package suspend_resume

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/oce"
	oceprod "github.com/iMerica/kubeclaw/internal/oce/production"
)

func TestW14P05OCELifecycleStormAndOverhead(t *testing.T) {
	ctx := context.Background()
	fb := conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(true))
	drv, err := oceprod.NewSubstrateComputeDriver(fb)
	if err != nil {
		t.Fatalf("NewSubstrateComputeDriver: %v", err)
	}

	const tenants = 5
	const agentsPerTenant = 10
	for i := 0; i < tenants; i++ {
		_ = drv.EnsureNamespace(ctx, "inst-storm", fmt.Sprintf("tenant-%d", i))
	}

	start := time.Now()
	var wg sync.WaitGroup
	errCh := make(chan error, tenants*agentsPerTenant)

	for ti := 0; ti < tenants; ti++ {
		for ai := 0; ai < agentsPerTenant; ai++ {
			wg.Add(1)
			go func(tenantIdx, agentIdx int) {
				defer wg.Done()
				in := &intent.OpenClawIntent{
					Namespace:   fmt.Sprintf("tenant-%d", tenantIdx),
					Name:        fmt.Sprintf("agent-%d", agentIdx),
					Runtime:     intent.RuntimeIntent{Target: intent.TargetKubernetes},
					Isolation:   intent.IsolationIntent{Level: "sandboxed"},
					Model:       intent.ModelIntent{Provider: "anthropic", Model: "claude-sonnet"},
					Network:     intent.NetworkIntent{Default: "deny"},
					Persistence: intent.PersistenceIntent{Enabled: true},
				}
				g, err := oce.TranslateIntent("inst-storm", in)
				if err != nil {
					errCh <- err
					return
				}
				if _, _, err := drv.PrepareRevision(ctx, g, in, "storm-1", 1); err != nil {
					errCh <- err
					return
				}
				if _, err := drv.SuspendRevision(ctx, g.Revision.Identity); err != nil {
					errCh <- err
					return
				}
				if _, err := drv.ResumeRevision(ctx, g.Revision.Identity); err != nil {
					errCh <- err
					return
				}
				if err := drv.RetireRevision(ctx, g.Revision.Identity, false); err != nil {
					errCh <- err
					return
				}
			}(ti, ai)
		}
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("storm worker failed: %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("OCE storm: %d agents x (translate+activate+suspend+resume+retire) completed in %s", tenants*agentsPerTenant, elapsed)
}
