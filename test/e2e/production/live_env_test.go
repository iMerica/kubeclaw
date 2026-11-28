package production

import (
	"context"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/credential"
)

// kindClusterName is the kind cluster behind context kind-substrate.
const kindClusterName = "substrate"

// reconcileEnvironment applies ADR-016.3 on kind-substrate through the W4-P01 bootstrap
// module (dns_lookup_family V4_ONLY, node proxy_arp=1): dry run first, then apply with
// consent. The plan is logged for the evidence doc.
func reconcileEnvironment(ctx context.Context, t *testing.T, lc liveClients) {
	t.Helper()
	opts := bootstrap.EnvironmentOptions{NodeInspector: kindNodeInspector{}, DryRun: true}
	plan, err := bootstrap.ReconcileEnvironment(ctx, lc.cs, opts)
	if err != nil {
		t.Fatalf("ReconcileEnvironment dry run: %v", err)
	}
	t.Logf("ENV-PLAN dry-run %+v", *plan)
	opts.DryRun = false
	opts.AllowPrivilegedInstall = true
	opts.SysctlSetter = bootstrap.KindDockerSysctlSetter{ClusterName: kindClusterName}
	if plan, err = bootstrap.ReconcileEnvironment(ctx, lc.cs, opts); err != nil {
		t.Fatalf("ReconcileEnvironment apply: %v", err)
	}
	t.Logf("ENV-PLAN applied %+v", *plan)
}

// liveCredClient is the production credential client (W4-P07 Revision 8) scoped to the
// gate's tenant namespace. Canary Secrets are created through the clientset (putSecret).
func liveCredClient(t *testing.T, lc liveClients) credential.Client {
	t.Helper()
	c, err := credential.NewLiveClient(credential.LiveClientConfig{
		Kube: lc.cs, GatewayNamespace: nsGateway, TenantSecretNamespaces: []string{nsWorkload},
	})
	if err != nil {
		t.Fatalf("NewLiveClient: %v", err)
	}
	return c
}

func liveCredConfig(t *testing.T, lc liveClients) credential.Config {
	t.Helper()
	return credential.Config{Client: liveCredClient(t, lc), GatewayNamespace: nsGateway}
}
