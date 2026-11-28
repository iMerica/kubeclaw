package production

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/storage"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
)

// TestLiveKindOpenClawRuntime is the W4-P10 smoke path for the real workload: the composed
// production stack (live substrate, network, credential and model clients) starts OpenClaw
// under gVisor, the Gateway answers its health probe, it survives a synchronous
// suspend/resume, and Down removes it. In-sandbox egress checks (default deny, allow rule,
// mediated credential) run in TestLiveKindProductionGate with the probe Actor, because
// kubectl-ate has no exec into the OpenClaw Actor.
func TestLiveKindOpenClawRuntime(t *testing.T) {
	requireLive(t)
	ateBin := kubectlAteBin(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	lc := newLiveClients(t)
	desired := liveIntent(t, 1)
	desired.Name = fmt.Sprintf("oc-%d", time.Now().Unix()%100000)
	ref := backend.WorkloadRefFromIntent(desired)

	ensureNS(ctx, t, lc, nsWorkload, nil)
	ensureNS(ctx, t, lc, nsGateway, nil)
	ensureNS(ctx, t, lc, nsProbe, nil)
	putSecret(ctx, t, lc, nsWorkload, "echo-token", "token", echoCanary)
	putSecret(ctx, t, lc, nsGateway, "anthropic-api-key", "api-key", anthCanary)
	reconcileEnvironment(ctx, t, lc)

	apiPort := freePort(t)
	stopFwd := background(t, apiPort, "kubectl", "--context", kubeContext(), "-n", "ate-system", "port-forward", "deploy/ate-api-server", fmt.Sprintf("%d:443", apiPort))
	target := fmt.Sprintf("passthrough:///127.0.0.1:%d", apiPort)
	roots := ateapiRoots(ctx, t, lc)
	tok := func(c context.Context) (string, error) { return ateapiToken(c, lc) }

	subClient, err := substrate.NewGRPCSubstrateClient(substrate.GRPCSubstrateClientConfig{
		Target: target, ServerName: ateapiServerName, RootCAs: roots, Token: tok, Dynamic: lc.dyn,
	})
	if err != nil {
		t.Fatalf("NewGRPCSubstrateClient: %v", err)
	}
	subCfg := substrate.Config{
		Client:                subClient,
		WorkerNamespacePrefix: workerPrefix,
		SubstrateNamespace:    "ate-system",
		VolumeKind:            substrate.VolumeKindDurableDir,
	}
	dir := NewActorDirectory(subCfg)
	egress, err := network.NewGRPCEgressPolicyClient(network.GRPCEgressPolicyClientConfig{
		Target: target, ServerName: ateapiServerName, RootCAs: roots, Token: tok, ResolveActor: dir.Resolve,
	})
	if err != nil {
		t.Fatalf("NewGRPCEgressPolicyClient: %v", err)
	}
	reg := network.NewContributionRegistry()
	netCfg, err := network.NewLiveConfig(ctx, network.LiveOptions{
		Clientset: lc.cs, Dynamic: lc.dyn, EgressClient: egress, CredentialContributions: reg,
		ProbeNamespace: nsProbe, ProbeImage: probeImage, ProbeTimeout: 120 * time.Second,
		NodeInspector: kindNodeInspector{},
		Base: network.Config{
			WorkerNamespacePrefix:   workerPrefix,
			ModelGatewayNamespace:   nsGateway,
			ModelGatewayServiceHost: model.ResourceName(ref) + "." + nsGateway + ".svc.cluster.local",
		},
	})
	if err != nil {
		t.Fatalf("NewLiveConfig: %v", err)
	}
	subCfg.ClusterProbe = netCfg.ClusterProbe
	sink := telemetry.NewMemorySink()
	stack, err := NewStack(StackConfig{
		Registry: reg, Directory: dir, Network: netCfg,
		Cred:      liveCredConfig(t, lc),
		Substrate: subCfg,
		// Storage live client needs an HTTPS object store (ADR-016.5); persistence here is the
		// substrate durableDir across an Actor suspend/resume.
		Storage: storage.Config{
			Client:          storage.NewFakeStorageClient(),
			CapabilityProbe: storage.StaticCapabilityProbe{Caps: storage.ClusterStorageCapabilities{ObjectStoreAvailable: true}},
			ObjectStore:     offlineObjectStore(),
		},
		Model:     model.Options{Applier: mustModelApplier(t, lc), GatewayNamespace: nsGateway},
		Telemetry: telemetry.Options{Applier: mustTelemetryApplier(t, lc)},
		Sink:      sink,
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer ccancel()
		if err := stack.Down(cctx, ref, backend.DeleteOptions{Force: true}); err != nil {
			t.Logf("CLEANUP stack.Down: %v", err)
		}
		// Namespaces go last: an Actor still DELETING needs its worker pool to finish.
		if at, actor, err := dir.Names(desired); err == nil {
			deadline := time.Now().Add(3 * time.Minute)
			for time.Now().Before(deadline) {
				out, err := ate(cctx, ateBin, "get", "actor", actor, "-a", at)
				if err != nil || strings.Contains(out, "NotFound") {
					break
				}
				time.Sleep(5 * time.Second)
			}
			out, err := ate(cctx, ateBin, "get", "actors", "-a", at)
			t.Logf("CLEANUP actors left: %v %s", err, out)
		}
		_ = egress.Close()
		_ = subClient.Close()
		stopFwd()
		for _, ns := range []string{nsWorkload, nsGateway, nsProbe} {
			_ = lc.cs.CoreV1().Namespaces().Delete(cctx, ns, metav1.DeleteOptions{})
		}
	})

	start := time.Now()
	up, err := stack.Up(ctx, desired, backend.ApplyOptions{})
	t.Logf("UP steps=%v took=%s atespace=%s actor=%s", up.Steps, time.Since(start).Round(time.Millisecond), up.Atespace, up.Actor)
	for _, c := range up.Preflight.Checks {
		t.Logf("PREFLIGHT check=%s passed=%v required=%v msg=%q", c.Name, c.Passed, c.Required, c.Message)
	}
	if err != nil {
		t.Fatalf("Up: %v", err)
	}
	t.Logf("RUNTIME %+v", up.Runtime)

	waitRuntime := func(label string) backend.RuntimeStatus {
		t.Helper()
		deadline := time.Now().Add(5 * time.Minute)
		var st backend.RuntimeStatus
		for time.Now().Before(deadline) {
			st, err = stack.Runtime.Status(ctx, ref)
			if err == nil && st.Ready {
				t.Logf("STATUS %s %+v", label, st)
				return st
			}
			time.Sleep(5 * time.Second)
		}
		t.Fatalf("%s: runtime not ready: %+v %v", label, st, err)
		return st
	}
	gatewayHealthy := func(label string) {
		t.Helper()
		port := freePort(t)
		stop := background(t, port, ateBin, "--context", kubeContext(), "proxy", "actor", up.Actor, "-a", up.Atespace, fmt.Sprintf("%d:%d", port, 18789))
		defer stop()
		deadline := time.Now().Add(3 * time.Minute)
		var last string
		for time.Now().Before(deadline) {
			resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", port, substrate.DefaultWakeupProbePath))
			if err == nil {
				last = resp.Status
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					t.Logf("HEALTH %s %s", label, last)
					return
				}
			} else {
				last = err.Error()
			}
			time.Sleep(3 * time.Second)
		}
		t.Fatalf("%s: OpenClaw Gateway not healthy: %s", label, last)
	}

	t.Run("StartsUnderGVisor", func(t *testing.T) {
		st := waitRuntime("start")
		if !st.SandboxVerified {
			t.Fatalf("sandbox not verified as gVisor: %+v", st)
		}
		out, _ := kubectl(ctx, "get", "workerpools.ate.dev", "-A", "-o", "jsonpath={range .items[*]}{.metadata.namespace}/{.metadata.name} {.spec.sandboxClass}{\"\\n\"}{end}")
		t.Logf("WORKERPOOLS\n%s", out)
		gatewayHealthy("start")
	})

	t.Run("RestartWithPersistence", func(t *testing.T) {
		out, err := ate(ctx, ateBin, "suspend", "actor", up.Actor, "-a", up.Atespace, "--mode=sync")
		t.Logf("SUSPEND %v %s", err, out)
		if err != nil {
			t.Fatal(err)
		}
		out, err = ate(ctx, ateBin, "resume", "actor", up.Actor, "-a", up.Atespace)
		t.Logf("RESUME %v %s", err, out)
		if err != nil {
			t.Fatal(err)
		}
		waitRuntime("resume")
		gatewayHealthy("resume")
	})

	t.Run("DeleteCleansUp", func(t *testing.T) {
		if err := stack.Down(ctx, ref, backend.DeleteOptions{Force: true}); err != nil {
			t.Fatalf("Down: %v", err)
		}
		deadline := time.Now().Add(2 * time.Minute)
		for time.Now().Before(deadline) {
			out, err := ate(ctx, ateBin, "get", "actor", up.Actor, "-a", up.Atespace)
			if err != nil || strings.Contains(out, "NotFound") {
				t.Logf("GET after delete: %v %s", err, out)
				return
			}
			time.Sleep(3 * time.Second)
		}
		t.Fatal("OpenClaw Actor still present after Down")
	})
}
