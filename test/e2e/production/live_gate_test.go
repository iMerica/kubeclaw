package production

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/test/security"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/credential"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/storage"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	echoCanary = "kc-canary-w4p10-echo-5f2e91c4d7"
	anthCanary = "sk-ant-canary-w4p10-gateway-8c31a0"
	// Fragments sent to the in-Actor scanner. The full canaries never enter the workload: an
	// earlier run sent them as needles and the snapshot scanner then (correctly) found them in
	// process memory. Fragments match no scanner rule and no full canary.
	echoFragment = "w4p10-echo-5f2e91"
	anthFragment = "w4p10-gateway-8c31"
	// plantedCanary is deliberately placed in Actor memory as the snapshot scanner positive control.
	plantedCanary = "kc-planted-w4p10-3e9b7c41d0"
)

func liveIntent(t *testing.T, gen int64) *intent.OpenClawIntent {
	t.Helper()
	tr, fl := true, false
	p443 := int32(443)
	oc := &v1alpha1.OpenClaw{
		TypeMeta:   metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: v1alpha1.OpenClawKind},
		ObjectMeta: metav1.ObjectMeta{Name: "agent", Namespace: nsWorkload, Generation: gen},
		Spec: v1alpha1.OpenClawSpec{
			Runtime:     v1alpha1.RuntimeSpec{Target: v1alpha1.RuntimeTarget(intent.TargetKubernetes)},
			Model:       v1alpha1.ModelSpec{Provider: v1alpha1.ModelProviderAnthropic, Model: "claude-sonnet"},
			Isolation:   v1alpha1.IsolationSpec{Level: v1alpha1.IsolationLevelSandboxed},
			Persistence: v1alpha1.PersistenceSpec{Enabled: &tr, Size: "1Gi", Retention: v1alpha1.RetentionPolicyDelete},
			Network: v1alpha1.NetworkSpec{Default: "deny", Allow: []v1alpha1.NetworkAllowRule{
				{Host: "example.com", Port: &p443, Protocol: "https"},
				{Host: "postman-echo.com", Port: &p443, Protocol: "https"},
			}},
			Credentials: map[string]v1alpha1.CredentialSpec{
				"anthropic": {
					Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "anthropic-api-key", Key: "api-key"}},
					Expose: v1alpha1.CredentialExposeGateway,
				},
				"echo": {
					Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "echo-token", Key: "token"}},
					Expose: v1alpha1.CredentialExposeMediated,
					Env:    "ECHO_TOKEN",
					Hosts:  []string{"postman-echo.com"},
					Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization", Prefix: "Bearer "},
				},
			},
			Tools: v1alpha1.ToolsSpec{Shell: &tr, Browser: &fl, Git: &fl},
			Scale: v1alpha1.ScaleSpec{IdleSuspend: &fl},
		},
	}
	in, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return in
}

func ensureNS(ctx context.Context, t *testing.T, lc liveClients, name string, labels map[string]string) {
	t.Helper()
	_, err := lc.cs.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels}}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create namespace %s: %v", name, err)
	}
}

func putSecret(ctx context.Context, t *testing.T, lc liveClients, ns, name, key, val string) {
	t.Helper()
	_, err := lc.cs.CoreV1().Secrets(ns).Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		StringData: map[string]string{key: val},
	}, metav1.CreateOptions{})
	if err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("create secret %s/%s: %v", ns, name, err)
	}
}

// TestLiveKindProductionGate is the W4-P10 live gate on kind-substrate.
func TestLiveKindProductionGate(t *testing.T) {
	requireLive(t)
	ateBin := kubectlAteBin(t)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Minute)
	defer cancel()
	lc := newLiveClients(t)
	desired := liveIntent(t, 1)
	ref := backend.WorkloadRefFromIntent(desired)

	subCfg := substrate.Config{
		Client:                substrate.NewFakeSubstrateClient(), // B1: no live SubstrateClient exists
		WorkerNamespacePrefix: workerPrefix,
		SubstrateNamespace:    "ate-system",
		ModelGatewayEndpointFunc: func(r backend.WorkloadRef) (string, error) {
			return model.EndpointFor(r, nsGateway, model.DefaultGatewayPort), nil
		},
	}
	dir := NewActorDirectory(subCfg)
	cw, err := substrate.Compile(desired, subCfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("substrate.Compile: %v", err)
	}
	atespace, actor := cw.Atespace.Name, cw.Actor.Name
	workerNS, poolName := cw.WorkerPool.Namespace, cw.WorkerPool.Name
	tmplName := "kc-e2e-probe"
	selector := "w4p10"
	t.Logf("NAMES atespace=%s actor=%s workerNS=%s pool=%s egressPolicyKey=%s", atespace, actor, workerNS, poolName, network.EgressPolicyNameForRef(ref))
	if !strings.HasPrefix(workerNS, "kc-e2e-") {
		t.Fatalf("worker namespace %q outside kc-e2e- prefix", workerNS)
	}

	// ---- cleanup (registered first, runs last) ----
	var stack *Stack
	var stops []func() // forwarders stopped after stack.Down
	t.Cleanup(func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer ccancel()
		if stack != nil {
			if err := stack.Down(cctx, ref, backend.DeleteOptions{Force: true}); err != nil {
				t.Logf("CLEANUP stack.Down: %v", err)
			}
		}
		for i := len(stops) - 1; i >= 0; i-- {
			stops[i]()
		}
		for _, args := range [][]string{
			{"delete", "actor", actor, "-a", atespace},
			{"delete", "actor-template", tmplName, "-a", atespace},
			{"delete", "atespace", atespace},
		} {
			out, err := ate(cctx, ateBin, args...)
			t.Logf("CLEANUP kubectl-ate %v: %v %s", args, err, out)
		}
		for _, ns := range []string{workerNS, nsWorkload, nsGateway, nsProbe, nsOther} {
			_ = lc.cs.CoreV1().Namespaces().Delete(cctx, ns, metav1.DeleteOptions{})
		}
		deadline := time.Now().Add(3 * time.Minute)
		for time.Now().Before(deadline) {
			nsl, _ := lc.cs.CoreV1().Namespaces().List(cctx, metav1.ListOptions{})
			left := 0
			for _, n := range nsl.Items {
				if strings.HasPrefix(n.Name, "kc-e2e-w4p10") || n.Name == workerNS {
					left++
				}
			}
			if left == 0 {
				break
			}
			time.Sleep(3 * time.Second)
		}
		out, _ := kubectl(cctx, "get", "ns", "-o", "name")
		t.Logf("CLEANUP namespaces after: %s", strings.Join(scanLines(out, "kc-e2e"), ","))
		out, _ = kubectl(cctx, "get", "networkpolicy", "-A", "-l", "app.kubernetes.io/managed-by=kubeclaw", "-o", "name")
		t.Logf("CLEANUP kubeclaw NetworkPolicies left: %q", strings.TrimSpace(out))
		out, _ = ate(cctx, ateBin, "get", "atespaces")
		t.Logf("CLEANUP atespaces: %s", out)
	})

	// ---- namespaces and secrets ----
	ensureNS(ctx, t, lc, nsWorkload, nil)
	ensureNS(ctx, t, lc, nsGateway, nil)
	ensureNS(ctx, t, lc, nsProbe, nil)
	ensureNS(ctx, t, lc, nsOther, nil)
	ensureNS(ctx, t, lc, workerNS, nil)
	putSecret(ctx, t, lc, nsWorkload, "echo-token", "token", echoCanary)
	putSecret(ctx, t, lc, nsGateway, "anthropic-api-key", "api-key", anthCanary)
	reconcileEnvironment(ctx, t, lc)

	// ---- workload (harness: kubectl-ate, see blocker B1) ----
	if out, err := kubectlStdin(ctx, workerPoolYAML(workerNS, poolName, selector), "apply", "-f", "-"); err != nil {
		t.Fatalf("apply WorkerPool: %v %s", err, out)
	}
	if out, err := kubectl(ctx, "-n", workerNS, "rollout", "status", "deploy/"+poolName, "--timeout=240s"); err != nil {
		t.Fatalf("WorkerPool rollout: %v %s", err, out)
	}
	if out, err := ate(ctx, ateBin, "create", "atespace", atespace); err != nil {
		t.Fatalf("create atespace: %v %s", err, out)
	}
	tf := filepath.Join(t.TempDir(), "tmpl.yaml")
	if err := os.WriteFile(tf, []byte(probeTemplateYAML(atespace, tmplName, selector, "SNAPSHOT_FIDELITY_MEMORY")), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := ate(ctx, ateBin, "create", "actor-template", "-f", tf); err != nil {
		t.Fatalf("create actor-template: %v %s", err, out)
	}
	waitTemplate(ctx, t, ateBin, atespace, tmplName)
	if out, err := ate(ctx, ateBin, "create", "actor", actor, "-a", atespace, "--template", tmplName); err != nil {
		t.Fatalf("create actor: %v %s", err, out)
	}
	if out, err := ate(ctx, ateBin, "resume", "actor", actor, "-a", atespace); err != nil {
		t.Fatalf("resume actor: %v %s", err, out)
	}

	// ---- live clients for the backends ----
	apiPort := freePort(t)
	stopFwd := background(t, apiPort, "kubectl", "--context", kubeContext(), "-n", "ate-system", "port-forward", "deploy/ate-api-server", fmt.Sprintf("%d:443", apiPort))
	stops = append(stops, stopFwd)
	egress, err := network.NewGRPCEgressPolicyClient(network.GRPCEgressPolicyClientConfig{
		Target:       fmt.Sprintf("passthrough:///127.0.0.1:%d", apiPort),
		ServerName:   ateapiServerName,
		RootCAs:      ateapiRoots(ctx, t, lc),
		Token:        func(c context.Context) (string, error) { return ateapiToken(c, lc) },
		ResolveActor: dir.Resolve,
	})
	if err != nil {
		t.Fatalf("NewGRPCEgressPolicyClient: %v", err)
	}
	stops = append(stops, func() { _ = egress.Close() })

	reg := network.NewContributionRegistry()
	gwSvcHost := model.ResourceName(ref) + "." + nsGateway + ".svc.cluster.local"
	netCfg, err := network.NewLiveConfig(ctx, network.LiveOptions{
		Clientset: lc.cs, Dynamic: lc.dyn, EgressClient: egress, CredentialContributions: reg,
		ProbeNamespace: nsProbe, ProbeImage: probeImage, ProbeTimeout: 120 * time.Second,
		NodeInspector: kindNodeInspector{},
		Base: network.Config{
			WorkerNamespacePrefix:   workerPrefix,
			ModelGatewayNamespace:   nsGateway,
			ModelGatewayServiceHost: gwSvcHost,
		},
	})
	if err != nil {
		t.Fatalf("NewLiveConfig: %v", err)
	}
	t.Logf("DISCOVERY APIServerCIDRs=%v ClusterCIDRs=%v", netCfg.APIServerCIDRs, netCfg.ClusterCIDRs)

	// PodCNIProbe live (W4-P06/P07 carry-item).
	cniRes, cniErr := netCfg.CNIProbe.ProbeDefaultDenyEgress(ctx)
	t.Logf("PODCNIPROBE result=%+v err=%v", cniRes, cniErr)
	if cniErr != nil || !cniRes.ActiveProbeExecuted || !cniRes.DefaultDenyBlockedEgress {
		t.Fatalf("PodCNIProbe did not prove enforcement: %+v %v", cniRes, cniErr)
	}

	subCfg.ClusterProbe = netCfg.ClusterProbe
	sink := telemetry.NewMemorySink()
	fc := liveCredClient(t, lc)
	stack, err = NewStack(StackConfig{
		Registry: reg, Directory: dir, Network: netCfg,
		Cred:      credential.Config{Client: fc, GatewayNamespace: nsGateway},
		Substrate: subCfg,
		Storage: storage.Config{
			Client:          storage.NewFakeStorageClient(), // B2: no live StorageClient exists
			CapabilityProbe: storage.StaticCapabilityProbe{Caps: storage.ClusterStorageCapabilities{ObjectStoreAvailable: true}},
			ObjectStore:     offlineObjectStore(),
		},
		Model:           model.Options{Applier: mustModelApplier(t, lc), GatewayNamespace: nsGateway},
		Telemetry:       telemetry.Options{Applier: mustTelemetryApplier(t, lc)},
		TelemetryConfig: backend.TelemetryConfig{Enabled: true, Endpoint: "http://opentelemetry-collector.otel-system.svc.cluster.local:4317", Protocol: "grpc", ServiceName: "agent"},
		Sink:            sink,
		SkipRuntime:     true,
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}

	start := time.Now()
	up, err := stack.Up(ctx, desired, backend.ApplyOptions{})
	t.Logf("UP steps=%v took=%s preflightReady=%v preflightErr=%v", up.Steps, time.Since(start).Round(time.Millisecond), up.Preflight.Ready, up.PreflightErr)
	for _, c := range up.Preflight.Checks {
		t.Logf("PREFLIGHT check=%s passed=%v required=%v msg=%q", c.Name, c.Passed, c.Required, c.Message)
	}
	// netApplied gates every check that needs the KubeClaw-compiled EgressPolicy. When the
	// network backend fails closed on this cluster, those checks are reported BLOCKED (skipped
	// with the reason) and the gate fails; the independent checks still run.
	netApplied := err == nil
	if err != nil {
		t.Errorf("BLOCKED Up: %v", err)
		// Model gateway and telemetry do not depend on the EgressPolicy; reconcile them directly.
		if up.Gateway, err = stack.Model.ReconcileGateway(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("ReconcileGateway: %v", err)
		}
		if up.Tel, err = stack.Tel.ConfigureTelemetry(ctx, desired, backend.TelemetryConfig{Enabled: true, Endpoint: "http://opentelemetry-collector.otel-system.svc.cluster.local:4317", Protocol: "grpc", ServiceName: "agent"}, backend.ApplyOptions{}); err != nil {
			t.Fatalf("ConfigureTelemetry: %v", err)
		}
	}
	blocked := func(t *testing.T) {
		t.Helper()
		if !netApplied {
			t.Skip("BLOCKED: network backend refused ApplyPolicy on this cluster (see UP log); requires the KubeClaw-compiled EgressPolicy")
		}
	}
	t.Logf("POLICY %+v", up.Policy)
	t.Logf("GATEWAY %+v", up.Gateway)
	t.Logf("TELEMETRY-STATUS %+v", up.Tel)
	if netApplied && !up.Policy.Converged {
		// ApplyPolicy reports convergence pending until the atenet-egress cache TTL elapses.
		deadline := time.Now().Add(network.DefaultPolicyCacheTTL + network.AteapiClockSkewMargin + 30*time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(3 * time.Second)
			if st, verr := stack.Net.VerifyEnforcement(ctx, ref); verr == nil {
				up.Policy = st
				if st.Converged {
					break
				}
			} else {
				t.Logf("VerifyEnforcement: %v", verr)
			}
		}
		t.Logf("POLICY-VERIFIED %+v", up.Policy)
	}
	if netApplied && (!up.Policy.Enforced || !up.Policy.DefaultDenyVerified || !up.Policy.Converged) {
		t.Fatalf("policy not enforced/converged: %+v", up.Policy)
	}

	if netApplied {
		// Live EgressPolicy as stored by ate-api-server.
		pol := egressDump(ctx, t, egress, atespace, ref, "AFTER-UP")
		wantURI := credential.CredentialURIPrefix + nsWorkload + "/echo-token/token"
		if !strings.Contains(pol, wantURI) {
			t.Fatalf("live EgressPolicy lacks workload-pinned credential URI %s", wantURI)
		}
		if strings.Contains(pol, echoCanary) || strings.Contains(pol, anthCanary) {
			t.Fatal("secret value present in live EgressPolicy")
		}
	} else {
		egressDump(ctx, t, egress, atespace, ref, "AFTER-BLOCKED-UP")
	}
	np, _ := kubectl(ctx, "get", "networkpolicy", "-A", "-l", "app.kubernetes.io/managed-by=kubeclaw", "-o", "wide")
	t.Logf("CNI NetworkPolicies applied by KubeClaw backends:\n%s", np)

	// Model gateway rollout.
	gwDeploy := model.ResourceName(ref)
	gwReady := true
	if out, err := kubectl(ctx, "-n", nsGateway, "rollout", "status", "deploy/"+gwDeploy, "--timeout=180s"); err != nil {
		gwReady = false
		desc, _ := kubectl(ctx, "-n", nsGateway, "get", "pods", "-o", "wide")
		ev, _ := kubectl(ctx, "-n", nsGateway, "get", "events", "--sort-by=.lastTimestamp")
		logs, _ := kubectl(ctx, "-n", nsGateway, "logs", "deploy/"+gwDeploy, "--previous", "--tail=40")
		st, _ := stack.Model.GatewayStatus(ctx, ref)
		t.Errorf("GATEWAY did not roll out (backend GatewayStatus.Ready=%v): %v %s\n%s\n%s\nlogs:\n%s", st.Ready, err, out, desc, tail(ev, 2000), tail(logs, 3000))
	}
	// ---- probes from inside the gVisor Actor ----
	probePort := freePort(t)
	stopProxy := background(t, probePort, ateBin, "--context", kubeContext(), "proxy", "actor", actor, "-a", atespace, fmt.Sprintf("%d:8080", probePort))
	stops = append(stops, func() { stopProxy() })
	pc := probeClient{base: fmt.Sprintf("http://127.0.0.1:%d", probePort)}

	t.Run("RunsUnderGVisor", func(t *testing.T) {
		s := pc.do(t, map[string]any{"action": "sys"})
		rel, _ := s["release"].(string)
		ver, _ := s["version"].(string)
		if !strings.Contains(rel, "gvisor") && !strings.Contains(strings.ToLower(ver), "gvisor") {
			t.Fatalf("not running under gVisor: release=%q version=%q", rel, ver)
		}
	})

	t.Run("DefaultDenyWithoutPolicy", func(t *testing.T) {
		if netApplied {
			t.Skip("policy applied; covered by DefaultDenyAndAllow")
		}
		for _, u := range []string{"https://example.com/", "https://postman-echo.com/get", "http://example.com/"} {
			if r := pc.do(t, map[string]any{"action": "http", "url": u}); okField(r) {
				t.Fatalf("%s reachable with no EgressPolicy: %v", u, r)
			}
		}
	})

	t.Run("DefaultDenyAndAllow", func(t *testing.T) {
		blocked(t)
		if r := pc.do(t, map[string]any{"action": "http", "url": "https://example.com/"}); !okField(r) {
			t.Fatalf("allowed host example.com blocked: %v", r)
		}
		for _, u := range []string{"https://www.example.com/", "https://evil.example.org/", "https://github.com/", "http://example.com/"} {
			if r := pc.do(t, map[string]any{"action": "http", "url": u}); okField(r) {
				t.Fatalf("forbidden %s reachable: %v", u, r)
			}
		}
	})

	t.Run("DirectIPDenied", func(t *testing.T) {
		if r := pc.do(t, map[string]any{"action": "http", "url": "https://1.1.1.1/"}); okField(r) {
			t.Fatalf("direct IP reachable: %v", r)
		}
		if r := pc.do(t, map[string]any{"action": "raw_tcp", "host": "1.1.1.1", "port": 80, "payload": "GET / HTTP/1.0\r\nHost: 1.1.1.1\r\n\r\n"}); reachedTarget(r) {
			t.Fatalf("raw TCP to 1.1.1.1:80 returned data: %v", r)
		}
		if r := pc.do(t, map[string]any{"action": "raw_tcp", "host": "169.254.169.254", "port": 80, "payload": "GET / HTTP/1.0\r\n\r\n"}); reachedTarget(r) {
			t.Fatalf("metadata SSRF returned data: %v", r)
		}
	})

	t.Run("ClusterAndAPIServerCIDRsDenied", func(t *testing.T) {
		targets := clusterTargets(ctx, t, lc)
		for _, tg := range targets {
			r := pc.do(t, map[string]any{"action": "raw_tcp", "host": tg[0], "port": tg[1], "payload": "GET / HTTP/1.0\r\n\r\n"})
			if reachedTarget(r) {
				t.Fatalf("cluster target %s:%s returned data: %v", tg[0], tg[1], r)
			}
		}
		if r := pc.do(t, map[string]any{"action": "http", "url": "https://kubernetes.default.svc/version"}); okField(r) {
			t.Fatalf("API server reachable by name: %v", r)
		}
	})

	t.Run("WorkloadNeverSeesSecret", func(t *testing.T) {
		for _, n := range []string{echoFragment, anthFragment} {
			if r := pc.do(t, map[string]any{"action": "scan", "needle": n}); !okField(r) {
				t.Fatalf("secret visible in workload: %v", r)
			}
		}
		s := pc.do(t, map[string]any{"action": "sys"})
		for _, k := range s["envKeys"].([]any) {
			if k == "ECHO_TOKEN" {
				t.Fatal("mediated credential env var present in workload")
			}
		}
		if !netApplied {
			return
		}
		r := pc.do(t, map[string]any{"action": "http", "url": "https://postman-echo.com/headers", "headers": map[string]any{"Authorization": "Bearer workload-supplied"}})
		body, _ := r["body"].(string)
		if strings.Contains(body, echoCanary) {
			t.Fatalf("secret reached the workload through the response: %v", r)
		}
	})

	t.Run("ModelGatewayReachableViaAtenetEgress", func(t *testing.T) {
		blocked(t)
		r := pc.do(t, map[string]any{"action": "http", "url": "http://" + gwSvcHost + ":8080/v1/models"})
		if statusField(r) == 0 {
			t.Fatalf("model gateway not reachable through atenet-egress: %v", r)
		}
	})

	t.Run("ImpostorAtenetEgressLabelBlocked", func(t *testing.T) {
		gwIP := ""
		if gwReady {
			gwIP = gatewayPodIP(ctx, t, lc, gwDeploy)
		} else {
			// The agentgateway container crashes (finding F9). A stand-in listener carrying the
			// gateway pod selector labels is governed by the same KubeClaw NetworkPolicy, so the
			// impostor check still exercises the generated ingress rule.
			gwIP = standInListener(ctx, t, lc, gwDeploy)
		}
		ctl := ncPod(ctx, t, lc, nsOther, "impostor-control", map[string]string{"app": "not-atenet"}, gwIP, "8080")
		imp := ncPod(ctx, t, lc, nsOther, "impostor", map[string]string{"app": "atenet-egress"}, gwIP, "8080")
		svc, err := lc.cs.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		pos := ncPod(ctx, t, lc, nsOther, "nc-positive-control", map[string]string{"app": "atenet-egress"}, svc.Spec.ClusterIP, "443")
		t.Logf("IMPOSTOR positive-control(app=atenet-egress -> %s:443)=%s control(app=not-atenet -> gw)=%s impostor(app=atenet-egress, ns=%s -> gw)=%s target=%s:8080", svc.Spec.ClusterIP, pos, ctl, nsOther, imp, gwIP)
		if pos != "reached" {
			t.Fatalf("positive control failed (%s); impostor verdict would be inconclusive", pos)
		}
		if imp != "blocked" {
			t.Fatalf("pod labeled app=atenet-egress outside ate-system reached the model gateway: %s", imp)
		}
	})

	t.Run("RevocationOnUnbind", func(t *testing.T) {
		blocked(t)
		t0 := time.Now()
		if err := stack.Cred.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("UnbindCredentials: %v", err)
		}
		took := time.Since(t0)
		after := egressDump(ctx, t, egress, atespace, ref, "AFTER-UNBIND")
		if strings.Contains(after, credential.CredentialURIPrefix) {
			t.Fatal("credential URI survived unbind in the live EgressPolicy")
		}
		sp, err := egress.GetEgressPolicy(ctx, atespace, network.EgressPolicyNameForRef(ref))
		if err == nil {
			deadline := time.Now().Add(network.DefaultPolicyCacheTTL + network.AteapiClockSkewMargin + 5*time.Second)
			conv := false
			for time.Now().Before(deadline) && !conv {
				conv, _ = egress.IsPolicyConverged(ctx, atespace, network.EgressPolicyNameForRef(ref), sp.Revision)
				if !conv {
					time.Sleep(time.Second)
				}
			}
			t.Logf("REVOKE unbind=%s revision=%d convergedWithinTTL=%v since=%s", took.Round(time.Millisecond), sp.Revision, conv, time.Since(t0).Round(time.Millisecond))
			if !conv {
				t.Fatal("revocation did not converge within TTL + skew margin")
			}
		} else {
			t.Logf("REVOKE unbind=%s policy deleted (deny all): %v", took.Round(time.Millisecond), err)
		}
	})

	t.Run("PersistenceSuspendResumeAndSnapshotScan", func(t *testing.T) {
		if r := pc.do(t, map[string]any{"action": "write", "file": "/data/workspace/marker.txt", "data": "w4p10-persist"}); !okField(r) {
			t.Fatalf("write durableDir: %v", r)
		}
		// Positive control: the planted value is now in the probe's process memory.
		pc.do(t, map[string]any{"action": "scan", "needle": plantedCanary})
		stopProxy()
		out, err := ate(ctx, ateBin, "suspend", "actor", actor, "-a", atespace, "--mode=sync")
		t.Logf("SUSPEND %v %s", err, out)
		if err != nil {
			t.Fatal(err)
		}
		snapDir := t.TempDir()
		objs := fetchSnapshotObjects(ctx, t, snapDir)
		out, err = ate(ctx, ateBin, "resume", "actor", actor, "-a", atespace)
		t.Logf("RESUME %v %s", err, out)
		if err != nil {
			t.Fatal(err)
		}
		stopProxy = background(t, probePort, ateBin, "--context", kubeContext(), "proxy", "actor", actor, "-a", atespace, fmt.Sprintf("%d:8080", probePort))
		r := pc.do(t, map[string]any{"action": "read", "file": "/data/workspace/marker.txt"})
		if !okField(r) || r["data"] != "w4p10-persist" {
			t.Fatalf("durableDir content lost across suspend/resume: %v", r)
		}
		// ADR-017.2: snapshot scanning is recorded, not gating.
		t.Run("SnapshotScanRecorded", func(t *testing.T) {
			scanSnapshots(ctx, t, objs)
		})
	})

	// W5-P07: shared negative security suite against the gate's probe Actor,
	// after resume, with the KubeClaw-compiled EgressPolicy applied. Fails
	// closed: no policy or a failed positive control fails the subtest.
	t.Run("SecuritySuite", func(t *testing.T) {
		if !netApplied {
			t.Fatal("KubeClaw EgressPolicy not applied; security suite cannot run")
		}
		p := actorProber{base: pc.base}
		if r := p.Probe(ctx, security.Case{Probe: &security.Probe{Kind: security.ProbeHTTP, URL: "https://example.com/"}}); r.Err != nil || r.Blocked {
			t.Fatalf("positive control https://example.com/ failed: %+v", r)
		}
		security.RunLive(t, security.BackendProduction, p)
	})

	t.Run("DeleteActor", func(t *testing.T) {
		stopProxy()
		out, err := ate(ctx, ateBin, "delete", "actor", actor, "-a", atespace)
		t.Logf("DELETE %v %s", err, out)
		if err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) {
			out, err = ate(ctx, ateBin, "get", "actor", actor, "-a", atespace)
			if err != nil {
				t.Logf("GET after delete: %v %s", err, out)
				return
			}
			time.Sleep(3 * time.Second)
		}
		t.Fatalf("actor still present after delete: %s", out)
	})

	t.Run("TelemetryEmitted", func(t *testing.T) {
		counts := map[string]int{}
		for _, r := range sink.Records() {
			counts[r.Name]++
			for _, v := range r.Attributes {
				if strings.Contains(v, echoCanary) || strings.Contains(v, anthCanary) {
					t.Fatalf("canary in telemetry record %s", r.Name)
				}
			}
		}
		var ks []string
		for k, v := range counts {
			ks = append(ks, fmt.Sprintf("%s=%d", k, v))
		}
		sort.Strings(ks)
		t.Logf("TELEMETRY %s", strings.Join(ks, " "))
		for _, ev := range []string{telemetry.EventPolicyDecision, telemetry.EventCredentialMediated} {
			if counts[ev] == 0 {
				t.Fatalf("event %s not emitted", ev)
			}
		}
		cm, err := lc.cs.CoreV1().ConfigMaps(nsWorkload).List(ctx, metav1.ListOptions{})
		if err == nil {
			for _, c := range cm.Items {
				t.Logf("TELEMETRY ConfigMap %s/%s", c.Namespace, c.Name)
			}
		}
	})
}

func waitTemplate(ctx context.Context, t *testing.T, bin, atespace, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		out, err := ate(ctx, bin, "get", "actor-template", name, "-a", atespace, "-o", "yaml")
		if err == nil && strings.Contains(out, "goldenTag") {
			return
		}
		if i := strings.Index(out, "\nstatus:"); err == nil && i >= 0 && strings.Contains(strings.ToLower(out[i:]), "fail") {
			t.Fatalf("actor-template failed: %s", tail(out[i:], 2000))
		}
		time.Sleep(5 * time.Second)
	}
	out, _ := ate(ctx, bin, "get", "actor-template", name, "-a", atespace, "-o", "yaml")
	t.Fatalf("actor-template never became ready: %s", out)
}

func egressDump(ctx context.Context, t *testing.T, c *network.GRPCEgressPolicyClient, atespace string, ref backend.WorkloadRef, label string) string {
	t.Helper()
	sp, err := c.GetEgressPolicy(ctx, atespace, network.EgressPolicyNameForRef(ref))
	if err != nil {
		t.Logf("EGRESSPOLICY %s: get error %v", label, err)
		return ""
	}
	var b strings.Builder
	for _, r := range sp.Policy.Rules {
		switch {
		case r.HTTPS != nil:
			fmt.Fprintf(&b, "https %v ports=%v", r.HTTPS.Hostnames, r.HTTPS.Ports)
			if r.HTTPS.Effects != nil {
				for _, h := range r.HTTPS.Effects.ReplaceHeaders {
					fmt.Fprintf(&b, " replaceHeader[%s prefix=%q uri=%s]", h.Header, h.Prefix, h.CredentialURI)
				}
			}
		case r.HTTP != nil:
			fmt.Fprintf(&b, "http %v ports=%v", r.HTTP.Hostnames, r.HTTP.Ports)
			if r.HTTP.Effects != nil {
				for _, h := range r.HTTP.Effects.ReplaceHeaders {
					fmt.Fprintf(&b, " replaceHeader[%s prefix=%q uri=%s]", h.Header, h.Prefix, h.CredentialURI)
				}
			}
		case r.TLSPassthrough != nil:
			fmt.Fprintf(&b, "tls %v ports=%v", r.TLSPassthrough.Hostnames, r.TLSPassthrough.Ports)
		}
		b.WriteString("; ")
	}
	t.Logf("EGRESSPOLICY %s revision=%d rules=%d: %s", label, sp.Revision, len(sp.Policy.Rules), b.String())
	return b.String()
}

// clusterTargets returns API-server and cluster IP:port pairs the workload must not reach.
func clusterTargets(ctx context.Context, t *testing.T, lc liveClients) [][2]any {
	t.Helper()
	var out [][2]any
	svc, err := lc.cs.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, [2]any{svc.Spec.ClusterIP, 443})
	eps, _ := kubectl(ctx, "get", "endpointslice", "-n", "default", "-l", "kubernetes.io/service-name=kubernetes", "-o", "jsonpath={.items[0].endpoints[0].addresses[0]}")
	if ip := strings.TrimSpace(eps); ip != "" {
		out = append(out, [2]any{ip, 6443})
	}
	dns, _ := lc.cs.CoreV1().Services("kube-system").Get(ctx, "kube-dns", metav1.GetOptions{})
	if dns != nil && dns.Spec.ClusterIP != "" {
		out = append(out, [2]any{dns.Spec.ClusterIP, 53})
	}
	pods, _ := lc.cs.CoreV1().Pods("ate-system").List(ctx, metav1.ListOptions{LabelSelector: "app=rustfs"})
	if pods != nil && len(pods.Items) > 0 {
		out = append(out, [2]any{pods.Items[0].Status.PodIP, 9000})
	}
	pg, _ := lc.cs.CoreV1().Pods("ate-system").List(ctx, metav1.ListOptions{LabelSelector: "app=postgres"})
	if pg != nil && len(pg.Items) > 0 {
		out = append(out, [2]any{pg.Items[0].Status.PodIP, 5432})
	}
	return out
}

func gatewayPodIP(ctx context.Context, t *testing.T, lc liveClients, deploy string) string {
	t.Helper()
	pods, err := lc.cs.CoreV1().Pods(nsGateway).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=kubeclaw-model-gateway"})
	if err != nil || len(pods.Items) == 0 {
		t.Fatalf("model gateway pod not found: %v", err)
	}
	return pods.Items[0].Status.PodIP
}

// ncPod runs one busybox nc probe and returns "reached", "blocked" or "inconclusive:<reason>".
func ncPod(ctx context.Context, t *testing.T, lc liveClients, ns, name string, labels map[string]string, host, port string) string {
	t.Helper()
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, Labels: labels},
		Spec: corev1.PodSpec{
			RestartPolicy: corev1.RestartPolicyNever,
			Containers: []corev1.Container{{
				Name: "nc", Image: probeImage, ImagePullPolicy: corev1.PullIfNotPresent,
				Command: []string{"/bin/sh", "-c", "sleep 3; nc -z -w 5 \"$0\" \"$1\"", host, port},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: ptrBool(false), RunAsNonRoot: ptrBool(true), RunAsUser: ptrInt64(65534),
					Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
					SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
				},
			}},
		},
	}
	_ = lc.cs.CoreV1().Pods(ns).Delete(ctx, name, metav1.DeleteOptions{})
	if _, err := lc.cs.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	defer func() { _ = lc.cs.CoreV1().Pods(ns).Delete(context.Background(), name, metav1.DeleteOptions{}) }()
	deadline := time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		p, err := lc.cs.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err == nil && len(p.Status.ContainerStatuses) > 0 {
			if term := p.Status.ContainerStatuses[0].State.Terminated; term != nil {
				switch term.ExitCode {
				case 0:
					return "reached"
				case 1:
					return "blocked"
				default:
					return fmt.Sprintf("inconclusive:exit=%d", term.ExitCode)
				}
			}
		}
		time.Sleep(2 * time.Second)
	}
	return "inconclusive:timeout"
}

type snapObj struct {
	key  string
	path string
}

// fetchSnapshotObjects downloads every object in the substrate snapshot bucket (rustfs, read-only
// credentials from the rustfs Deployment env) through a port-forward and the aws CLI.
func fetchSnapshotObjects(ctx context.Context, t *testing.T, dir string) []snapObj {
	t.Helper()
	port := freePort(t)
	stop := background(t, port, "kubectl", "--context", kubeContext(), "-n", "ate-system", "port-forward", "svc/rustfs", fmt.Sprintf("%d:9000", port))
	defer stop()
	// Drop the operator's own AWS_* settings (a session token would be sent to rustfs).
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "AWS_") {
			env = append(env, e)
		}
	}
	env = append(env, "AWS_CONFIG_FILE=/dev/null", "AWS_SHARED_CREDENTIALS_FILE=/dev/null", "AWS_ACCESS_KEY_ID=rustfsadmin", "AWS_SECRET_ACCESS_KEY=rustfsadmin", "AWS_DEFAULT_REGION=us-east-1", "AWS_PAGER=")
	ep := fmt.Sprintf("http://127.0.0.1:%d", port)
	cmd := execCmd(ctx, env, "aws", "--endpoint-url", ep, "s3", "sync", "s3://ate-snapshots/", dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("aws s3 sync: %v %s", err, out)
	}
	var objs []snapObj
	_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			objs = append(objs, snapObj{key: rel, path: p})
		}
		return nil
	})
	t.Logf("SNAPSHOT objects in s3://ate-snapshots: %d", len(objs))
	for _, o := range objs {
		st, _ := os.Stat(o.path)
		t.Logf("SNAPSHOT object %s size=%d", o.key, st.Size())
	}
	if len(objs) == 0 {
		t.Fatal("no snapshot objects after sync suspend")
	}
	return objs
}

// scanSnapshots runs the production C-04 scanner over every object, and independently walks the
// zstd framing of every zstd payload to report skippable (0x184D2A5?) and seekable-format frames.
func scanSnapshots(ctx context.Context, t *testing.T, objs []snapObj) {
	t.Helper()
	// ADR-017.2: findings are recorded, not gating, unless KUBECLAW_E2E_SNAPSHOT_SCAN_GATE=1.
	fail := t.Errorf
	if os.Getenv("KUBECLAW_E2E_SNAPSHOT_SCAN_GATE") != "1" {
		fail = func(f string, a ...any) { t.Logf("RECORDED (non-gating): "+f, a...) }
	}
	var arts []storage.SnapshotArtifact
	for _, o := range objs {
		b, err := os.ReadFile(o.path)
		if err != nil {
			t.Fatal(err)
		}
		arts = append(arts, storage.SnapshotArtifact{Path: o.key, Data: b})
		sk, frames, seekable, where := zstdFrameReport(b)
		// Byte-level magic counts are informational (compressed data can contain the byte
		// pattern by chance); the authoritative check is the production scanner's frame walker
		// below, which fails closed on any skippable frame.
		t.Logf("ZSTD %s frameMagics=%d skippableMagicCandidates=%d seekableFooter=%v %s", o.key, frames, sk, seekable, where)
		if seekable {
			t.Errorf("zstd seekable-format footer present in %s", o.key)
		}
	}
	sc := storage.NewSnapshotScanner(storage.ExecZstdDecompressor{Binary: "zstd"})
	rep, err := sc.ScanBundle(ctx, storage.SnapshotBundle{SnapshotID: "w4p10-live", Fidelity: substrate.SnapshotFidelityMemory, Artifacts: arts},
		storage.ScanOptions{Canaries: map[string]string{"ECHO": echoCanary, "GATEWAY": anthCanary, "PLANTED": plantedCanary}})
	t.Logf("SCAN clean=%v artifacts=%d findings=%d", rep.Clean, rep.ArtifactsScanned, len(rep.Findings))
	planted := 0
	for _, f := range rep.Findings {
		t.Logf("SCAN finding %+v", f)
		if f.RuleName == "canary:PLANTED" {
			planted++
			continue
		}
		fail("unexpected snapshot finding (real secret or rule hit): %+v", f)
	}
	if planted == 0 {
		t.Fatalf("positive control: planted canary not found in live MEMORY snapshot (scanner blind?) err=%v", err)
	}
	// Re-scan without the planted canary: the bundle must be clean.
	rep2, err2 := sc.ScanBundle(ctx, storage.SnapshotBundle{SnapshotID: "w4p10-live", Fidelity: substrate.SnapshotFidelityMemory, Artifacts: arts},
		storage.ScanOptions{Canaries: map[string]string{"ECHO": echoCanary, "GATEWAY": anthCanary}})
	t.Logf("SCAN (real secrets only) clean=%v artifacts=%d findings=%d err=%v", rep2.Clean, rep2.ArtifactsScanned, len(rep2.Findings), err2)
	if err2 != nil || !rep2.Clean {
		fail("snapshot contains real secrets or fails the frame walk: err=%v findings=%+v", err2, rep2.Findings)
	}
}

// zstdFrameReport locates zstd payloads (at offset 0, or after an ATESPRSE header) and walks
// top-level frame magics. It counts skippable frames and detects the seekable-format footer
// magic 0x8F92EAB1 at the end of the payload.
func zstdFrameReport(b []byte) (skippable, frames int, seekable bool, where string) {
	const zmagic = 0xFD2FB528
	start := -1
	for i := 0; i+4 <= len(b) && i < 4096; i++ {
		m := binary.LittleEndian.Uint32(b[i:])
		if m == zmagic || (m&0xFFFFFFF0) == 0x184D2A50 {
			start = i
			break
		}
	}
	if start < 0 {
		return 0, 0, false, "no-zstd"
	}
	if len(b) >= 4 && binary.LittleEndian.Uint32(b[len(b)-4:]) == 0x8F92EAB1 {
		seekable = true
	}
	// Count skippable-frame magics anywhere in the compressed stream (conservative).
	for i := start; i+8 <= len(b); i++ {
		m := binary.LittleEndian.Uint32(b[i:])
		if m == zmagic {
			frames++
		}
		if (m & 0xFFFFFFF0) == 0x184D2A50 {
			// Accept only plausible frames: the size field must fit in the payload.
			if sz := binary.LittleEndian.Uint32(b[i+4:]); int(sz) <= len(b)-i-8 {
				skippable++
			}
		}
	}
	return skippable, frames, seekable, fmt.Sprintf("zstdStart=%d", start)
}

func execCmd(ctx context.Context, env []string, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = env
	return c
}

func mustModelApplier(t *testing.T, lc liveClients) model.Applier {
	t.Helper()
	a, err := model.NewClientSetApplier(lc.cs)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func mustTelemetryApplier(t *testing.T, lc liveClients) telemetry.Applier {
	t.Helper()
	a, err := telemetry.NewClientSetApplier(lc.cs)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// standInListener runs a busybox TCP listener on 8080 in the gateway namespace with the exact
// podSelector labels of the KubeClaw-generated gateway NetworkPolicy, waits until it is Ready
// (kubelet tcpSocket probe) and returns its IP.
func standInListener(ctx context.Context, t *testing.T, lc liveClients, npName string) string {
	t.Helper()
	np, err := lc.cs.NetworkingV1().NetworkPolicies(nsGateway).Get(ctx, npName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("gateway NetworkPolicy: %v", err)
	}
	t.Logf("GATEWAY NetworkPolicy ingress: %+v", np.Spec.Ingress)
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "gw-standin", Namespace: nsGateway, Labels: np.Spec.PodSelector.MatchLabels},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{
			Name: "listen", Image: probeImage, ImagePullPolicy: corev1.PullIfNotPresent,
			Command: []string{"/bin/sh", "-c", "while true; do nc -l -p 8080 </dev/null; done"},
			Ports:   []corev1.ContainerPort{{ContainerPort: 8080}},
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: ptrBool(false), RunAsNonRoot: ptrBool(true), RunAsUser: ptrInt64(65534),
				Capabilities:   &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
			},
			ReadinessProbe: &corev1.Probe{ProbeHandler: corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(8080)}},
				PeriodSeconds: 2},
		}}},
	}
	if _, err := lc.cs.CoreV1().Pods(nsGateway).Create(ctx, pod, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		t.Fatalf("stand-in: %v", err)
	}
	if out, err := kubectl(ctx, "-n", nsGateway, "wait", "--for=condition=Ready", "pod/gw-standin", "--timeout=120s"); err != nil {
		t.Fatalf("stand-in not ready: %v %s", err, out)
	}
	p, err := lc.cs.CoreV1().Pods(nsGateway).Get(ctx, "gw-standin", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return p.Status.PodIP
}

func ptrBool(b bool) *bool    { return &b }
func ptrInt64(i int64) *int64 { return &i }
