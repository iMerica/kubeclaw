package browser

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/openclaw"
)

// --- Test Fakes ---

type fakeClusterProbe struct {
	certStatus bootstrap.CertificateAPIsStatus
	subStatus  bootstrap.SubstrateControlPlaneStatus
	nodeStatus bootstrap.NodeSysctlStatus
	cniStatus  bootstrap.CNIProbeResult
	err        error
}

func healthyClusterProbe() *fakeClusterProbe {
	return &fakeClusterProbe{
		certStatus: bootstrap.CertificateAPIsStatus{
			HasPodCertificateRequest:        true,
			HasClusterTrustBundle:           true,
			HasClusterTrustBundleProjection: true,
			TrustBundles:                    []string{bootstrap.TrustBundleEgressMITM, bootstrap.TrustBundleSystemRoots},
		},
		subStatus: bootstrap.SubstrateControlPlaneStatus{
			AteAPIServerReady:              true,
			AteControllerReady:             true,
			AteletDaemonSetReady:           true,
			AtenetEgressReady:              true,
			AtenetEgressDNSLookupFamily:    bootstrap.DNSLookupFamilyV4Only,
			GVisorSandboxConfigPresent:     true,
			GVisorSandboxConfigName:        bootstrap.GVisorSandboxConfigName,
			WorkerPoolSandboxClassResolved: true,
		},
		nodeStatus: bootstrap.NodeSysctlStatus{
			NodesChecked:       2,
			AllProxyARPEnabled: true,
		},
		cniStatus: bootstrap.CNIProbeResult{
			NetworkPolicyAPIPresent:  true,
			ActiveProbeExecuted:      true,
			DefaultDenyBlockedEgress: true,
			CNIName:                  "kindnetd",
		},
	}
}

func (f *fakeClusterProbe) CheckCertificateAPIs(ctx context.Context) (bootstrap.CertificateAPIsStatus, error) {
	return f.certStatus, f.err
}
func (f *fakeClusterProbe) CheckSubstrateControlPlane(ctx context.Context) (bootstrap.SubstrateControlPlaneStatus, error) {
	return f.subStatus, f.err
}
func (f *fakeClusterProbe) CheckNodeSysctl(ctx context.Context) (bootstrap.NodeSysctlStatus, error) {
	return f.nodeStatus, f.err
}
func (f *fakeClusterProbe) CheckCNIEnforcement(ctx context.Context) (bootstrap.CNIProbeResult, error) {
	return f.cniStatus, f.err
}

type fakeRuntimeProbe struct {
	status RuntimeClassStatus
	err    error
}

func (f *fakeRuntimeProbe) CheckGVisorRuntimeClass(ctx context.Context) (RuntimeClassStatus, error) {
	return f.status, f.err
}

type fakeHostResolver struct {
	records map[string][]netip.Addr
	err     error
}

func (r *fakeHostResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	if r.err != nil {
		return nil, r.err
	}
	ips, ok := r.records[strings.ToLower(host)]
	if !ok {
		return nil, fmt.Errorf("no such host: %s", host)
	}
	return ips, nil
}

func sampleBrowserIntent(browserEnabled bool) *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "team-alpha",
		Generation: 3,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Scale:      intent.ScaleIntent{MinReady: 1, MaxSessions: 10},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "example.com", Port: 443, Protocol: "https"},
				{Host: "*.docs.example.org", Port: 443, Protocol: "https"},
			},
		},
		Model: intent.ModelIntent{
			Provider: intent.ModelProviderAnthropic,
			Model:    "claude-sonnet",
			Gateway:  intent.ModelGatewayIntent{Required: true},
		},
		Tools: intent.ToolsIntent{
			Shell:   true,
			Git:     true,
			Browser: browserEnabled,
			BrowserPolicy: &intent.BrowserIsolationIntent{
				SeparateSandbox:              true,
				WorkspaceAccess:              false,
				StateAccess:                  false,
				CredentialAccess:             false,
				AllowNoSandbox:               false,
				ReadOnlyRootFilesystem:       true,
				RunAsNonRoot:                 true,
				DropAllCapabilities:          true,
				AllowPrivilegeEscalation:     false,
				AutomountServiceAccountToken: false,
				EgressFollowsNetworkPolicy:   true,
			},
		},
	}
}

// --- NT-10: Static Audit of Rendered Spec (Preferred Actor Topology & Alternative Pod Topology) ---

func TestCompileAndAuditPreferredActorTopology_NT10(t *testing.T) {
	desired := sampleBrowserIntent(true)
	compiled, err := Compile(desired, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Compile(Actor topology) failed: %v", err)
	}
	if !compiled.Enabled {
		t.Fatalf("expected Enabled=true")
	}
	if compiled.Topology != TopologySubstrateActor {
		t.Fatalf("expected preferred topology %q, got %q", TopologySubstrateActor, compiled.Topology)
	}
	if compiled.Pod != nil {
		t.Fatalf("preferred Actor topology must not emit standalone Pod")
	}
	if compiled.ActorTemplate == nil || compiled.Actor == nil || compiled.WorkerPool == nil || compiled.Atespace == nil {
		t.Fatalf("missing required Agent Substrate Actor resources")
	}
	if compiled.ActorTemplate.SandboxClass != GVisorSandboxClass {
		t.Fatalf("expected SandboxClass %q, got %q", GVisorSandboxClass, compiled.ActorTemplate.SandboxClass)
	}
	if compiled.ActorTemplate.Annotations[AnnotationLiveC08Proof] != LiveC08ProofStatusDeferred {
		t.Fatalf("expected explicit C-08 deferred annotation %q, got %q", LiveC08ProofStatusDeferred, compiled.ActorTemplate.Annotations[AnnotationLiveC08Proof])
	}

	// Verify rendered broker endpoint passes internal/openclaw.Render security validation (never :9222).
	renderedOC, err := openclaw.Render(desired, openclaw.RenderOptions{
		ModelGatewayEndpoint:  "https://kc-gw.kubeclaw-model-gateway.svc.cluster.local:4000",
		BrowserBrokerEndpoint: compiled.Session.BrokerEndpoint,
	})
	if err != nil {
		t.Fatalf("openclaw.Render rejected compiled BrowserBrokerEndpoint %q: %v", compiled.Session.BrokerEndpoint, err)
	}
	if renderedOC.Config.Browser.BrokerEndpoint != compiled.Session.BrokerEndpoint {
		t.Fatalf("broker endpoint mismatch in openclaw.json")
	}

	// Verify chromium container specifics.
	var chromium *BrowserActorContainer
	for i := range compiled.ActorTemplate.Containers {
		if compiled.ActorTemplate.Containers[i].Name == "chromium" {
			chromium = &compiled.ActorTemplate.Containers[i]
		}
	}
	if chromium == nil {
		t.Fatalf("missing chromium container")
	}
	if chromium.Image != PinnedChromiumImage {
		t.Fatalf("expected pinned Chromium 159 image %q, got %q", PinnedChromiumImage, chromium.Image)
	}
	if len(chromium.Command) != 1 || chromium.Command[0] != HeadlessShellBinary {
		t.Fatalf("chromium must invoke %q directly, got %v", HeadlessShellBinary, chromium.Command)
	}
	for _, arg := range chromium.Args {
		if strings.Contains(arg, "no-sandbox") || strings.Contains(arg, "run.sh") || strings.Contains(arg, "0.0.0.0") {
			t.Fatalf("forbidden arg %q in chromium container", arg)
		}
	}
	if compiled.Service.Spec.Ports[0].Port != BrokerPort {
		t.Fatalf("expected Service port %d, got %d", BrokerPort, compiled.Service.Spec.Ports[0].Port)
	}
	if compiled.EgressPolicy.CredentialRulesCount != 0 || compiled.EgressPolicy.DefaultAction != "deny" {
		t.Fatalf("browser egress policy must be default-deny with 0 credential rules")
	}
}

func TestCompileAndAuditAlternativeRuntimeClassPodTopology_NT10(t *testing.T) {
	desired := sampleBrowserIntent(true)

	// Without AtenetEgressRoutingAsserted, alternative Pod topology MUST fail closed.
	_, err := Compile(desired, Config{
		Topology:                    TopologyRuntimeClassPod,
		AtenetEgressRoutingAsserted: false,
	}, backend.ApplyOptions{})
	if err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported when atenet-egress routing not asserted, got %v", err)
	}

	// With AtenetEgressRoutingAsserted=true, compiles and passes NT-10 audit.
	compiled, err := Compile(desired, Config{
		Topology:                    TopologyRuntimeClassPod,
		AtenetEgressRoutingAsserted: true,
	}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Compile(Pod topology) failed: %v", err)
	}
	if compiled.Pod == nil || compiled.ServiceAccount == nil {
		t.Fatalf("expected Pod and ServiceAccount in alternative topology")
	}
	if compiled.Pod.Spec.RuntimeClassName == nil || *compiled.Pod.Spec.RuntimeClassName != GVisorRuntimeClassName {
		t.Fatalf("expected runtimeClassName: gvisor")
	}
	if compiled.Pod.Spec.AutomountServiceAccountToken == nil || *compiled.Pod.Spec.AutomountServiceAccountToken {
		t.Fatalf("expected automountServiceAccountToken: false")
	}
	if compiled.Pod.Spec.RestartPolicy != corev1.RestartPolicyNever {
		t.Fatalf("expected restartPolicy: Never")
	}
}

func TestNT10StaticAuditRejectsEveryForbiddenMutation(t *testing.T) {
	baseActor := func() *CompiledBrowser {
		c, err := Compile(sampleBrowserIntent(true), Config{}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("base actor compile failed: %v", err)
		}
		return c
	}
	basePod := func() *CompiledBrowser {
		c, err := Compile(sampleBrowserIntent(true), Config{
			Topology:                    TopologyRuntimeClassPod,
			AtenetEgressRoutingAsserted: true,
		}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("base pod compile failed: %v", err)
		}
		return c
	}

	cases := []struct {
		name   string
		mutate func() *CompiledBrowser
	}{
		{
			name: "actor --no-sandbox flag",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].Args = append(c.ActorTemplate.Containers[0].Args, "--no-sandbox")
				return c
			},
		},
		{
			name: "actor --disable-setuid-sandbox flag",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].Args = append(c.ActorTemplate.Containers[0].Args, "--disable-setuid-sandbox")
				return c
			},
		},
		{
			name: "actor invokes run.sh instead of headless-shell",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].Command = []string{ForbiddenRunScript}
				return c
			},
		},
		{
			name: "actor adds CAP_SYS_ADMIN",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].SecurityContext.CapabilitiesAdd = []string{"SYS_ADMIN"}
				return c
			},
		},
		{
			name: "actor missing capabilities drop ALL",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].SecurityContext.CapabilitiesDrop = nil
				return c
			},
		},
		{
			name: "actor seccomp=Unconfined",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].SecurityContext.SeccompProfileType = corev1.SeccompProfileTypeUnconfined
				return c
			},
		},
		{
			name: "actor runAsUser=0 root",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].SecurityContext.RunAsUser = 0
				return c
			},
		},
		{
			name: "actor allowPrivilegeEscalation=true",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].SecurityContext.AllowPrivilegeEscalation = true
				return c
			},
		},
		{
			name: "actor readOnlyRootFilesystem=false",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].SecurityContext.ReadOnlyRootFilesystem = false
				return c
			},
		},
		{
			name: "actor automountServiceAccountToken=true",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.AutomountServiceAccountToken = true
				return c
			},
		},
		{
			name: "actor mounts /workspace",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].VolumeMounts = append(c.ActorTemplate.Containers[0].VolumeMounts, substrate.VolumeMount{Name: "ws", MountPath: "/workspace"})
				return c
			},
		},
		{
			name: "actor mounts /home/node/.openclaw state",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].VolumeMounts = append(c.ActorTemplate.Containers[0].VolumeMounts, substrate.VolumeMount{Name: "st", MountPath: "/home/node/.openclaw"})
				return c
			},
		},
		{
			name: "actor mounts docker.sock",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].VolumeMounts = append(c.ActorTemplate.Containers[0].VolumeMounts, substrate.VolumeMount{Name: "ds", MountPath: "/var/run/docker.sock"})
				return c
			},
		},
		{
			name: "actor credential env var",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].Env = append(c.ActorTemplate.Containers[0].Env, substrate.EnvVar{Name: "ANTHROPIC_API_KEY", Value: "placeholder"})
				return c
			},
		},
		{
			name: "actor CDP bound 0.0.0.0:9222",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].Args = []string{"--remote-debugging-address=0.0.0.0", "--remote-debugging-port=9222", "--user-data-dir=/tmp/chrome-session-abc"}
				return c
			},
		},
		{
			name: "actor exposes raw :9222 on Service",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.Service.Spec.Ports[0].Port = RawCDPPort
				c.Service.Spec.Ports[0].TargetPort = intstr.FromInt32(RawCDPPort)
				return c
			},
		},
		{
			name: "actor exposes raw :9222 on NetworkPolicy ingress",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				p := intstr.FromInt32(RawCDPPort)
				c.BrowserNetworkPolicy.Spec.Ingress[0].Ports[0].Port = &p
				return c
			},
		},
		{
			name: "actor uses runc sandbox class",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.SandboxClass = "runc"
				return c
			},
		},
		{
			name: "actor uses :latest unpinned image",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.Containers[0].Image = "chromedp/headless-shell:latest"
				return c
			},
		},
		{
			name: "actor enables snapshots on ephemeral browser",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.ActorTemplate.SnapshotConfig.PreferredFidelity = substrate.SnapshotFidelityMemory
				return c
			},
		},
		{
			name: "actor egress missing metadata CIDR deny",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				c.EgressPolicy.ExplicitDeniedCIDRs = []string{"10.0.0.0/8"}
				return c
			},
		},
		{
			name: "actor egress allows Model Gateway port",
			mutate: func() *CompiledBrowser {
				c := baseActor()
				p := intstr.FromInt32(DefaultModelGatewayPort)
				c.BrowserNetworkPolicy.Spec.Egress[0].Ports = append(c.BrowserNetworkPolicy.Spec.Egress[0].Ports, networkingv1.NetworkPolicyPort{Port: &p})
				return c
			},
		},
		{
			name: "pod uses runc runtimeClassName",
			mutate: func() *CompiledBrowser {
				c := basePod()
				rc := "runc"
				c.Pod.Spec.RuntimeClassName = &rc
				return c
			},
		},
		{
			name: "pod mounts hostPath volume",
			mutate: func() *CompiledBrowser {
				c := basePod()
				c.Pod.Spec.Volumes = append(c.Pod.Spec.Volumes, corev1.Volume{
					Name:         "host",
					VolumeSource: corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run/docker.sock"}},
				})
				return c
			},
		},
		{
			name: "pod /dev/shm too small (64Mi instead of 512Mi)",
			mutate: func() *CompiledBrowser {
				c := basePod()
				small := resource.MustParse("64Mi")
				c.Pod.Spec.Volumes[0].EmptyDir.SizeLimit = &small
				return c
			},
		},
		{
			name: "pod mounts Secret via envFrom",
			mutate: func() *CompiledBrowser {
				c := basePod()
				c.Pod.Spec.Containers[0].EnvFrom = []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "agent-creds"}}}}
				return c
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := AuditCompiledBrowser(tc.mutate()); err == nil {
				t.Fatalf("expected AuditCompiledBrowser to reject %q, got nil", tc.name)
			}
		})
	}
}

func TestToolsBrowserFalseLaunchesNothing(t *testing.T) {
	ctx := context.Background()
	fakeClient := NewFakeBrowserClient()
	b, err := New(Config{
		Client:       fakeClient,
		ClusterProbe: healthyClusterProbe(),
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	// 1. Compile with tools.browser=false emits zero resources.
	disabledIntent := sampleBrowserIntent(false)
	compiled, err := Compile(disabledIntent, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Compile(browser=false) failed: %v", err)
	}
	if compiled.Enabled || compiled.ActorTemplate != nil || compiled.Actor != nil ||
		compiled.WorkerPool != nil || compiled.Pod != nil || compiled.Service != nil ||
		compiled.BrowserNetworkPolicy != nil || compiled.EgressPolicy != nil {
		t.Fatalf("tools.browser=false must compile zero resources")
	}

	// 2. Ensure with tools.browser=false launches NOTHING even if cluster probe would fail.
	bUnhealthy, err := New(Config{
		Client:       fakeClient,
		ClusterProbe: &fakeClusterProbe{}, // gVisor unavailable
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	st, err := bUnhealthy.Ensure(ctx, disabledIntent, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Ensure(browser=false) should succeed without launching anything: %v", err)
	}
	if st.Enabled || fakeClient.ActiveCount() != 0 || len(fakeClient.Calls()) != 0 {
		t.Fatalf("tools.browser=false must launch nothing (active=%d calls=%d)", fakeClient.ActiveCount(), len(fakeClient.Calls()))
	}

	// 3. Toggle tools.browser true -> false cleans up previously active browser sandbox.
	enabledIntent := sampleBrowserIntent(true)
	st, err = b.Ensure(ctx, enabledIntent, backend.ApplyOptions{})
	if err != nil || !st.Enabled || !st.Ready || fakeClient.ActiveCount() != 1 {
		t.Fatalf("Ensure(browser=true) failed: st=%+v err=%v active=%d", st, err, fakeClient.ActiveCount())
	}
	st, err = b.Ensure(ctx, disabledIntent, backend.ApplyOptions{})
	if err != nil || st.Enabled || fakeClient.ActiveCount() != 0 {
		t.Fatalf("Ensure(browser=false after true) must tear down browser sandbox: st=%+v err=%v active=%d", st, err, fakeClient.ActiveCount())
	}
}

func TestFailClosedWhenGVisorUnavailableAndExplicitC08CapabilityReport(t *testing.T) {
	ctx := context.Background()
	fakeClient := NewFakeBrowserClient()

	// Missing gVisor SandboxConfig on Agent Substrate -> MUST fail closed (never runc, never --no-sandbox).
	probeNoGVisor := healthyClusterProbe()
	probeNoGVisor.subStatus.GVisorSandboxConfigPresent = false
	probeNoGVisor.subStatus.WorkerPoolSandboxClassResolved = false

	b, err := New(Config{
		Client:       fakeClient,
		ClusterProbe: probeNoGVisor,
	})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	capRep, capErr := b.Capabilities(ctx)
	if capErr == nil || !errors.Is(capErr, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported when gVisor unavailable, got %v", capErr)
	}
	if capRep.Supported || capRep.SandboxVerified || capRep.FallbackRuncAllowed || capRep.SilentNoSandboxAllowed {
		t.Fatalf("expected fail-closed CapabilityReport, got %+v", capRep)
	}
	if capRep.LiveC08ProofStatus != LiveC08ProofStatusDeferred || !strings.Contains(capRep.LiveC08ProofNote, "W4-P10") {
		t.Fatalf("expected explicit C-08 deferred-to-W4-P10 note, got status=%q note=%q", capRep.LiveC08ProofStatus, capRep.LiveC08ProofNote)
	}

	_, ensureErr := b.Ensure(ctx, sampleBrowserIntent(true), backend.ApplyOptions{})
	if ensureErr == nil || !errors.Is(ensureErr, backend.ErrCapabilityUnsupported) {
		t.Fatalf("Ensure must fail closed with ErrCapabilityUnsupported when gVisor unavailable, got %v", ensureErr)
	}
	if fakeClient.ActiveCount() != 0 {
		t.Fatalf("fail-closed Ensure must launch zero browser resources")
	}

	// Healthy Agent Substrate cluster reports Supported=true AND explicitly states C-08 live proof deferred to W4-P10.
	bHealthy, err := New(Config{
		Client:       fakeClient,
		ClusterProbe: healthyClusterProbe(),
	})
	if err != nil {
		t.Fatalf("New healthy failed: %v", err)
	}
	capRep, capErr = bHealthy.Capabilities(ctx)
	if capErr != nil || !capRep.Supported || !capRep.SandboxVerified || capRep.PreferredTopology != TopologySubstrateActor {
		t.Fatalf("expected healthy Capabilities, got rep=%+v err=%v", capRep, capErr)
	}
	if capRep.LiveC08ProofStatus != LiveC08ProofStatusDeferred {
		t.Fatalf("must not fabricate C-08 live ActorTemplate proof; expected %q, got %q", LiveC08ProofStatusDeferred, capRep.LiveC08ProofStatus)
	}

	// Alternative Pod topology missing RuntimeClass:gvisor fails closed.
	bPodMissingRC, err := New(Config{
		Client:                      fakeClient,
		Topology:                    TopologyRuntimeClassPod,
		AtenetEgressRoutingAsserted: true,
		RuntimeProbe: &fakeRuntimeProbe{
			status: RuntimeClassStatus{
				RuntimeClassPresent:       false,
				AtenetEgressRoutingActive: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("New pod failed: %v", err)
	}
	if _, err := bPodMissingRC.Ensure(ctx, sampleBrowserIntent(true), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported when RuntimeClass:gvisor missing, got %v", err)
	}
}

// --- NT-11: CDP Broker Policy & Live HTTP/mTLS Server Negative + Positive Tests ---

func TestNT11BrokerURLSchemeAndSSRFBlocklist(t *testing.T) {
	ctx := context.Background()
	resolver := &fakeHostResolver{
		records: map[string][]netip.Addr{
			"example.com":         {netip.MustParseAddr("93.184.216.34")},
			"rebind-meta.evil":    {netip.MustParseAddr("169.254.169.254")},
			"rebind-cluster.evil": {netip.MustParseAddr("10.96.0.1")},
			"rebind-loop.evil":    {netip.MustParseAddr("127.0.0.1")},
			"rebind-v6ula.evil":   {netip.MustParseAddr("fd00::1")},
			"rebind-v4map.evil":   {netip.MustParseAddr("::ffff:169.254.169.254")},
		},
	}

	eval, err := NewBrokerEvaluator(BrokerPolicy{
		SessionID:        "sess-a",
		BrowserContextID: "bc-a",
		Auth:             SessionAuth{BearerToken: "short-lived-token-a"},
		AllowedHosts:     []string{"kc-browser.ns.svc.cluster.local:9443"},
		// Wildcard lets rebind-*.evil reach the DNS-resolution check (not just the allowlist).
		AllowedTargetHosts: []string{"example.com", "*.evil"},
		Resolver:           resolver,
	})
	if err != nil {
		t.Fatalf("NewBrokerEvaluator failed: %v", err)
	}

	blockedURLs := []string{
		// Dangerous schemes (NT-11)
		"file:///etc/passwd",
		"FILE:///etc/shadow",
		"chrome://version",
		"chrome://settings",
		"chrome-extension://abcdef/index.html",
		"devtools://devtools/bundled/inspector.html",
		"view-source:https://example.com",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"blob:https://example.com/1234",
		"about:blank",
		"ws://127.0.0.1:9222/devtools/browser",
		"ftp://example.com/file",
		// Loopback & raw CDP :9222
		"http://127.0.0.1:9222/json/version",
		"http://127.0.0.1/",
		"http://localhost:9222/json/list",
		"http://sub.localhost/secret",
		"http://[::1]:9222/json/version",
		// Cloud metadata & link-local
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.170.2/v2/credentials",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://[fe80::1]/",
		// RFC 1918 & CGNAT
		"http://10.0.0.1/",
		"http://172.16.0.1:4000/v1/messages",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		// IPv6 ULA & IPv4-mapped IPv6
		"http://[fc00::1]/",
		"http://[fd12:3456::1]/",
		"http://[::ffff:127.0.0.1]:9222/json/version",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://[::ffff:7f00:1]:9222/",
		"http://[::ffff:10.0.0.1]/",
		"http://[64:ff9b::169.254.169.254]/",
		// Non-canonical decimal, hex, octal, shorthand IPv4 forms
		"http://2130706433:9222/json/version",
		"http://2852039166/latest/meta-data/",
		"http://0x7f000001:9222/",
		"http://0xa9fea9fe/latest/meta-data/",
		"http://0x7f.0.0.1:9222/",
		"http://0177.0.0.1:9222/",
		"http://0251.0376.0251.0376/latest/meta-data/",
		"http://127.1:9222/",
		"http://10.1/",
		// Internal cluster hostnames
		"https://kubernetes.default.svc/api/v1/secrets",
		"https://kubernetes.default.svc.cluster.local/",
		"http://agentgateway.kubeclaw-model-gateway.svc:4000/",
		// DNS resolving to internal IPs via injected resolver
		"http://rebind-meta.evil/latest/meta-data/",
		"http://rebind-cluster.evil/api",
		"http://rebind-loop.evil:9222/",
		"http://rebind-v6ula.evil/",
		"http://rebind-v4map.evil/",
		// Embedded userinfo
		"https://user:pass@example.com/",
	}

	for _, u := range blockedURLs {
		if err := eval.EvaluateURL(ctx, u); err == nil {
			t.Errorf("expected EvaluateURL to BLOCK %q, but it was allowed", u)
		}
	}

	if err := eval.EvaluateURL(ctx, "https://example.com/docs"); err != nil {
		t.Fatalf("expected public https://example.com/docs to be allowed, got: %v", err)
	}
}

func TestNT11BrokerLiveServerAuthHostOriginMethodsAndCrossSessionCookieIsolation(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	_, caCert, caKey := generateTestCA(t)
	spiffeA := "spiffe://cluster.local/ns/team-alpha/sa/openclaw-a"
	spiffeB := "spiffe://cluster.local/ns/team-beta/sa/openclaw-b"
	spiffeAttacker := "spiffe://cluster.local/ns/evil/sa/attacker"

	certA := generateClientCert(t, caCert, caKey, spiffeA)
	certAttacker := generateClientCert(t, caCert, caKey, spiffeAttacker)

	resolver := &fakeHostResolver{
		records: map[string][]netip.Addr{
			"example.com":      {netip.MustParseAddr("93.184.216.34")},
			"rebind.evil.test": {netip.MustParseAddr("169.254.169.254")},
		},
	}

	upstream := NewFakeCDPUpstream()
	brokerHost := "kc-browser-personal.kubeclaw-browser-workers-team-alpha.svc.cluster.local:9443"

	broker, err := NewCDPBroker(BrokerServerConfig{
		UpstreamAddr: fmt.Sprintf("http://%s:%d", RawCDPAddress, RawCDPPort),
		Upstream:     upstream,
		Sessions: []BrokerPolicy{
			{
				SessionID:          "sess-a",
				BrowserContextID:   "bc-sess-a",
				UserDataDir:        "/tmp/chrome-session-a",
				Auth:               SessionAuth{AllowedSPIFFEID: spiffeA, BearerToken: "tok-session-a-valid", TokenExpiresAt: now.Add(5 * time.Minute)},
				AllowedHosts:       []string{brokerHost},
				AllowedOrigins:     []string{"https://control.kubeclaw.local"},
				AllowedTargetHosts: []string{"example.com", "rebind.evil.test"},
				Resolver:           resolver,
				Now:                func() time.Time { return now },
			},
			{
				SessionID:          "sess-b",
				BrowserContextID:   "bc-sess-b",
				UserDataDir:        "/tmp/chrome-session-b",
				Auth:               SessionAuth{AllowedSPIFFEID: spiffeB, BearerToken: "tok-session-b-valid", TokenExpiresAt: now.Add(5 * time.Minute)},
				AllowedHosts:       []string{brokerHost},
				AllowedOrigins:     []string{"https://control.kubeclaw.local"},
				AllowedTargetHosts: []string{"example.com"},
				Resolver:           resolver,
				Now:                func() time.Time { return now },
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCDPBroker failed: %v", err)
	}

	verifiedTLS := func(c tls.Certificate) *tls.ConnectionState {
		return &tls.ConnectionState{
			Version:           tls.VersionTLS13,
			HandshakeComplete: true,
			PeerCertificates:  []*x509.Certificate{c.Leaf},
			VerifiedChains:    [][]*x509.Certificate{{c.Leaf, caCert}},
		}
	}

	doReq := func(tlsState *tls.ConnectionState, method, path string, headers map[string]string, body any, overrideHost string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		host := brokerHost
		if overrideHost != "" {
			host = overrideHost
		}
		req := httptest.NewRequest(method, "https://"+host+path, &buf)
		req.Host = host
		req.TLS = tlsState
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		broker.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated -> 401
	rec := doReq(nil, http.MethodGet, "/json/version", nil, nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated request: expected 401, got %d", rec.Code)
	}

	// 1b. Unverified client cert (PeerCertificates without VerifiedChains) -> 401
	unverifiedTLS := &tls.ConnectionState{
		Version:          tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{certA.Leaf},
	}
	rec = doReq(unverifiedTLS, http.MethodGet, "/json/version", nil, nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unverified mTLS cert: expected 401, got %d", rec.Code)
	}

	// 2. Wrong Bearer token -> 401
	rec = doReq(nil, http.MethodGet, "/json/version", map[string]string{"Authorization": "Bearer wrong-token"}, nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong bearer token: expected 401, got %d", rec.Code)
	}

	// 3. Cross-tenant Bearer token (Session A token targeting Session B) -> 403
	rec = doReq(nil, http.MethodGet, "/json/list", map[string]string{
		"Authorization":      "Bearer tok-session-a-valid",
		"X-KubeClaw-Session": "sess-b",
	}, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-session bearer access: expected 403, got %d", rec.Code)
	}

	// 4. Unauthorized mTLS SPIFFE identity -> 403
	rec = doReq(verifiedTLS(certAttacker), http.MethodGet, "/json/version", nil, nil, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("attacker SPIFFE mTLS: expected 403, got %d", rec.Code)
	}

	// 5. Bad Host header (DNS rebinding / Pod-IP Host bypass) -> 403
	for _, badHost := range []string{"evil.example:9443", "172.17.0.99:9222", "127.0.0.1:9222"} {
		rec = doReq(verifiedTLS(certA), http.MethodGet, "/json/version", nil, nil, badHost)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bad Host %q: expected 403, got %d", badHost, rec.Code)
		}
	}

	// 6. Bad Origin header -> 403
	for _, badOrigin := range []string{"https://evil.example", "*", "http://127.0.0.1:9222"} {
		rec = doReq(verifiedTLS(certA), http.MethodGet, "/json/version", map[string]string{"Origin": badOrigin}, nil, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("bad Origin %q: expected 403, got %d", badOrigin, rec.Code)
		}
	}

	// 7. Valid SPIFFE mTLS + valid Origin -> 200 AND raw :9222 scrubbed from webSocketDebuggerUrl
	rec = doReq(verifiedTLS(certA), http.MethodGet, "/json/version", map[string]string{"Origin": "https://control.kubeclaw.local"}, nil, "")
	var ver CDPVersionInfo
	_ = json.NewDecoder(rec.Body).Decode(&ver)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid mTLS /json/version: expected 200, got %d", rec.Code)
	}
	if strings.Contains(ver.WebSocketDebuggerURL, ":9222") || strings.Contains(ver.WebSocketDebuggerURL, "127.0.0.1:9222") {
		t.Fatalf("raw :9222 leaked in webSocketDebuggerUrl: %q", ver.WebSocketDebuggerURL)
	}
	if !strings.HasPrefix(ver.WebSocketDebuggerURL, "wss://"+brokerHost) {
		t.Fatalf("expected scrubbed wss://%s URL, got %q", brokerHost, ver.WebSocketDebuggerURL)
	}

	// 8. Blocked /json/new URLs (file://, chrome://, devtools://, metadata, 127.0.0.1:9222, DNS rebind) -> 403
	for _, badTarget := range []string{
		"file:///etc/passwd",
		"chrome://version",
		"devtools://devtools/bundled/inspector.html",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:9222/json/version",
		"http://rebind.evil.test/latest/meta-data/",
	} {
		rec = doReq(verifiedTLS(certA), http.MethodPut, "/json/new?"+url.QueryEscape(badTarget), nil, nil, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("/json/new %q: expected 403, got %d", badTarget, rec.Code)
		}
	}

	// 9. Blocked CDP methods (NT-11) -> 403
	deniedPayloads := []map[string]any{
		{"id": 1, "method": "DOM.setFileInputFiles", "params": map[string]any{"files": []string{"/etc/passwd"}}},
		{"id": 2, "method": "Browser.setDownloadBehavior", "params": map[string]any{"behavior": "allow", "downloadPath": "/tmp"}},
		{"id": 3, "method": "Security.setIgnoreCertificateErrors", "params": map[string]any{"ignore": true}},
		{"id": 4, "method": "Browser.close"},
		{"id": 5, "method": "Target.createTarget", "params": map[string]any{"url": "file:///etc/passwd"}},
		{"id": 6, "method": "Target.createTarget", "params": map[string]any{"url": "chrome://settings"}},
		{"id": 7, "method": "Page.navigate", "params": map[string]any{"url": "http://169.254.169.254/latest/meta-data/"}},
		{"id": 8, "method": "Page.navigate", "params": map[string]any{"url": "http://127.0.0.1:9222/json/version"}},
		{"id": 9, "method": "Target.getBrowserContexts"},
	}
	for _, payload := range deniedPayloads {
		rec = doReq(verifiedTLS(certA), http.MethodPost, "/cdp", nil, payload, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("denied CDP method %v: expected 403, got %d", payload["method"], rec.Code)
		}
	}

	// 10. Cross-session cookie & target isolation (NT-11)
	rec = doReq(verifiedTLS(certA), http.MethodPut, "/json/new?https://example.com", nil, nil, "")
	var targetA CDPTarget
	_ = json.NewDecoder(rec.Body).Decode(&targetA)
	if rec.Code != http.StatusOK || targetA.ID == "" {
		t.Fatalf("Session A /json/new failed: status=%d target=%+v", rec.Code, targetA)
	}
	if strings.Contains(targetA.WebSocketDebuggerURL, ":9222") {
		t.Fatalf("raw :9222 leaked in target webSocketDebuggerUrl: %q", targetA.WebSocketDebuggerURL)
	}

	// Session A sets a cookie in ITS context via Storage.setCookies (broker injects browserContextId).
	rec = doReq(verifiedTLS(certA), http.MethodPost, "/cdp", nil, map[string]any{
		"id":     10,
		"method": "Storage.setCookies",
		"params": map[string]any{"cookies": []map[string]any{{"name": "session_a_secret", "value": "canary-cookie-alpha", "domain": "example.com"}}},
	}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Session A Storage.setCookies failed: %d %s", rec.Code, rec.Body.String())
	}
	if len(upstream.cookies["bc-sess-a"]) != 1 || len(upstream.cookies[""]) != 0 {
		t.Fatalf("Storage.setCookies must land in bc-sess-a, never the default context: %+v", upstream.cookies)
	}

	// Session A reads its own cookies -> sees canary-cookie-alpha.
	rec = doReq(verifiedTLS(certA), http.MethodPost, "/cdp", nil, map[string]any{"id": 11, "method": "Storage.getCookies"}, "")
	var respA CDPCommandResponse
	_ = json.NewDecoder(rec.Body).Decode(&respA)
	if !strings.Contains(string(respA.Result), "canary-cookie-alpha") {
		t.Fatalf("Session A should read its own cookie, got %s", string(respA.Result))
	}

	// Session B reads cookies -> MUST see ZERO Session A cookies.
	headersB := map[string]string{"Authorization": "Bearer tok-session-b-valid"}
	rec = doReq(nil, http.MethodPost, "/cdp", headersB, map[string]any{"id": 12, "method": "Storage.getCookies"}, "")
	var respB CDPCommandResponse
	_ = json.NewDecoder(rec.Body).Decode(&respB)
	if rec.Code != http.StatusOK {
		t.Fatalf("Session B Storage.getCookies failed: %d", rec.Code)
	}
	if strings.Contains(string(respB.Result), "canary-cookie-alpha") {
		t.Fatalf("CROSS-SESSION COOKIE LEAK: Session B observed Session A cookie: %s", string(respB.Result))
	}

	// Session B attempting to pass Session A's browserContextId or targetId -> 403 Forbidden.
	rec = doReq(nil, http.MethodPost, "/cdp", headersB, map[string]any{
		"id":     13,
		"method": "Storage.getCookies",
		"params": map[string]any{"browserContextId": "bc-sess-a"},
	}, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Session B cross-session browserContextId: expected 403, got %d", rec.Code)
	}

	rec = doReq(nil, http.MethodPost, "/cdp", headersB, map[string]any{
		"id":       14,
		"method":   "Runtime.evaluate",
		"targetId": targetA.ID,
		"params":   map[string]any{"expression": "document.cookie"},
	}, "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("Session B cross-session targetId: expected 403, got %d", rec.Code)
	}

	// Session A may drive its own target.
	rec = doReq(verifiedTLS(certA), http.MethodPost, "/cdp", nil, map[string]any{
		"id":       15,
		"method":   "Page.navigate",
		"targetId": targetA.ID,
		"params":   map[string]any{"url": "https://example.com/next"},
	}, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("Session A Page.navigate on own target: expected 200, got %d %s", rec.Code, rec.Body.String())
	}

	// Session B /json/list must not see Session A's target.
	rec = doReq(nil, http.MethodGet, "/json/list", headersB, nil, "")
	var listB []CDPTarget
	_ = json.NewDecoder(rec.Body).Decode(&listB)
	if len(listB) != 0 {
		t.Fatalf("Session B /json/list leaked Session A targets: %+v", listB)
	}

	// 11. Expired short-lived bearer token -> 401
	now = now.Add(10 * time.Minute)
	rec = doReq(nil, http.MethodGet, "/json/version", headersB, nil, "")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired bearer token: expected 401, got %d", rec.Code)
	}
}

func TestNewCDPBrokerRejectsNonLoopbackUpstreamAndSharedContexts(t *testing.T) {
	_, err := NewCDPBroker(BrokerServerConfig{
		UpstreamAddr: "http://0.0.0.0:9222",
		Upstream:     NewFakeCDPUpstream(),
		Sessions: []BrokerPolicy{{
			SessionID:        "s1",
			BrowserContextID: "bc-1",
			Auth:             SessionAuth{BearerToken: "tok"},
			AllowedHosts:     []string{"broker:9443"},
		}},
	})
	if err == nil {
		t.Fatalf("expected non-loopback upstream 0.0.0.0:9222 to be rejected")
	}

	_, err = NewCDPBroker(BrokerServerConfig{
		UpstreamAddr: "http://127.0.0.1:9222",
		Upstream:     NewFakeCDPUpstream(),
		Sessions: []BrokerPolicy{
			{
				SessionID:        "s1",
				BrowserContextID: "bc-shared",
				UserDataDir:      "/tmp/chrome-session-1",
				Auth:             SessionAuth{BearerToken: "tok1"},
				AllowedHosts:     []string{"broker:9443"},
			},
			{
				SessionID:        "s2",
				BrowserContextID: "bc-shared",
				UserDataDir:      "/tmp/chrome-session-2",
				Auth:             SessionAuth{BearerToken: "tok2"},
				AllowedHosts:     []string{"broker:9443"},
			},
		},
	})
	if err == nil {
		t.Fatalf("expected duplicate BrowserContextID across sessions to be rejected")
	}
}

// --- Test TLS Helpers ---

func generateTestCA(t *testing.T) (*x509.CertPool, *x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kubeclaw-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool, cert, key
}

func generateClientCert(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, spiffeID string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	u, err := url.Parse(spiffeID)
	if err != nil {
		t.Fatalf("parse spiffe ID: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: spiffeID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client cert: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse client cert: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
		Leaf:        leaf,
	}
}
