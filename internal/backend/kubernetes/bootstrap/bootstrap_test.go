package bootstrap

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	certv1beta1 "k8s.io/api/certificates/v1beta1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	fakediscovery "k8s.io/client-go/discovery/fake"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type stubClusterProbe struct {
	certStatus CertificateAPIsStatus
	certErr    error

	subStatus SubstrateControlPlaneStatus
	subErr    error

	nodeStatus NodeSysctlStatus
	nodeErr    error

	cniRes CNIProbeResult
	cniErr error
}

func (s *stubClusterProbe) CheckCertificateAPIs(context.Context) (CertificateAPIsStatus, error) {
	return s.certStatus, s.certErr
}

func (s *stubClusterProbe) CheckSubstrateControlPlane(context.Context) (SubstrateControlPlaneStatus, error) {
	return s.subStatus, s.subErr
}

func (s *stubClusterProbe) CheckNodeSysctl(context.Context) (NodeSysctlStatus, error) {
	return s.nodeStatus, s.nodeErr
}

func (s *stubClusterProbe) CheckCNIEnforcement(context.Context) (CNIProbeResult, error) {
	return s.cniRes, s.cniErr
}

func healthyProbe() *stubClusterProbe {
	return &stubClusterProbe{
		certStatus: CertificateAPIsStatus{
			HasPodCertificateRequest:        true,
			HasClusterTrustBundle:           true,
			HasClusterTrustBundleProjection: true,
			TrustBundles: []string{
				TrustBundleEgressMITM,
				TrustBundleSystemRoots,
			},
		},
		subStatus: SubstrateControlPlaneStatus{
			AteAPIServerReady:              true,
			AteControllerReady:             true,
			AteletDaemonSetReady:           true,
			AtenetEgressReady:              true,
			AtenetEgressDNSLookupFamily:    DNSLookupFamilyV4Only,
			GVisorSandboxConfigPresent:     true,
			GVisorSandboxConfigName:        GVisorSandboxConfigName,
			WorkerPoolSandboxClassResolved: true,
		},
		nodeStatus: NodeSysctlStatus{
			NodesChecked:          2,
			AllProxyARPEnabled:    true,
			DualStackIPv6Verified: false,
		},
		cniRes: CNIProbeResult{
			NetworkPolicyAPIPresent:  true,
			ActiveProbeExecuted:      true,
			DefaultDenyBlockedEgress: true,
			CNIName:                  "kindnetd",
		},
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", "..", "..", ".."))
}

func TestApprovedDependenciesAndCompatibilityManifest(t *testing.T) {
	if err := ValidateCatalog(); err != nil {
		t.Fatalf("ValidateCatalog() failed: %v", err)
	}

	root := repoRoot(t)
	manifestPath := filepath.Join(root, "deploy", "dependencies", "compatibility-manifest.yaml")
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read compatibility-manifest.yaml: %v", err)
	}

	var parsed struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Spec       struct {
			OpenClaw struct {
				Version string `json:"version"`
				Image   string `json:"image"`
			} `json:"openclaw"`
			AgentSubstrate struct {
				Version    string `json:"version"`
				Commit     string `json:"commit"`
				Components struct {
					AteworkerGvisor   struct{ Image string `json:"image"` } `json:"ateworkerGvisor"`
					Atecontroller     struct{ Image string `json:"image"` } `json:"atecontroller"`
					EnvoyDataplane    struct{ Image string `json:"image"` } `json:"envoyDataplane"`
					Atenet            struct{ Image string `json:"image"` } `json:"atenet"`
					KubernetesSecrets struct{ Image string `json:"image"` } `json:"kubernetesSecrets"`
				} `json:"components"`
			} `json:"agentSubstrate"`
			GVisor struct {
				Version string `json:"version"`
				Bundles struct {
					ARM64 struct {
						URL    string `json:"url"`
						SHA256 string `json:"sha256"`
					} `json:"arm64"`
					AMD64 struct {
						URL    string `json:"url"`
						SHA256 string `json:"sha256"`
					} `json:"amd64"`
				} `json:"bundles"`
			} `json:"gvisor"`
			Agentgateway struct {
				Version         string `json:"version"`
				DataPlaneImage  string `json:"dataPlaneImage"`
				ControllerImage string `json:"controllerImage"`
			} `json:"agentgateway"`
			Chromium struct {
				Version string `json:"version"`
				Image   string `json:"image"`
			} `json:"chromium"`
			EgressDNS struct {
				IPv4OnlyDefault        string `json:"ipv4OnlyDefault"`
				DualStackVerifiedValue string `json:"dualStackVerifiedValue"`
			} `json:"egressDNS"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal compatibility-manifest.yaml: %v", err)
	}
	if parsed.APIVersion != "bootstrap.kubeclaw.ai/v1alpha1" {
		t.Fatalf("compatibility-manifest.yaml apiVersion = %q, want bootstrap.kubeclaw.ai/v1alpha1", parsed.APIVersion)
	}

	if parsed.Spec.OpenClaw.Image != OpenClawImage {
		t.Fatalf("OpenClaw image mismatch: manifest=%q, go=%q", parsed.Spec.OpenClaw.Image, OpenClawImage)
	}
	if parsed.Spec.AgentSubstrate.Version != AgentSubstrateVersion || parsed.Spec.AgentSubstrate.Commit != AgentSubstrateCommit {
		t.Fatalf("Agent Substrate version/commit mismatch: %+v", parsed.Spec.AgentSubstrate)
	}
	if parsed.Spec.AgentSubstrate.Components.AteworkerGvisor.Image != SubstrateAteWorkerGVisorImage {
		t.Fatalf("ateworker-gvisor mismatch")
	}
	if parsed.Spec.AgentSubstrate.Components.Atecontroller.Image != SubstrateAteControllerImage {
		t.Fatalf("atecontroller mismatch")
	}
	if parsed.Spec.AgentSubstrate.Components.EnvoyDataplane.Image != SubstrateEnvoyDataplaneImage {
		t.Fatalf("envoy-dataplane mismatch")
	}
	if parsed.Spec.AgentSubstrate.Components.Atenet.Image != SubstrateAtenetImage {
		t.Fatalf("atenet mismatch")
	}
	if parsed.Spec.AgentSubstrate.Components.KubernetesSecrets.Image != SubstrateKubernetesSecretsImage {
		t.Fatalf("kubernetes-secrets mismatch")
	}
	if parsed.Spec.GVisor.Version != GVisorVersion ||
		parsed.Spec.GVisor.Bundles.ARM64.SHA256 != GVisorBundleARM64SHA256 ||
		parsed.Spec.GVisor.Bundles.AMD64.SHA256 != GVisorBundleAMD64SHA256 {
		t.Fatalf("gVisor bundle mismatch: %+v", parsed.Spec.GVisor)
	}
	if parsed.Spec.Agentgateway.DataPlaneImage != AgentgatewayDataPlaneImage ||
		parsed.Spec.Agentgateway.ControllerImage != AgentgatewayControllerImage {
		t.Fatalf("Agentgateway image mismatch: %+v", parsed.Spec.Agentgateway)
	}
	if parsed.Spec.Chromium.Image != ChromiumImage {
		t.Fatalf("Chromium image mismatch: %q", parsed.Spec.Chromium.Image)
	}
	if parsed.Spec.EgressDNS.IPv4OnlyDefault != DNSLookupFamilyV4Only || parsed.Spec.EgressDNS.DualStackVerifiedValue != DNSLookupFamilyDualStack {
		t.Fatalf("egressDNS mismatch: %+v", parsed.Spec.EgressDNS)
	}

	// Scan all files under deploy/dependencies for zero mutable :latest tags,
	// zero banned component names, and valid image digests in K8s manifests.
	forbiddenTag := ":" + "lat" + "est"
	banned := []string{
		"ka" + "gent",
		"lite" + "llm",
		"blo" + "cky",
		"click" + "stack",
		"tail" + "scale",
	}

	depDir := filepath.Join(root, "deploy", "dependencies")
	err = filepath.WalkDir(depDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(data)
		lower := strings.ToLower(text)
		if strings.Contains(lower, forbiddenTag) {
			t.Fatalf("%s contains forbidden mutable tag %q", path, forbiddenTag)
		}
		for _, term := range banned {
			if strings.Contains(lower, term) {
				t.Fatalf("%s contains forbidden legacy/rejected component reference %q", path, term)
			}
		}
		if strings.Contains(path, string(filepath.Separator)+"substrate"+string(filepath.Separator)) && strings.HasSuffix(path, ".yaml") {
			if err := ValidateRenderedManifest(RenderedManifest{
				Filename: filepath.Base(path),
				YAML:     text,
			}); err != nil {
				t.Fatalf("substrate manifest %s failed validation: %v", path, err)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk deploy/dependencies: %v", err)
	}

	// Verify static substrate manifests contain expected defaults.
	egressYAML, err := os.ReadFile(filepath.Join(depDir, "substrate", "atenet-egress.yaml"))
	if err != nil {
		t.Fatalf("read substrate/atenet-egress.yaml: %v", err)
	}
	if !strings.Contains(string(egressYAML), "dns_lookup_family: V4_ONLY") {
		t.Fatal("deploy/dependencies/substrate/atenet-egress.yaml must default to dns_lookup_family: V4_ONLY")
	}
	credYAML, err := os.ReadFile(filepath.Join(depDir, "substrate", "k8s-credential-provider.yaml"))
	if err != nil {
		t.Fatalf("read substrate/k8s-credential-provider.yaml: %v", err)
	}
	if !strings.Contains(string(credYAML), "policies: []") {
		t.Fatal("deploy/dependencies/substrate/k8s-credential-provider.yaml must default to policies: []")
	}
}

func TestValidateImageReference_C10(t *testing.T) {
	mutableTag := "ghcr.io/openclaw/openclaw:" + "lat" + "est"
	mutableWithDigest := mutableTag + "@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"

	cases := []struct {
		name          string
		ref           string
		requireDigest bool
		wantErr       bool
	}{
		{name: "valid digest-pinned openclaw", ref: OpenClawImage, requireDigest: true, wantErr: false},
		{name: "valid digest-pinned agentgateway", ref: AgentgatewayDataPlaneImage, requireDigest: true, wantErr: false},
		{name: "reject empty", ref: "", requireDigest: true, wantErr: true},
		{name: "reject mutable latest", ref: mutableTag, requireDigest: false, wantErr: true},
		{name: "reject mutable latest even with digest", ref: mutableWithDigest, requireDigest: true, wantErr: true},
		{name: "reject missing digest", ref: "ghcr.io/openclaw/openclaw:2026.6.10", requireDigest: true, wantErr: true},
		{name: "reject truncated digest", ref: "ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052", requireDigest: true, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateImageReference(tc.ref, tc.requireDigest)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q, got nil", tc.ref)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.ref, err)
			}
		})
	}
}

func TestPreflight_HealthyClusterPasses(t *testing.T) {
	checker := NewPreflightChecker(healthyProbe())
	fixedNow := time.Date(2026, 11, 26, 6, 30, 0, 0, time.UTC)
	checker.now = func() time.Time { return fixedNow }

	res, err := checker.Preflight(context.Background())
	if err != nil {
		t.Fatalf("Preflight failed on healthy cluster: %v", err)
	}
	if res.Target != intent.TargetKubernetes {
		t.Fatalf("Target = %q, want %q", res.Target, intent.TargetKubernetes)
	}
	if !res.Ready {
		t.Fatalf("Ready = false, failed checks: %+v", res.FailedRequired())
	}
	if !res.Checked.Equal(fixedNow) {
		t.Fatalf("Checked = %v, want %v", res.Checked, fixedNow)
	}
	if len(res.Checks) < 7 {
		t.Fatalf("expected all 7 preflight checks, got %d", len(res.Checks))
	}
}

func TestPreflight_NT01_FailClosedScenarios(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*stubClusterProbe)
		wantErrIs  error
		wantFailCh string
	}{
		{
			name: "NT-01 missing certificates.k8s.io/v1beta1 (Docker Desktop K8s)",
			mutate: func(p *stubClusterProbe) {
				p.certStatus.HasPodCertificateRequest = false
				p.certStatus.HasClusterTrustBundle = false
				p.certStatus.HasClusterTrustBundleProjection = false
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "certificates-v1beta1-api",
		},
		{
			name: "NT-01 missing ClusterTrustBundleProjection",
			mutate: func(p *stubClusterProbe) {
				p.certStatus.HasClusterTrustBundleProjection = false
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "certificates-v1beta1-api",
		},
		{
			name: "missing Substrate trust bundle egress-mitm.ate.dev",
			mutate: func(p *stubClusterProbe) {
				p.certStatus.TrustBundles = []string{TrustBundleSystemRoots}
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantFailCh: "substrate-trust-bundles",
		},
		{
			name: "missing Substrate trust bundle system-roots.ate.dev",
			mutate: func(p *stubClusterProbe) {
				p.certStatus.TrustBundles = []string{TrustBundleEgressMITM}
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantFailCh: "substrate-trust-bundles",
		},
		{
			name: "missing ate-api-server",
			mutate: func(p *stubClusterProbe) {
				p.subStatus.AteAPIServerReady = false
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantFailCh: "substrate-control-plane",
		},
		{
			name: "missing ate-controller",
			mutate: func(p *stubClusterProbe) {
				p.subStatus.AteControllerReady = false
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantFailCh: "substrate-control-plane",
		},
		{
			name: "missing atelet DaemonSet",
			mutate: func(p *stubClusterProbe) {
				p.subStatus.AteletDaemonSetReady = false
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantFailCh: "substrate-control-plane",
		},
		{
			name: "missing atenet-egress",
			mutate: func(p *stubClusterProbe) {
				p.subStatus.AtenetEgressReady = false
			},
			wantErrIs:  backend.ErrBackendUnavailable,
			wantFailCh: "substrate-control-plane",
		},
		{
			name: "NT-01 missing gvisor SandboxConfig (never falls back to runc)",
			mutate: func(p *stubClusterProbe) {
				p.subStatus.GVisorSandboxConfigPresent = false
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "gvisor-sandboxconfig",
		},
		{
			name: "NT-01 WorkerPool.status.sandboxClasses unresolved",
			mutate: func(p *stubClusterProbe) {
				p.subStatus.WorkerPoolSandboxClassResolved = false
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "gvisor-sandboxconfig",
		},
		{
			name: "NT-01 missing net.ipv4.conf.all.proxy_arp=1",
			mutate: func(p *stubClusterProbe) {
				p.nodeStatus.AllProxyARPEnabled = false
				p.nodeStatus.FailingNodes = []string{"worker-1"}
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "node-proxy-arp",
		},
		{
			name: "NT-01 NetworkPolicy API present WITHOUT active probe MUST fail closed",
			mutate: func(p *stubClusterProbe) {
				p.cniRes.NetworkPolicyAPIPresent = true
				p.cniRes.ActiveProbeExecuted = false
				p.cniRes.DefaultDenyBlockedEgress = false
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "cni-networkpolicy-enforcement",
		},
		{
			name: "NT-01 active CNI probe observed egress leak MUST fail closed",
			mutate: func(p *stubClusterProbe) {
				p.cniRes.NetworkPolicyAPIPresent = true
				p.cniRes.ActiveProbeExecuted = true
				p.cniRes.DefaultDenyBlockedEgress = false
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "cni-networkpolicy-enforcement",
		},
		{
			name: "ADR-008 atenet-egress ALL on IPv4-only cluster MUST fail closed",
			mutate: func(p *stubClusterProbe) {
				p.nodeStatus.DualStackIPv6Verified = false
				p.subStatus.AtenetEgressDNSLookupFamily = DNSLookupFamilyDualStack
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "egress-dns-lookup-family",
		},
		{
			name: "probe error fails closed",
			mutate: func(p *stubClusterProbe) {
				p.cniErr = errors.New("probe pod timed out")
			},
			wantErrIs:  backend.ErrCapabilityUnsupported,
			wantFailCh: "cni-networkpolicy-enforcement",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			probe := healthyProbe()
			tc.mutate(probe)

			checker := NewPreflightChecker(probe)
			res, err := checker.Preflight(context.Background())
			if err == nil {
				t.Fatalf("expected fail-closed error, got nil (res=%+v)", res)
			}
			if res.Ready {
				t.Fatal("expected PreflightResult.Ready == false")
			}
			if !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("errors.Is(err, %v) = false; got %v", tc.wantErrIs, err)
			}

			var bErr *backend.BackendError
			if !errors.As(err, &bErr) {
				t.Fatalf("expected *backend.BackendError, got %T", err)
			}
			if strings.TrimSpace(bErr.Remediation) == "" {
				t.Fatal("expected non-empty Remediation on BackendError")
			}

			failed := res.FailedRequired()
			if len(failed) == 0 {
				t.Fatal("expected at least one failed required PreflightCheck")
			}
			foundCheck := false
			for _, f := range failed {
				if f.Name == tc.wantFailCh {
					foundCheck = true
					break
				}
			}
			if !foundCheck {
				t.Fatalf("expected failed check %q in %+v", tc.wantFailCh, failed)
			}
		})
	}
}

type fakeNodeInspector struct {
	status NodeSysctlStatus
	err    error
}

func (f fakeNodeInspector) InspectNodes(_ context.Context, nodes []corev1.Node) (NodeSysctlStatus, error) {
	st := f.status
	if st.NodesChecked == 0 {
		st.NodesChecked = len(nodes)
	}
	return st, f.err
}

type fakeCNIProbe struct {
	res CNIProbeResult
	err error
}

func (f fakeCNIProbe) ProbeDefaultDenyEgress(context.Context) (CNIProbeResult, error) {
	return f.res, f.err
}

func TestKubeClusterProbe_DiscoveryAndFakes(t *testing.T) {
	ctx := context.Background()

	// 1. Missing certificates.k8s.io/v1beta1 (Docker Desktop K8s) + nil CNI/sysctl probes fail closed.
	emptyClient := k8sfake.NewSimpleClientset()
	emptyClient.Discovery().(*fakediscovery.FakeDiscovery).Resources = []*metav1.APIResourceList{
		{
			GroupVersion: NetworkPolicyGroupVer,
			APIResources: []metav1.APIResource{{Name: "networkpolicies"}},
		},
	}
	emptyDyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		SandboxConfigGVR: "SandboxConfigList",
		WorkerPoolGVR:    "WorkerPoolList",
	})
	probeMissing := NewKubeClusterProbe(emptyClient, emptyDyn, KubeProbeOptions{})
	resMissing, err := NewPreflightChecker(probeMissing).Preflight(ctx)
	if err == nil || resMissing.Ready {
		t.Fatalf("expected fail-closed preflight on cluster missing certificates.k8s.io/v1beta1, got ready=%v err=%v", resMissing.Ready, err)
	}
	if !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported, got %v", err)
	}

	// Verify CNI probe without active runner fails closed even though NetworkPolicy API is present.
	cniOnly, err := probeMissing.CheckCNIEnforcement(ctx)
	if err != nil {
		t.Fatalf("CheckCNIEnforcement error: %v", err)
	}
	if !cniOnly.NetworkPolicyAPIPresent || cniOnly.ActiveProbeExecuted || cniOnly.DefaultDenyBlockedEgress {
		t.Fatalf("expected API present but unverified active probe, got %+v", cniOnly)
	}

	// 2. Full healthy K8s discovery + Substrate objects.
	replicas := int32(1)
	client := k8sfake.NewSimpleClientset(
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node-1"}},
		&certv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: TrustBundleEgressMITM},
			Spec:       certv1beta1.ClusterTrustBundleSpec{SignerName: TrustBundleEgressMITM + "/ca", TrustBundle: "pem"},
		},
		&certv1beta1.ClusterTrustBundle{
			ObjectMeta: metav1.ObjectMeta{Name: TrustBundleSystemRoots},
			Spec:       certv1beta1.ClusterTrustBundleSpec{SignerName: TrustBundleSystemRoots + "/ca", TrustBundle: "pem"},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "ate-api-server", Namespace: SubstrateNamespace},
			Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
			Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "ate-controller", Namespace: SubstrateNamespace},
			Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
			Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
		},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "atenet-egress", Namespace: SubstrateNamespace},
			Spec:       appsv1.DeploymentSpec{Replicas: &replicas},
			Status:     appsv1.DeploymentStatus{ReadyReplicas: 1},
		},
		&appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "atelet", Namespace: SubstrateNamespace},
			Status:     appsv1.DaemonSetStatus{DesiredNumberScheduled: 1, NumberReady: 1},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "atenet-egress", Namespace: SubstrateNamespace},
			Data: map[string]string{
				"z-other.yaml":    "dns_lookup_family: ALL # should not override sorted key\n",
				"egress-dns.yaml": "dns_lookup_family: V4_ONLY # IPv4-only default\n",
			},
		},
	)
	client.Discovery().(*fakediscovery.FakeDiscovery).Resources = []*metav1.APIResourceList{
		{
			GroupVersion: CertAPIGroupVersion,
			APIResources: []metav1.APIResource{
				{Name: "podcertificaterequests"},
				{Name: "clustertrustbundles"},
			},
		},
		{
			GroupVersion: NetworkPolicyGroupVer,
			APIResources: []metav1.APIResource{{Name: "networkpolicies"}},
		},
	}

	scheme := runtime.NewScheme()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		SandboxConfigGVR: "SandboxConfigList",
		WorkerPoolGVR:    "WorkerPoolList",
	},
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": AteAPIGroupVersion,
				"kind":       "SandboxConfig",
				"metadata": map[string]any{
					"name": GVisorSandboxConfigName,
				},
				"spec": map[string]any{
					"sandboxClass": GVisorSandboxClass,
				},
			},
		},
		&unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": AteAPIGroupVersion,
				"kind":       "WorkerPool",
				"metadata": map[string]any{
					"name":      "openclaw-pool",
					"namespace": DefaultWorkerNamespace,
				},
				"status": map[string]any{
					"sandboxClasses": []any{
						map[string]any{
							"name": GVisorSandboxClass,
							"configRef": map[string]any{
								"name": GVisorSandboxConfigName,
							},
							"conditions": []any{
								map[string]any{
									"type":   "Resolved",
									"status": "True",
								},
							},
						},
					},
				},
			},
		},
	)

	probeOK := NewKubeClusterProbe(client, dyn, KubeProbeOptions{
		NodeInspector: fakeNodeInspector{
			status: NodeSysctlStatus{AllProxyARPEnabled: true},
		},
		CNIProbe: fakeCNIProbe{
			res: CNIProbeResult{
				// Intentionally leave NetworkPolicyAPIPresent false to confirm discovery populates it.
				ActiveProbeExecuted:      true,
				DefaultDenyBlockedEgress: true,
				CNIName:                  "kindnetd",
			},
		},
	})

	resOK, err := NewPreflightChecker(probeOK).Preflight(ctx)
	if err != nil {
		t.Fatalf("expected healthy KubeClusterProbe preflight to pass, got err=%v checks=%+v", err, resOK.Checks)
	}
	if !resOK.Ready {
		t.Fatal("expected Ready=true")
	}
}

func TestBootstrapPlan_PrivilegedConsentAndDeterminism(t *testing.T) {
	ctx := context.Background()

	// Missing privileged consent MUST fail closed.
	_, err := Plan(ctx, BootstrapOptions{
		AllowPrivilegedInstall: false,
	})
	if err == nil {
		t.Fatal("expected Plan to fail closed when AllowPrivilegedInstall=false")
	}
	if !backend.IsFailClosed(err) {
		t.Fatalf("expected backend.IsFailClosed(err) == true, got %v", err)
	}
	var bErr *backend.BackendError
	if !errors.As(err, &bErr) || !strings.Contains(bErr.Remediation, "AllowPrivilegedInstall") {
		t.Fatalf("expected BackendError with AllowPrivilegedInstall remediation, got %v", err)
	}

	opts := BootstrapOptions{
		AllowPrivilegedInstall: true,
		Architecture:           "arm64",
		ClusterProbe:           healthyProbe(),
	}
	planA, err := Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan A failed: %v", err)
	}
	planB, err := Plan(ctx, opts)
	if err != nil {
		t.Fatalf("Plan B failed: %v", err)
	}
	if planA.PlanDigest == "" || planA.PlanDigest != planB.PlanDigest {
		t.Fatalf("PlanDigest not deterministic: A=%q B=%q", planA.PlanDigest, planB.PlanDigest)
	}
	if len(planA.Manifests) != 8 {
		t.Fatalf("expected 8 manifests, got %d", len(planA.Manifests))
	}

	privCount := 0
	for _, s := range planA.Steps {
		if s.Privileged {
			privCount++
		}
	}
	if privCount != 2 {
		t.Fatalf("expected 2 privileged steps (atelet, WorkerPool), got %d", privCount)
	}

	for _, m := range planA.Manifests {
		if err := ValidateRenderedManifest(m); err != nil {
			t.Fatalf("manifest %s failed validation: %v", m.Filename, err)
		}
	}

	ateCtrl := findManifest(t, planA, "04-ate-controller.yaml")
	for _, want := range []string{"kind: ServiceAccount", "volumeMounts:", "volumes:", "/run/servicedns-ca", "/run/podidentity.podcert.ate.dev"} {
		if !strings.Contains(ateCtrl.YAML, want) {
			t.Fatalf("04-ate-controller.yaml missing %q", want)
		}
	}
	egress := findManifest(t, planA, "05-atenet-egress.yaml")
	for _, want := range []string{"kind: ServiceAccount", "volumeMounts:", "volumes:", "/etc/atenet-egress", "/run/servicedns-ca", "/run/podidentity.podcert.ate.dev"} {
		if !strings.Contains(egress.YAML, want) {
			t.Fatalf("05-atenet-egress.yaml missing %q", want)
		}
	}
	credProv := findManifest(t, planA, "06-k8s-credential-provider.yaml")
	for _, want := range []string{"kind: ServiceAccount", "volumeMounts:", "volumes:", "/etc/credential-provider", "policies: []"} {
		if !strings.Contains(credProv.YAML, want) {
			t.Fatalf("06-k8s-credential-provider.yaml missing %q", want)
		}
	}
	ateletMeta := findManifest(t, planA, "07-atelet-bootstrap-metadata.yaml")
	if ateletMeta.Kind != "ConfigMap" || ateletMeta.Name != "kubeclaw-atelet-bootstrap-metadata" || !ateletMeta.Privileged {
		t.Fatalf("unexpected Step 7 manifest metadata: %+v", ateletMeta)
	}
	if !strings.Contains(ateletMeta.YAML, "kind: ConfigMap") || !strings.Contains(ateletMeta.YAML, "name: kubeclaw-atelet-bootstrap-metadata") {
		t.Fatalf("07-atelet-bootstrap-metadata.yaml YAML mismatch:\n%s", ateletMeta.YAML)
	}
}

func TestBootstrapPlan_IPv4OnlyVsDualStack(t *testing.T) {
	ctx := context.Background()

	// 1. Default IPv4-only cluster renders dns_lookup_family: V4_ONLY.
	v4Plan, err := Plan(ctx, BootstrapOptions{
		AllowPrivilegedInstall: true,
		DualStackIPv6Verified:  false,
		Architecture:           "arm64",
		ClusterProbe:           healthyProbe(),
	})
	if err != nil {
		t.Fatalf("IPv4-only Plan failed: %v", err)
	}
	if v4Plan.DNSLookupFamily != DNSLookupFamilyV4Only {
		t.Fatalf("DNSLookupFamily = %q, want %q", v4Plan.DNSLookupFamily, DNSLookupFamilyV4Only)
	}
	egressManifest := findManifest(t, v4Plan, "05-atenet-egress.yaml")
	if !strings.Contains(egressManifest.YAML, "dns_lookup_family: V4_ONLY") {
		t.Fatalf("expected dns_lookup_family: V4_ONLY in 05-atenet-egress.yaml, got:\n%s", egressManifest.YAML)
	}
	if strings.Contains(egressManifest.YAML, "dns_lookup_family: ALL") {
		t.Fatal("IPv4-only plan must not emit dns_lookup_family: ALL")
	}

	// 2. DualStackIPv6Verified=true when probe has NOT verified IPv6 MUST fail closed.
	_, err = Plan(ctx, BootstrapOptions{
		AllowPrivilegedInstall: true,
		DualStackIPv6Verified:  true,
		Architecture:           "arm64",
		ClusterProbe:           healthyProbe(), // DualStackIPv6Verified=false
	})
	if err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("expected ErrCapabilityUnsupported when DualStackIPv6Verified=true on IPv4-only probe, got %v", err)
	}

	// 3. DualStackIPv6Verified=true when probe confirms IPv6 renders dns_lookup_family: ALL.
	dualProbe := healthyProbe()
	dualProbe.nodeStatus.DualStackIPv6Verified = true
	dualPlan, err := Plan(ctx, BootstrapOptions{
		AllowPrivilegedInstall: true,
		DualStackIPv6Verified:  true,
		Architecture:           "amd64",
		ClusterProbe:           dualProbe,
	})
	if err != nil {
		t.Fatalf("Dual-stack Plan failed: %v", err)
	}
	if dualPlan.DNSLookupFamily != DNSLookupFamilyDualStack {
		t.Fatalf("DNSLookupFamily = %q, want %q", dualPlan.DNSLookupFamily, DNSLookupFamilyDualStack)
	}
	dualEgress := findManifest(t, dualPlan, "05-atenet-egress.yaml")
	if !strings.Contains(dualEgress.YAML, "dns_lookup_family: ALL") {
		t.Fatalf("expected dns_lookup_family: ALL in dual-stack 05-atenet-egress.yaml, got:\n%s", dualEgress.YAML)
	}

	// 4. Direct helper check.
	if cmV4 := RenderAtenetEgressConfigMap("ate-system", false); !strings.Contains(cmV4, "dns_lookup_family: V4_ONLY") {
		t.Fatalf("RenderAtenetEgressConfigMap(false) missing V4_ONLY:\n%s", cmV4)
	}
	if cmAll := RenderAtenetEgressConfigMap("ate-system", true); !strings.Contains(cmAll, "dns_lookup_family: ALL") {
		t.Fatalf("RenderAtenetEgressConfigMap(true) missing ALL:\n%s", cmAll)
	}
}

func findManifest(t *testing.T, p *BootstrapPlan, filename string) RenderedManifest {
	t.Helper()
	for _, m := range p.Manifests {
		if m.Filename == filename {
			return m
		}
	}
	t.Fatalf("manifest %q not found in plan", filename)
	return RenderedManifest{}
}
