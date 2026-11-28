package model_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/iMerica/kubeclaw/internal/backend"
	k8smodel "github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func testIntent(provider intent.ModelProvider, modelName string) *intent.OpenClawIntent {
	rpm := int32(60)
	tpm := int32(100000)
	return &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "agents",
		Generation: 5,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
			},
		},
		Credentials: []intent.CredentialIntent{
			{
				Name:       string(provider),
				SecretName: string(provider) + "-api-key",
				SecretKey:  "api-key",
				Expose:     intent.CredentialExposeGateway,
			},
		},
		Model: intent.ModelIntent{
			Provider:      provider,
			Model:         modelName,
			AllowedModels: []string{modelName},
			Limits: intent.ModelLimitsIntent{
				RequestsPerMinute: &rpm,
				TokensPerMinute:   &tpm,
			},
			Gateway: intent.ModelGatewayIntent{
				Required:                true,
				UnsafeAllowDirectEgress: false,
			},
			GatewayCredentials: []string{string(provider)},
		},
	}
}

func TestModelGatewayLifecycleAndIdempotency(t *testing.T) {
	ctx := context.Background()
	mem := k8smodel.NewMemoryApplier()
	gw, err := k8smodel.New(k8smodel.Options{
		Applier:      mem,
		OTLPEndpoint: "http://otel-collector.otel-system.svc.cluster.local:4318",
	})
	if err != nil {
		t.Fatalf("model.New failed: %v", err)
	}

	desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
	ref := backend.WorkloadRefFromIntent(desired)

	// DryRun must validate and return status without persisting.
	dryStatus, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("ReconcileGateway(DryRun=true) failed: %v", err)
	}
	if !dryStatus.Ready || !dryStatus.StrictAuthVerified || !dryStatus.DirectEgressBlocked {
		t.Fatalf("unexpected DryRun status: %+v", dryStatus)
	}
	if mem.Count() != 0 {
		t.Fatalf("DryRun unexpectedly persisted %d entries", mem.Count())
	}

	// Real reconcile.
	st, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("ReconcileGateway failed: %v", err)
	}
	if !st.Ready || !st.StrictAuthVerified || !st.DirectEgressBlocked {
		t.Fatalf("unexpected status: %+v", st)
	}
	if st.Provider != intent.ModelProviderAnthropic {
		t.Fatalf("Provider = %q, want anthropic", st.Provider)
	}
	if st.ObservedGeneration != desired.Generation {
		t.Fatalf("ObservedGeneration = %d, want %d", st.ObservedGeneration, desired.Generation)
	}
	if !strings.Contains(st.Endpoint, ".kubeclaw-model-gateway.svc.cluster.local:8080") {
		t.Fatalf("Endpoint %q does not target isolated namespace kubeclaw-model-gateway", st.Endpoint)
	}

	// GatewayStatus returns verified state.
	obs, err := gw.GatewayStatus(ctx, ref)
	if err != nil {
		t.Fatalf("GatewayStatus failed: %v", err)
	}
	if !obs.Ready || !obs.StrictAuthVerified || !obs.DirectEgressBlocked {
		t.Fatalf("unexpected observed status: %+v", obs)
	}

	// Idempotent re-reconcile at higher generation.
	desired.Generation = 6
	st2, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("idempotent ReconcileGateway failed: %v", err)
	}
	if st2.ObservedGeneration != 6 {
		t.Fatalf("ObservedGeneration = %d, want 6", st2.ObservedGeneration)
	}

	// Delete + idempotent re-delete.
	if err := gw.DeleteGateway(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("DeleteGateway failed: %v", err)
	}
	if err := gw.DeleteGateway(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent DeleteGateway failed: %v", err)
	}

	// GatewayStatus after delete returns backend.ErrNotFound.
	if _, err := gw.GatewayStatus(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("GatewayStatus after DeleteGateway = %v, want ErrNotFound", err)
	}
}

func TestModelGatewayAllProvidersAndFallbacks(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name     string
		provider intent.ModelProvider
		model    string
		baseURL  string
	}{
		{name: "anthropic", provider: intent.ModelProviderAnthropic, model: "claude-sonnet"},
		{name: "openai", provider: intent.ModelProviderOpenAI, model: "gpt-5"},
		{name: "gemini", provider: intent.ModelProviderGemini, model: "gemini-2.5-pro"},
		{name: "vertex", provider: intent.ModelProviderVertex, model: "gemini-2.5-flash"},
		{name: "custom", provider: intent.ModelProviderCustom, model: "llama-3.3-70b", baseURL: "https://llm.internal.example.com/v1"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mem := k8smodel.NewMemoryApplier()
			gw, err := k8smodel.New(k8smodel.Options{Applier: mem})
			if err != nil {
				t.Fatalf("model.New failed: %v", err)
			}
			desired := testIntent(tc.provider, tc.model)
			desired.Model.BaseURL = tc.baseURL
			desired.Model.AllowedModels = []string{tc.model, "fallback-model-a", "fallback-model-b"}
			desired.Model.Fallbacks = []intent.ModelFallbackIntent{
				{Provider: intent.ModelProviderOpenAI, Model: "fallback-model-a"},
				{Provider: intent.ModelProviderGemini, Model: "fallback-model-b"},
			}

			st, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{})
			if err != nil {
				t.Fatalf("ReconcileGateway(%s) failed: %v", tc.name, err)
			}
			if st.Provider != tc.provider {
				t.Fatalf("Provider = %q, want %q", st.Provider, tc.provider)
			}

			stored, err := mem.Get(ctx, backend.WorkloadRefFromIntent(desired), k8smodel.DefaultGatewayNamespace)
			if err != nil {
				t.Fatalf("MemoryApplier.Get failed: %v", err)
			}
			groups := stored.Bundle.Config.Binds[0].Listeners[0].Routes[0].Backends[0].AI.Groups
			if len(groups) != 3 {
				t.Fatalf("expected 3 ordered provider groups (primary + 2 fallbacks), got %d", len(groups))
			}
			if groups[0].Providers[0].Model != tc.model {
				t.Fatalf("primary group model = %q, want %q", groups[0].Providers[0].Model, tc.model)
			}
			if groups[1].Providers[0].OpenAI == nil || groups[1].Providers[0].Model != "fallback-model-a" {
				t.Fatalf("fallback[0] mismatch: %+v", groups[1].Providers[0])
			}
			if groups[2].Providers[0].Gemini == nil || groups[2].Providers[0].Model != "fallback-model-b" {
				t.Fatalf("fallback[1] mismatch: %+v", groups[2].Providers[0])
			}
		})
	}
}

func TestClientSetApplierReconcileAndDelete(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	applier, err := k8smodel.NewClientSetApplier(cs)
	if err != nil {
		t.Fatalf("NewClientSetApplier failed: %v", err)
	}
	gw, err := k8smodel.New(k8smodel.Options{
		Applier:      applier,
		OTLPEndpoint: "http://otel-collector.otel-system.svc.cluster.local:4318",
	})
	if err != nil {
		t.Fatalf("model.New failed: %v", err)
	}

	desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
	ref := backend.WorkloadRefFromIntent(desired)
	resName := k8smodel.ResourceName(ref)

	st, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("ReconcileGateway via ClientSetApplier failed: %v", err)
	}
	// F4: the fake clientset has no running pods, so Ready must be false.
	if st.Ready || !st.StrictAuthVerified || !st.DirectEgressBlocked {
		t.Fatalf("unexpected status: %+v", st)
	}

	// Verify all 6 Kubernetes resources exist in the isolated namespace.
	if _, err := cs.CoreV1().Namespaces().Get(ctx, k8smodel.DefaultGatewayNamespace, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected isolated Namespace: %v", err)
	}
	if _, err := cs.CoreV1().ServiceAccounts(k8smodel.DefaultGatewayNamespace).Get(ctx, resName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected ServiceAccount: %v", err)
	}
	if _, err := cs.CoreV1().ConfigMaps(k8smodel.DefaultGatewayNamespace).Get(ctx, resName+"-config", metav1.GetOptions{}); err != nil {
		t.Fatalf("expected ConfigMap: %v", err)
	}
	if _, err := cs.AppsV1().Deployments(k8smodel.DefaultGatewayNamespace).Get(ctx, resName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected Deployment: %v", err)
	}
	if _, err := cs.CoreV1().Services(k8smodel.DefaultGatewayNamespace).Get(ctx, resName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected Service: %v", err)
	}
	if _, err := cs.NetworkingV1().NetworkPolicies(k8smodel.DefaultGatewayNamespace).Get(ctx, resName, metav1.GetOptions{}); err != nil {
		t.Fatalf("expected NetworkPolicy: %v", err)
	}

	// Idempotent second reconcile updates in place.
	desired.Generation = 9
	if _, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("second ReconcileGateway failed: %v", err)
	}

	// GatewayStatus re-reads live objects and re-audits manifests.
	obs, err := gw.GatewayStatus(ctx, ref)
	if err != nil {
		t.Fatalf("GatewayStatus via ClientSetApplier failed: %v", err)
	}
	// F4: no live pods in the fake clientset, so Ready stays false.
	if obs.Ready || !obs.StrictAuthVerified {
		t.Fatalf("expected audited not-ready status, got: %+v", obs)
	}

	// DeleteGateway cleans up workload resources idempotently.
	if err := gw.DeleteGateway(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("DeleteGateway failed: %v", err)
	}
	if err := gw.DeleteGateway(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent DeleteGateway failed: %v", err)
	}
	if _, err := gw.GatewayStatus(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("GatewayStatus after Delete = %v, want ErrNotFound", err)
	}
}

// conformanceWrapper plugs our real production ModelGateway into a FakeBackend
// harness so the shared Wave 2 conformance suite exercises our real implementation.
type conformanceWrapper struct {
	*conformance.FakeBackend
	gw backend.ModelGatewayBackend
}

func (w *conformanceWrapper) ModelGateway() backend.ModelGatewayBackend {
	return w.gw
}

func TestConformancePortableSuiteWithProductionModelGateway(t *testing.T) {
	gw, err := k8smodel.New(k8smodel.Options{
		Applier: k8smodel.NewMemoryApplier(),
	})
	if err != nil {
		t.Fatalf("model.New failed: %v", err)
	}

	caps := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
	caps.ModelGateway = k8smodel.Capabilities()

	fb := conformance.NewFakeBackend(
		intent.TargetKubernetes,
		conformance.WithFakeName("kubernetes-agentgateway-v1.7.0"),
		conformance.WithFakeCapabilities(caps),
	)
	wrapped := &conformanceWrapper{FakeBackend: fb, gw: gw}

	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: wrapped,
		Target:  intent.TargetKubernetes,
	})
}

// TestDeployModelGatewayStandaloneManifestsHardened audits every checked-in
// manifest under deploy/model-gateway/** against C-05, C-06, C-07, and C-10.
func TestDeployModelGatewayStandaloneManifestsHardened(t *testing.T) {
	deployDir := filepath.Join("..", "..", "..", "..", "deploy", "model-gateway")

	readFile := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(deployDir, name))
		if err != nil {
			t.Fatalf("read deploy/model-gateway/%s: %v", name, err)
		}
		return b
	}

	// Ensure zero RBAC files or :latest tags exist anywhere under deploy/model-gateway.
	entries, err := os.ReadDir(deployDir)
	if err != nil {
		t.Fatalf("readdir %s: %v", deployDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw := string(readFile(entry.Name()))
		if strings.Contains(strings.ToLower(raw), ":latest") {
			t.Fatalf("deploy/model-gateway/%s contains forbidden :latest image tag (C-10)", entry.Name())
		}
		for _, forbiddenKind := range []string{"kind: ClusterRole", "kind: ClusterRoleBinding", "kind: Role", "kind: RoleBinding", "kind: Ingress"} {
			if strings.Contains(raw, forbiddenKind) {
				t.Fatalf("deploy/model-gateway/%s contains forbidden %s (C-06/C-10)", entry.Name(), forbiddenKind)
			}
		}
		if err := k8smodel.ValidateNoSecretLeaks(raw); err != nil {
			t.Fatalf("deploy/model-gateway/%s failed secret hygiene check: %v", entry.Name(), err)
		}
	}

	var ns corev1.Namespace
	if err := sigsyaml.Unmarshal(readFile("namespace.yaml"), &ns); err != nil {
		t.Fatalf("unmarshal namespace.yaml: %v", err)
	}
	var sa corev1.ServiceAccount
	if err := sigsyaml.Unmarshal(readFile("serviceaccount.yaml"), &sa); err != nil {
		t.Fatalf("unmarshal serviceaccount.yaml: %v", err)
	}
	var cm corev1.ConfigMap
	if err := sigsyaml.Unmarshal(readFile("configmap.yaml"), &cm); err != nil {
		t.Fatalf("unmarshal configmap.yaml: %v", err)
	}
	var dep appsv1.Deployment
	if err := sigsyaml.Unmarshal(readFile("deployment.yaml"), &dep); err != nil {
		t.Fatalf("unmarshal deployment.yaml: %v", err)
	}
	var svc corev1.Service
	if err := sigsyaml.Unmarshal(readFile("service.yaml"), &svc); err != nil {
		t.Fatalf("unmarshal service.yaml: %v", err)
	}
	var np networkingv1.NetworkPolicy
	if err := sigsyaml.Unmarshal(readFile("networkpolicy.yaml"), &np); err != nil {
		t.Fatalf("unmarshal networkpolicy.yaml: %v", err)
	}

	bundle := &k8smodel.ManifestBundle{
		Namespace:      &ns,
		ServiceAccount: &sa,
		ConfigMap:      &cm,
		Deployment:     &dep,
		Service:        &svc,
		NetworkPolicy:  &np,
	}

	if err := k8smodel.ValidateManifestBundle(bundle, "agents", []string{"agents", "tenant-a"}); err != nil {
		t.Fatalf("deploy/model-gateway standalone bundle failed security audit: %v", err)
	}

	// Verify exact digest-pinned Agentgateway v1.7.0 image in deployment.yaml.
	gotImage := dep.Spec.Template.Spec.Containers[0].Image
	if gotImage != k8smodel.DefaultAgentgatewayImage {
		t.Fatalf("deployment.yaml image = %q, want %q", gotImage, k8smodel.DefaultAgentgatewayImage)
	}

	// Verify kustomization.yaml references all 6 manifest files.
	kust := string(readFile("kustomization.yaml"))
	for _, f := range []string{"namespace.yaml", "serviceaccount.yaml", "configmap.yaml", "deployment.yaml", "service.yaml", "networkpolicy.yaml"} {
		if !strings.Contains(kust, f) {
			t.Fatalf("kustomization.yaml missing resource %q", f)
		}
	}

	// Verify DB-free localRateLimit has both requests and tokens in configmap.yaml.
	parsedCfg, err := k8smodel.ParseConfigYAML([]byte(cm.Data[k8smodel.ConfigFileName]))
	if err != nil {
		t.Fatalf("ParseConfigYAML(configmap.yaml): %v", err)
	}
	rls := parsedCfg.Binds[0].Listeners[0].Routes[0].Policies.LocalRateLimit
	var types []string
	for _, rl := range rls {
		types = append(types, rl.Type)
	}
	if !slices.Contains(types, "requests") || !slices.Contains(types, "tokens") {
		t.Fatalf("configmap.yaml localRateLimit types = %v, want both requests and tokens", types)
	}
}
