package telemetry_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/ownership"
)

const testCanary = "CANARY-7f3c9e-real-secret-value"

func testIntent() *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "agents",
		Generation: 4,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow:   []intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}},
		},
		Model: intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet"},
	}
}

func enabledCfg(endpoint string) backend.TelemetryConfig {
	return backend.TelemetryConfig{
		Enabled:        true,
		Endpoint:       endpoint,
		Protocol:       "grpc",
		TracesEnabled:  true,
		MetricsEnabled: true,
		LogsEnabled:    true,
	}
}

func envValue(env []corev1.EnvVar, name string) (string, bool) {
	for _, e := range env {
		if e.Name == name {
			return e.Value, true
		}
	}
	return "", false
}

func TestTelemetryLifecycleDryRunDisableAndIdempotentDelete(t *testing.T) {
	ctx := context.Background()
	mem := telemetry.NewMemoryApplier()
	tb, err := telemetry.New(telemetry.Options{Applier: mem, ExtraSecretCanaries: []string{testCanary}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	in := testIntent()
	ref := backend.WorkloadRefFromIntent(in)
	cfg := enabledCfg("http://otel-collector.otel-system.svc.cluster.local:4317")

	st, err := tb.ConfigureTelemetry(ctx, in, cfg, backend.ApplyOptions{DryRun: true})
	if err != nil || !st.Configured {
		t.Fatalf("dry-run configure: st=%+v err=%v", st, err)
	}
	if mem.Count() != 0 {
		t.Fatalf("dry-run applied %d entries, want 0", mem.Count())
	}

	for i := 0; i < 2; i++ {
		st, err = tb.ConfigureTelemetry(ctx, in, cfg, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("configure #%d: %v", i, err)
		}
	}
	if mem.Count() != 1 || st.Endpoint != cfg.Endpoint || st.Protocol != telemetry.ProtocolGRPC || len(st.Warnings) != 0 {
		t.Fatalf("configure status=%+v count=%d", st, mem.Count())
	}
	got, err := tb.Status(ctx, ref)
	if err != nil || !got.Configured || !got.TracesEnabled || !got.MetricsEnabled || !got.LogsEnabled {
		t.Fatalf("Status = %+v, %v", got, err)
	}
	stored, err := mem.Get(ctx, ref)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	cm := stored.Config.ConfigMap
	if cm.Namespace != "agents" || cm.Labels[ownership.LabelManagedBy] != ownership.ManagedByValue ||
		cm.Labels[ownership.LabelComponent] != string(backend.ComponentTelemetry) || cm.Annotations[telemetry.AnnotationConfigSHA256] == "" {
		t.Fatalf("workload ConfigMap metadata = %+v", cm.ObjectMeta)
	}
	for k, want := range map[string]string{
		telemetry.AttrOpenClawName:       "personal",
		telemetry.AttrOpenClawNamespace:  "agents",
		telemetry.AttrOpenClawTarget:     "kubernetes",
		telemetry.AttrOpenClawGeneration: "4",
		telemetry.AttrGenAISystem:        string(intent.ModelProviderAnthropic),
		telemetry.AttrGenAIRequestModel:  "claude-sonnet",
	} {
		if stored.Config.ResourceAttrs[k] != want {
			t.Fatalf("resource attr %s = %q, want %q", k, stored.Config.ResourceAttrs[k], want)
		}
	}
	if v, _ := envValue(stored.Config.Env, "OTEL_EXPORTER_OTLP_ENDPOINT"); v != cfg.Endpoint {
		t.Fatalf("OTEL_EXPORTER_OTLP_ENDPOINT = %q", v)
	}

	// Disable removes wiring.
	st, err = tb.ConfigureTelemetry(ctx, in, backend.TelemetryConfig{Enabled: false}, backend.ApplyOptions{})
	if err != nil || st.Configured || st.TracesEnabled {
		t.Fatalf("disable: st=%+v err=%v", st, err)
	}
	if mem.Count() != 0 {
		t.Fatalf("disable left %d entries", mem.Count())
	}
	for i := 0; i < 2; i++ {
		if err := tb.DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("idempotent delete #%d: %v", i, err)
		}
	}
	if _, err := tb.Status(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("Status after delete err = %v, want ErrNotFound", err)
	}
}

func TestConfigureTelemetryFailClosedInputs(t *testing.T) {
	ctx := context.Background()
	tb, _ := telemetry.New(telemetry.Options{})

	if _, err := tb.ConfigureTelemetry(ctx, nil, enabledCfg("http://otel.otel-system.svc:4317"), backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("nil intent err = %v", err)
	}
	local := testIntent()
	local.Runtime.Target = intent.TargetLocal
	if _, err := tb.ConfigureTelemetry(ctx, local, enabledCfg("http://otel.otel-system.svc:4317"), backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("local target err = %v, want ErrCapabilityUnsupported", err)
	}
	noNS := testIntent()
	noNS.Namespace = ""
	if _, err := tb.ConfigureTelemetry(ctx, noNS, enabledCfg("http://otel.otel-system.svc:4317"), backend.ApplyOptions{}); err == nil {
		t.Fatal("empty namespace accepted")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := tb.ConfigureTelemetry(cctx, testIntent(), enabledCfg("http://otel.otel-system.svc:4317"), backend.ApplyOptions{}); !errors.Is(err, backend.ErrTransient) {
		t.Fatalf("canceled ctx err = %v", err)
	}
	if err := tb.DeleteTelemetry(cctx, backend.WorkloadRefFromIntent(testIntent()), backend.DeleteOptions{}); !errors.Is(err, backend.ErrTransient) {
		t.Fatalf("canceled delete err = %v", err)
	}
	if _, err := tb.ConfigureTelemetry(ctx, testIntent(), enabledCfg(""), backend.ApplyOptions{}); !errors.Is(err, intent.ErrValidation) {
		t.Fatalf("empty endpoint err = %v", err)
	}
	// Reviewer payload: aliases ending in a public TLD would make http://evil.com cluster-local.
	for _, alias := range []string{"com", "evil.com", "ai", "collector.io", "Bad NS", "1otel", "otel.2130706433", "a.b.c"} {
		if _, err := telemetry.New(telemetry.Options{ClusterServiceAliases: []string{alias}}); err == nil {
			t.Fatalf("New accepted ClusterServiceAliases %q", alias)
		}
	}

	// Plaintext to a non-cluster host only with explicit opt-in, and then with a warning.
	allow, _ := telemetry.New(telemetry.Options{AllowPlaintextNonClusterHTTP: true})
	st, err := allow.ConfigureTelemetry(ctx, testIntent(), enabledCfg("http://ingest.example.com:4318"), backend.ApplyOptions{})
	if err != nil || len(st.Warnings) != 1 {
		t.Fatalf("explicit plaintext opt-in: st=%+v err=%v", st, err)
	}
}

func TestStableAttributesCannotBeSpoofedByUserAttrs(t *testing.T) {
	mem := telemetry.NewMemoryApplier()
	tb, _ := telemetry.New(telemetry.Options{Applier: mem})
	cfg := enabledCfg("http://otel.otel-system.svc:4317")
	cfg.ResourceAttrs = map[string]string{
		telemetry.AttrOpenClawName:      "spoofed",
		telemetry.AttrOpenClawNamespace: "kube-system",
		"deployment.environment":        "prod,team=evil",
		// Revision 2 reviewer payloads: case and reserved-prefix bypasses.
		"OpenClaw.Name":            "spoofed",
		"openclaw.policy.decision": "allow",
		"openclaw.runtime.state":   "Running",
		"service.name":             "kubeclaw-controller",
		"GEN_AI.SYSTEM":            "evil",
	}
	if _, err := tb.ConfigureTelemetry(context.Background(), testIntent(), cfg, backend.ApplyOptions{}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	stored, _ := mem.Get(context.Background(), backend.WorkloadRefFromIntent(testIntent()))
	if stored.Config.ResourceAttrs[telemetry.AttrOpenClawName] != "personal" || stored.Config.ResourceAttrs[telemetry.AttrOpenClawNamespace] != "agents" {
		t.Fatalf("stable attrs spoofed: %+v", stored.Config.ResourceAttrs)
	}
	for k := range stored.Config.ResourceAttrs {
		lk := strings.ToLower(k)
		if k == "OpenClaw.Name" || lk == "openclaw.policy.decision" || lk == "openclaw.runtime.state" || lk == "service.name" || k == "GEN_AI.SYSTEM" {
			t.Fatalf("reserved user attr %q survived", k)
		}
	}
	ra, _ := envValue(stored.Config.Env, "OTEL_RESOURCE_ATTRIBUTES")
	if !strings.Contains(ra, "deployment.environment=prod%2Cteam%3Devil") || strings.Contains(ra, "team=evil") {
		t.Fatalf("OTEL_RESOURCE_ATTRIBUTES not percent-encoded: %q", ra)
	}
}

// TestWorkloadNeverReceivesOTLPCredentials (Revision 2, finding 3): workloads export
// unauthenticated to the in-cluster collector; no SecretKeyRef or header env is rendered.
func TestWorkloadNeverReceivesOTLPCredentials(t *testing.T) {
	mem := telemetry.NewMemoryApplier()
	tb, err := telemetry.New(telemetry.Options{Applier: mem, ExtraSecretCanaries: []string{testCanary}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := tb.ConfigureTelemetry(context.Background(), testIntent(), enabledCfg("http://otel-collector.otel-system.svc:4317"), backend.ApplyOptions{}); err != nil {
		t.Fatalf("configure: %v", err)
	}
	stored, _ := mem.Get(context.Background(), backend.WorkloadRefFromIntent(testIntent()))
	for _, e := range stored.Config.Env {
		if e.ValueFrom != nil || strings.Contains(e.Name, "HEADER") || e.Name == "OTEL_EXPORTER_OTLP_HEADERS" {
			t.Fatalf("workload env carries credential wiring: %+v", e)
		}
	}
	if strings.Contains(string(stored.Config.ConfigYAML), "secretRef") || telemetry.ContainsSensitiveMaterial(string(stored.Config.ConfigYAML), testCanary) {
		t.Fatal("workload ConfigMap references secrets")
	}
}

func TestResourceNameDeterministicAndCollisionFree(t *testing.T) {
	a := telemetry.ResourceName(backend.WorkloadRef{Namespace: "agents", Name: "my.bot"})
	b := telemetry.ResourceName(backend.WorkloadRef{Namespace: "agents", Name: "my-bot"})
	c := telemetry.ResourceName(backend.WorkloadRef{Namespace: "other", Name: "my-bot"})
	if a == b || b == c || a != telemetry.ResourceName(backend.WorkloadRef{Namespace: "agents", Name: "my.bot"}) {
		t.Fatalf("names not unique/deterministic: %q %q %q", a, b, c)
	}
	long1 := telemetry.ResourceName(backend.WorkloadRef{Namespace: "n", Name: strings.Repeat("a", 60) + "1"})
	long2 := telemetry.ResourceName(backend.WorkloadRef{Namespace: "n", Name: strings.Repeat("a", 60) + "2"})
	if long1 == long2 || len(long1) > 63 {
		t.Fatalf("long names collide or exceed 63: %q %q", long1, long2)
	}
}

func TestClientSetApplierReconcileOwnershipAndIdempotentDelete(t *testing.T) {
	ctx := context.Background()
	client := fake.NewSimpleClientset()
	ap, err := telemetry.NewClientSetApplier(client)
	if err != nil {
		t.Fatalf("NewClientSetApplier: %v", err)
	}
	if _, err := telemetry.NewClientSetApplier(nil); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("nil client err = %v", err)
	}
	tb, _ := telemetry.New(telemetry.Options{Applier: ap})
	in := testIntent()
	ref := backend.WorkloadRefFromIntent(in)
	name := telemetry.ResourceName(ref)

	for i := 0; i < 2; i++ {
		if _, err := tb.ConfigureTelemetry(ctx, in, enabledCfg("http://otel.otel-system.svc:4317"), backend.ApplyOptions{}); err != nil {
			t.Fatalf("configure #%d: %v", i, err)
		}
	}
	cm, err := client.CoreV1().ConfigMaps("agents").Get(ctx, name, metav1.GetOptions{})
	if err != nil || cm.Data[telemetry.WorkloadConfigFileName] == "" {
		t.Fatalf("ConfigMap not created: %v", err)
	}
	if st, err := tb.Status(ctx, ref); err != nil || st.Endpoint != "http://otel.otel-system.svc:4317" {
		t.Fatalf("Status = %+v, %v", st, err)
	}
	restartedApplier, _ := telemetry.NewClientSetApplier(client)
	restarted, _ := telemetry.New(telemetry.Options{Applier: restartedApplier})
	if st, err := restarted.Status(ctx, ref); err != nil || st.Endpoint != "http://otel.otel-system.svc:4317" || !st.TracesEnabled || !st.MetricsEnabled || !st.LogsEnabled {
		t.Fatalf("Status after restart = %+v, %v", st, err)
	}
	for i := 0; i < 2; i++ {
		if err := tb.DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("delete #%d: %v", i, err)
		}
	}
	if _, err := client.CoreV1().ConfigMaps("agents").Get(ctx, name, metav1.GetOptions{}); err == nil {
		t.Fatal("ConfigMap still present after delete")
	}

	// A foreign ConfigMap with the same name is never overwritten or deleted.
	foreign := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "agents"}, Data: map[string]string{"x": "y"}}
	if _, err := client.CoreV1().ConfigMaps("agents").Create(ctx, foreign, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create foreign: %v", err)
	}
	if _, err := tb.ConfigureTelemetry(ctx, in, enabledCfg("http://otel.otel-system.svc:4317"), backend.ApplyOptions{}); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("overwrite foreign err = %v, want ErrConflict", err)
	}
	if _, err := tb.Status(ctx, ref); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("status of foreign err = %v, want ErrConflict", err)
	}
	if err := tb.DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("delete with foreign object: %v", err)
	}
	got, err := client.CoreV1().ConfigMaps("agents").Get(ctx, name, metav1.GetOptions{})
	if err != nil || got.Data["x"] != "y" {
		t.Fatalf("foreign ConfigMap modified or deleted: %v", err)
	}
}

// conformanceWrapper plugs the real Kubernetes TelemetryBackend into FakeBackend so
// conformance.RunPortableSuite exercises the Telemetry and cleanup cases end to end.
type conformanceWrapper struct {
	*conformance.FakeBackend
	tel backend.TelemetryBackend
}

func (w *conformanceWrapper) Telemetry() backend.TelemetryBackend { return w.tel }

func TestConformancePortableSuiteWithProductionTelemetry(t *testing.T) {
	// The shared conformance suite uses the short names "otel" and
	// "otel-collector.observability"; an operator must list them explicitly.
	tb, err := telemetry.New(telemetry.Options{
		Applier:               telemetry.NewMemoryApplier(),
		ClusterServiceAliases: []string{"otel", "otel-collector.observability"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	caps := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
	caps.Telemetry = telemetry.Capabilities()
	fb := conformance.NewFakeBackend(
		intent.TargetKubernetes,
		conformance.WithFakeName("kubernetes-opentelemetry"),
		conformance.WithFakeCapabilities(caps),
	)
	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: &conformanceWrapper{FakeBackend: fb, tel: tb},
		Target:  intent.TargetKubernetes,
	})
}
