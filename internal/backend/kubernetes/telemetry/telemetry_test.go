package telemetry_test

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
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func testIntent() *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "agents",
		Generation: 4,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
			},
		},
		Model: intent.ModelIntent{
			Provider: intent.ModelProviderAnthropic,
			Model:    "claude-sonnet",
		},
	}
}

func TestTelemetryLifecycleDryRunAndIdempotency(t *testing.T) {
	ctx := context.Background()
	mem := telemetry.NewMemoryApplier()
	sink := telemetry.NewMemorySink()
	tb, err := telemetry.New(telemetry.Options{
		Applier: mem,
		Sink:    sink,
		HeaderSecretRefs: []telemetry.HeaderSecretRef{
			{
				HeaderName: "Authorization",
				SecretName: "otel-export-auth",
				SecretKey:  "token",
				Prefix:     "Bearer ",
			},
		},
	})
	if err != nil {
		t.Fatalf("telemetry.New failed: %v", err)
	}

	desired := testIntent()
	ref := backend.WorkloadRefFromIntent(desired)
	cfg := backend.TelemetryConfig{
		Enabled:        true,
		Endpoint:       "http://otel-collector.otel-system.svc.cluster.local:4317",
		Protocol:       "grpc",
		ServiceName:    "openclaw-personal",
		ResourceAttrs:  map[string]string{"openclaw.runtime.state": string(backend.WorkloadStateRunning)},
		TracesEnabled:  true,
		MetricsEnabled: true,
		LogsEnabled:    true,
	}

	// DryRun must validate without persisting or emitting runtime records.
	drySt, err := tb.ConfigureTelemetry(ctx, desired, cfg, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("ConfigureTelemetry(DryRun) failed: %v", err)
	}
	if !drySt.Configured || drySt.Endpoint != cfg.Endpoint || drySt.Protocol != telemetry.ProtocolGRPC {
		t.Fatalf("unexpected DryRun status: %+v", drySt)
	}
	if mem.Count() != 0 || len(sink.Records()) != 0 {
		t.Fatalf("DryRun mutated state: mem=%d sink=%d", mem.Count(), len(sink.Records()))
	}

	// Real configure.
	st, err := tb.ConfigureTelemetry(ctx, desired, cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("ConfigureTelemetry failed: %v", err)
	}
	if !st.Configured || !st.TracesEnabled || !st.MetricsEnabled || !st.LogsEnabled {
		t.Fatalf("unexpected TelemetryStatus: %+v", st)
	}
	stored, err := mem.Get(ctx, ref)
	if err != nil {
		t.Fatalf("MemoryApplier.Get failed: %v", err)
	}
	if stored.Config.ResourceAttrs[telemetry.AttrOpenClawName] != "personal" ||
		stored.Config.ResourceAttrs[telemetry.AttrOpenClawNamespace] != "agents" ||
		stored.Config.ResourceAttrs[telemetry.AttrOpenClawTarget] != "kubernetes" ||
		stored.Config.ResourceAttrs[telemetry.AttrGenAISystem] != "anthropic" ||
		stored.Config.ResourceAttrs[telemetry.AttrGenAIRequestModel] != "claude-sonnet" {
		t.Fatalf("missing expected stable or gen_ai attributes: %+v", stored.Config.ResourceAttrs)
	}
	if got := stored.Config.EnvVars["OTEL_EXPORTER_OTLP_HEADERS"]; got != "Authorization=Bearer ${OTEL_EXPORTER_HEADER_AUTHORIZATION}" {
		t.Fatalf("unexpected OTLP headers env expression: %q", got)
	}
	if len(stored.Config.SecretEnvRefs) != 1 || stored.Config.SecretEnvRefs[0].ValueFrom.SecretKeyRef.Name != "otel-export-auth" {
		t.Fatalf("expected SecretKeyRef env binding, got %+v", stored.Config.SecretEnvRefs)
	}

	// Idempotent reconfigure at new generation.
	desired.Generation = 5
	if _, err := tb.ConfigureTelemetry(ctx, desired, cfg, backend.ApplyOptions{}); err != nil {
		t.Fatalf("idempotent ConfigureTelemetry failed: %v", err)
	}

	// Disabling telemetry removes persisted config idempotently.
	disabledSt, err := tb.ConfigureTelemetry(ctx, desired, backend.TelemetryConfig{Enabled: false}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("ConfigureTelemetry(Enabled=false) failed: %v", err)
	}
	if disabledSt.Configured {
		t.Fatalf("expected Configured=false when disabled")
	}
	if mem.Count() != 0 {
		t.Fatalf("expected disabled telemetry to delete stored entry, count=%d", mem.Count())
	}

	// Re-configure then idempotent DeleteTelemetry.
	if _, err := tb.ConfigureTelemetry(ctx, desired, cfg, backend.ApplyOptions{}); err != nil {
		t.Fatalf("re-enable ConfigureTelemetry failed: %v", err)
	}
	if err := tb.DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("DeleteTelemetry failed: %v", err)
	}
	if err := tb.DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent DeleteTelemetry failed: %v", err)
	}
	if _, err := tb.Status(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("Status after DeleteTelemetry = %v, want ErrNotFound", err)
	}
}

func TestClientSetApplierReconcileAndIdempotentDelete(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewSimpleClientset()
	applier, err := telemetry.NewClientSetApplier(cs)
	if err != nil {
		t.Fatalf("NewClientSetApplier failed: %v", err)
	}
	tb, err := telemetry.New(telemetry.Options{Applier: applier})
	if err != nil {
		t.Fatalf("telemetry.New failed: %v", err)
	}

	desired := testIntent()
	ref := backend.WorkloadRefFromIntent(desired)
	resName := telemetry.ResourceName(ref)

	cfg := backend.TelemetryConfig{
		Enabled:        true,
		Endpoint:       "https://otel.example.com:4318",
		Protocol:       "http",
		ServiceName:    "openclaw-personal",
		TracesEnabled:  true,
		MetricsEnabled: true,
		LogsEnabled:    false,
	}

	st, err := tb.ConfigureTelemetry(ctx, desired, cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("ConfigureTelemetry failed: %v", err)
	}
	if st.Protocol != telemetry.ProtocolHTTPProtobuf {
		t.Fatalf("Protocol = %q, want %q", st.Protocol, telemetry.ProtocolHTTPProtobuf)
	}

	cm, err := cs.CoreV1().ConfigMaps(desired.Namespace).Get(ctx, resName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("expected ConfigMap %s/%s: %v", desired.Namespace, resName, err)
	}
	if !strings.Contains(cm.Data[telemetry.WorkloadConfigFileName], "https://otel.example.com:4318") {
		t.Fatalf("ConfigMap missing endpoint: %s", cm.Data[telemetry.WorkloadConfigFileName])
	}

	// Idempotent update.
	desired.Generation = 7
	if _, err := tb.ConfigureTelemetry(ctx, desired, cfg, backend.ApplyOptions{}); err != nil {
		t.Fatalf("second ConfigureTelemetry failed: %v", err)
	}

	if err := tb.DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("DeleteTelemetry failed: %v", err)
	}
	if err := tb.DeleteTelemetry(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent DeleteTelemetry failed: %v", err)
	}
	if _, err := tb.Status(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("Status after DeleteTelemetry = %v, want ErrNotFound", err)
	}
}

func TestEndpointAndConfigValidationFailClosed(t *testing.T) {
	ctx := context.Background()
	desired := testIntent()

	validClusterEndpoints := []string{
		"http://otel:4317",
		"http://otel-collector.observability:4317",
		"http://otel-collector.otel-system.svc:4317",
		"http://otel-collector.otel-system.svc.cluster.local:4318",
		"https://otel.example.com:4317",
		"https://ingest.observability.io:443/v1/traces",
	}
	for _, ep := range validClusterEndpoints {
		tb, _ := telemetry.New(telemetry.Options{})
		if _, err := tb.ConfigureTelemetry(ctx, desired, backend.TelemetryConfig{
			Enabled:  true,
			Endpoint: ep,
			Protocol: "grpc",
		}, backend.ApplyOptions{}); err != nil {
			t.Fatalf("expected valid endpoint %q to succeed, got: %v", ep, err)
		}
	}

	rejectedCases := []struct {
		name string
		cfg  backend.TelemetryConfig
		opts telemetry.Options
	}{
		{
			name: "empty endpoint when enabled",
			cfg:  backend.TelemetryConfig{Enabled: true, Protocol: "grpc"},
		},
		{
			name: "unsupported scheme ftp",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "ftp://otel:4317"},
		},
		{
			name: "userinfo credentials in URL",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "https://user:secret@otel.example.com:4317"},
		},
		{
			name: "query parameter token in URL",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "https://otel.example.com:4317?api_key=abc"},
		},
		{
			name: "plaintext http to external domain",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "http://otel.example.com:4317"},
		},
		{
			name: "plaintext http to external two-letter ccTLD",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "http://ingest.eu:4317"},
		},
		{
			name: "plaintext http to external IP literal",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "http://198.51.100.10:4317"},
		},
		{
			name: "plaintext http to loopback IP",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "http://127.0.0.1:4317"},
		},
		{
			name: "plaintext http to localhost",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "http://localhost:4317"},
		},
		{
			name: "unsupported protocol udp",
			cfg:  backend.TelemetryConfig{Enabled: true, Endpoint: "https://otel.example.com:4317", Protocol: "udp"},
		},
		{
			name: "literal secret token in resource attribute",
			cfg: backend.TelemetryConfig{
				Enabled:       true,
				Endpoint:      "https://otel.example.com:4317",
				ResourceAttrs: map[string]string{"openclaw.note": "sk-ant-api03-secretvalue123456"},
			},
		},
		{
			name: "placeholder token in resource attribute",
			cfg: backend.TelemetryConfig{
				Enabled:       true,
				Endpoint:      "https://otel.example.com:4317",
				ResourceAttrs: map[string]string{"openclaw.note": "kc-ph-deadbeef1234"},
			},
		},
		{
			name: "sensitive key name in resource attribute",
			cfg: backend.TelemetryConfig{
				Enabled:       true,
				Endpoint:      "https://otel.example.com:4317",
				ResourceAttrs: map[string]string{"authorization": "anything"},
			},
		},
	}

	for _, tc := range rejectedCases {
		t.Run(tc.name, func(t *testing.T) {
			tb, err := telemetry.New(tc.opts)
			if err != nil {
				t.Fatalf("telemetry.New failed: %v", err)
			}
			_, err = tb.ConfigureTelemetry(ctx, desired, tc.cfg, backend.ApplyOptions{})
			if err == nil {
				t.Fatalf("expected fail-closed rejection for %s, got nil", tc.name)
			}
			if !backend.IsFailClosed(err) {
				t.Fatalf("expected backend.IsFailClosed=true, got err=%v", err)
			}
		})
	}

	// Explicit opt-in allows non-cluster plaintext http with an explicit warning.
	tbPlaintext, err := telemetry.New(telemetry.Options{AllowPlaintextNonClusterHTTP: true})
	if err != nil {
		t.Fatalf("telemetry.New(AllowPlaintextNonClusterHTTP) failed: %v", err)
	}
	st, err := tbPlaintext.ConfigureTelemetry(ctx, desired, backend.TelemetryConfig{
		Enabled:  true,
		Endpoint: "http://otel.example.com:4317",
		Protocol: "grpc",
	}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("expected explicit opt-in plaintext non-cluster endpoint to succeed, got: %v", err)
	}
	if len(st.Warnings) == 0 {
		t.Fatal("expected explicit warning when AllowPlaintextNonClusterHTTP is active")
	}

	// HeaderSecretRef rejects CRLF / literal token prefix / invalid header names.
	if _, err := telemetry.New(telemetry.Options{
		HeaderSecretRefs: []telemetry.HeaderSecretRef{
			{HeaderName: "Bad Header\r\n", SecretName: "sec", SecretKey: "tok"},
		},
	}); err == nil {
		t.Fatal("expected invalid HeaderSecretRef header name to fail closed")
	}
	if _, err := telemetry.New(telemetry.Options{
		HeaderSecretRefs: []telemetry.HeaderSecretRef{
			{HeaderName: "Authorization", SecretName: "sec", SecretKey: "tok", Prefix: "Bearer sk-ant-real-secret-999999"},
		},
	}); err == nil {
		t.Fatal("expected literal secret in HeaderSecretRef.Prefix to fail closed")
	}
}

func TestEmitterAuditSignalsAndRedaction(t *testing.T) {
	ctx := context.Background()
	sink := telemetry.NewMemorySink()
	ref := backend.WorkloadRef{
		Namespace:  "agents",
		Name:       "personal",
		Generation: 3,
		Target:     intent.TargetKubernetes,
	}
	canary := "super-secret-canary-98765"
	emitter := telemetry.NewEmitter(ref, sink, canary)

	// 1. Policy decisions (allow & deny).
	if err := emitter.EmitPolicyDecision(ctx, telemetry.PolicyDecisionAllow, "api.github.com", 443, "https", "allow-github", "matched rule"); err != nil {
		t.Fatalf("EmitPolicyDecision(allow): %v", err)
	}
	if err := emitter.EmitPolicyDecision(ctx, telemetry.PolicyDecisionDeny, "evil.example.com", 443, "https", "", "default-deny blocked"); err != nil {
		t.Fatalf("EmitPolicyDecision(deny): %v", err)
	}
	// 2. Credential mediation (with hostile secret & placeholder injected in extra attrs).
	if err := emitter.EmitCredentialMediation(ctx, "github", "mediated", "injected", "api.github.com", map[string]string{
		"authorization":      "Bearer sk-ant-api03-live-secret-token",
		"x-api-key":          "kc-ph-abcdef123456",
		"placeholder":        "kc-ph-00001111",
		"openclaw.safe_note": "token=ghp_1234567890abcdef and " + canary + " and ate-secret://k8s.io/default/ns/sec/k",
	}); err != nil {
		t.Fatalf("EmitCredentialMediation: %v", err)
	}
	// 3. Model Gateway 401/403/429 rejections with gen_ai.* attributes.
	for _, code := range []int{401, 403, 429} {
		if err := emitter.EmitGatewayRejection(ctx, code, "anthropic", "claude-sonnet", "chat", "rejected by gateway"); err != nil {
			t.Fatalf("EmitGatewayRejection(%d): %v", code, err)
		}
	}
	// 4. GenAI usage span & metrics.
	if err := emitter.EmitGenAIUsage(ctx, "anthropic", "claude-sonnet", "claude-sonnet-4", 120, 45, 320.5, "stop"); err != nil {
		t.Fatalf("EmitGenAIUsage: %v", err)
	}
	// 5. Sandbox verification (verified + failed).
	if err := emitter.EmitSandboxVerification(ctx, true, "gvisor-systrap", "sandbox verified"); err != nil {
		t.Fatalf("EmitSandboxVerification(true): %v", err)
	}
	if err := emitter.EmitSandboxVerification(ctx, false, "gvisor-systrap", "missing podcert API"); err != nil {
		t.Fatalf("EmitSandboxVerification(false): %v", err)
	}
	// 6. Preflight failure.
	if err := emitter.EmitPreflightFailure(ctx, "cni-enforcement", "networkpolicy not enforced"); err != nil {
		t.Fatalf("EmitPreflightFailure: %v", err)
	}

	records := sink.Records()
	if len(records) == 0 {
		t.Fatal("expected emitted records in MemorySink")
	}

	// Verify all required audit event names were emitted.
	names := make(map[string]bool)
	for _, rec := range records {
		names[rec.Name] = true
		if rec.Attributes[telemetry.AttrOpenClawName] != "personal" ||
			rec.Attributes[telemetry.AttrOpenClawNamespace] != "agents" ||
			rec.Attributes[telemetry.AttrOpenClawTarget] != "kubernetes" {
			t.Fatalf("record %q missing stable openclaw.* attributes: %+v", rec.Name, rec.Attributes)
		}
		// Zero secret or placeholder leakage anywhere in body or attributes.
		if telemetry.ContainsSensitiveMaterial(rec.Body, canary) {
			t.Fatalf("unredacted secret/placeholder in record %q body: %s", rec.Name, rec.Body)
		}
		for k, v := range rec.Attributes {
			if telemetry.ContainsSensitiveMaterial(v, canary) {
				t.Fatalf("unredacted secret/placeholder in record %q attr %q=%q", rec.Name, k, v)
			}
		}
	}

	for _, wantName := range []string{
		telemetry.EventPolicyDecision,
		telemetry.MetricPolicyDecisionsTotal,
		telemetry.SpanPolicyEvaluate,
		telemetry.EventCredentialMediated,
		telemetry.MetricCredentialMediationsTotal,
		telemetry.EventGatewayAuthRejected401,
		telemetry.EventGatewayModelDenied403,
		telemetry.EventGatewayRateLimited429,
		telemetry.MetricGatewayRejectionsTotal,
		telemetry.SpanGenAIChat,
		telemetry.MetricGenAIClientTokenUsage,
		telemetry.MetricGenAIClientOperationDuration,
		telemetry.EventSandboxVerified,
		telemetry.EventSandboxVerificationFailed,
		telemetry.EventPreflightFailed,
		telemetry.MetricPreflightFailuresTotal,
	} {
		if !names[wantName] {
			t.Fatalf("expected emitted telemetry signal %q, not found", wantName)
		}
	}

	// Verify credential mediation redacted sensitive keys and values cleanly.
	var checkedRedaction bool
	for _, rec := range records {
		if rec.Name == telemetry.EventCredentialMediated {
			checkedRedaction = true
			if rec.Attributes["authorization"] != telemetry.RedactedMarker ||
				rec.Attributes["x-api-key"] != telemetry.RedactedMarker ||
				rec.Attributes["placeholder"] != telemetry.RedactedMarker {
				t.Fatalf("expected sensitive keys to be redacted, got: %+v", rec.Attributes)
			}
			if !strings.Contains(rec.Attributes["openclaw.safe_note"], telemetry.RedactedMarker) {
				t.Fatalf("expected inline token/canary redaction in openclaw.safe_note, got: %q", rec.Attributes["openclaw.safe_note"])
			}
		}
	}
	if !checkedRedaction {
		t.Fatal("did not find credential mediation event for redaction check")
	}
}

// conformanceWrapper plugs our real Kubernetes TelemetryBackend into FakeBackend
// so conformance.RunPortableSuite exercises the Telemetry conformance case end-to-end.
type conformanceWrapper struct {
	*conformance.FakeBackend
	tel backend.TelemetryBackend
}

func (w *conformanceWrapper) Telemetry() backend.TelemetryBackend {
	return w.tel
}

func TestConformancePortableSuiteWithProductionTelemetry(t *testing.T) {
	tb, err := telemetry.New(telemetry.Options{
		Applier: telemetry.NewMemoryApplier(),
	})
	if err != nil {
		t.Fatalf("telemetry.New failed: %v", err)
	}

	caps := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
	caps.Telemetry = telemetry.Capabilities()

	fb := conformance.NewFakeBackend(
		intent.TargetKubernetes,
		conformance.WithFakeName("kubernetes-opentelemetry"),
		conformance.WithFakeCapabilities(caps),
	)
	wrapped := &conformanceWrapper{FakeBackend: fb, tel: tb}

	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: wrapped,
		Target:  intent.TargetKubernetes,
	})
}

func TestDeployOtelManifestsStaticAuditAndC10Gate(t *testing.T) {
	deployDir := filepath.Join("..", "..", "..", "..", "deploy", "otel")

	readFile := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(deployDir, name))
		if err != nil {
			t.Fatalf("read deploy/otel/%s: %v", name, err)
		}
		return b
	}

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
			t.Fatalf("deploy/otel/%s contains forbidden :latest tag (C-10)", entry.Name())
		}
		if strings.Contains(strings.ToLower(raw), "hostpath") {
			t.Fatalf("deploy/otel/%s contains forbidden hostPath (ADR-014/NT-13)", entry.Name())
		}
		if strings.Contains(strings.ToLower(raw), "insecure_skip_verify: true") {
			t.Fatalf("deploy/otel/%s contains forbidden insecure_skip_verify: true", entry.Name())
		}
		for _, forbiddenKind := range []string{"kind: DaemonSet", "kind: ClusterRole", "kind: ClusterRoleBinding", "kind: Role", "kind: RoleBinding", "kind: Ingress"} {
			if strings.Contains(raw, forbiddenKind) {
				t.Fatalf("deploy/otel/%s contains forbidden %s (ADR-014/NT-13)", entry.Name(), forbiddenKind)
			}
		}
		if err := telemetry.ValidateNoSecretLeaks(raw); err != nil {
			t.Fatalf("deploy/otel/%s failed secret hygiene check: %v", entry.Name(), err)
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

	bundle := &telemetry.CollectorManifestBundle{
		Namespace:      &ns,
		ServiceAccount: &sa,
		ConfigMap:      &cm,
		Deployment:     &dep,
		Service:        &svc,
		NetworkPolicy:  &np,
	}

	// Structural security hardening must pass with AllowPendingDigestPin=true.
	if err := telemetry.ValidateCollectorManifestBundle(bundle, telemetry.ValidationOptions{
		AllowPendingDigestPin: true,
	}); err != nil {
		t.Fatalf("deploy/otel manifests failed structural security audit: %v", err)
	}

	// Verify recorded release version matches constants.go.
	if got := dep.Spec.Template.Spec.Containers[0].Image; got != telemetry.OTelCollectorUnpinnedImage {
		t.Fatalf("deployment.yaml image = %q, want %q", got, telemetry.OTelCollectorUnpinnedImage)
	}
	if dep.Annotations[telemetry.AnnotationDigestPinStatus] != telemetry.DigestPinStatusPending {
		t.Fatalf("deployment.yaml missing %s=%s annotation", telemetry.AnnotationDigestPinStatus, telemetry.DigestPinStatusPending)
	}

	// C-10 Release-Readiness Gate MUST FAIL until a verified @sha256: digest is pinned.
	releaseErr := telemetry.ValidateReleaseReadiness(bundle)
	if releaseErr == nil {
		t.Fatal("expected ValidateReleaseReadiness to FAIL on offline-unverified digest pin (C-10), got nil")
	}
	if !strings.Contains(releaseErr.Error(), "C-10") || !strings.Contains(releaseErr.Error(), "@sha256:") {
		t.Fatalf("expected C-10 digest pin error from ValidateReleaseReadiness, got: %v", releaseErr)
	}

	// Once a verified 64-hex @sha256: digest is pinned, ValidateReleaseReadiness passes.
	pinnedBundle := *bundle
	depCopy := dep.DeepCopy()
	depCopy.Spec.Template.Spec.Containers[0].Image = telemetry.OTelCollectorUnpinnedImage + "@sha256:" + strings.Repeat("a", 64)
	pinnedBundle.Deployment = depCopy
	if err := telemetry.ValidateReleaseReadiness(&pinnedBundle); err != nil {
		t.Fatalf("expected ValidateReleaseReadiness to pass once @sha256: digest is pinned, got: %v", err)
	}

	// Verify kustomization.yaml references all 6 manifest files.
	kust := string(readFile("kustomization.yaml"))
	for _, f := range []string{"namespace.yaml", "serviceaccount.yaml", "configmap.yaml", "deployment.yaml", "service.yaml", "networkpolicy.yaml"} {
		if !strings.Contains(kust, f) {
			t.Fatalf("kustomization.yaml missing resource %q", f)
		}
	}
}

func TestCollectorBuilderAndNegativeHardeningAudit(t *testing.T) {
	verifiedImage := telemetry.OTelCollectorUnpinnedImage + "@sha256:" + strings.Repeat("b", 64)

	bundle, err := telemetry.BuildCollectorManifests(telemetry.CollectorManifestOptions{
		Image: verifiedImage,
		Forward: telemetry.ForwardConfig{
			Enabled:  true,
			Endpoint: "https://ingest.operator.example.com:4317",
			Protocol: "grpc",
			Headers: []telemetry.HeaderSecretRef{
				{
					HeaderName: "Authorization",
					SecretName: "operator-otel-auth",
					SecretKey:  "token",
					Prefix:     "Bearer ",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildCollectorManifests failed: %v", err)
	}
	if err := telemetry.ValidateReleaseReadiness(bundle); err != nil {
		t.Fatalf("ValidateReleaseReadiness failed on hardened forwarder bundle: %v", err)
	}
	rawCfg := bundle.ConfigMap.Data[telemetry.CollectorConfigFileName]
	if !strings.Contains(rawCfg, "${env:OTEL_EXPORTER_HEADER_AUTHORIZATION}") {
		t.Fatalf("expected ${env:...} Secret reference in collector config, got:\n%s", rawCfg)
	}
	if !strings.Contains(rawCfg, "insecure_skip_verify: false") {
		t.Fatalf("expected insecure_skip_verify: false in forwarder TLS block, got:\n%s", rawCfg)
	}

	// Negative tests ensuring collector audit fails closed on regressions.
	mutations := []struct {
		name   string
		mutate func(b *telemetry.CollectorManifestBundle)
	}{
		{
			name: "insecure_skip_verify true in ConfigMap",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				b.ConfigMap.Data[telemetry.CollectorConfigFileName] = strings.ReplaceAll(
					b.ConfigMap.Data[telemetry.CollectorConfigFileName],
					"insecure_skip_verify: false",
					"insecure_skip_verify: true",
				)
			},
		},
		{
			name: "literal token in exporter headers",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				b.ConfigMap.Data[telemetry.CollectorConfigFileName] = strings.ReplaceAll(
					b.ConfigMap.Data[telemetry.CollectorConfigFileName],
					"${env:OTEL_EXPORTER_HEADER_AUTHORIZATION}",
					"literal-token-value",
				)
			},
		},
		{
			name: "hostPath volume",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				b.Deployment.Spec.Template.Spec.Volumes = append(b.Deployment.Spec.Template.Spec.Volumes, corev1.Volume{
					Name: "host-logs",
					VolumeSource: corev1.VolumeSource{
						HostPath: &corev1.HostPathVolumeSource{Path: "/var/log/pods"},
					},
				})
			},
		},
		{
			name: "runAsNonRoot false",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				f := false
				b.Deployment.Spec.Template.Spec.Containers[0].SecurityContext.RunAsNonRoot = &f
			},
		},
		{
			name: "readOnlyRootFilesystem false",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				f := false
				b.Deployment.Spec.Template.Spec.Containers[0].SecurityContext.ReadOnlyRootFilesystem = &f
			},
		},
		{
			name: "ServiceAccount automountServiceAccountToken true",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				tr := true
				b.ServiceAccount.AutomountServiceAccountToken = &tr
			},
		},
		{
			name: "Service LoadBalancer",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				b.Service.Spec.Type = corev1.ServiceTypeLoadBalancer
			},
		},
		{
			name: "NetworkPolicy missing Egress",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				b.NetworkPolicy.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
			},
		},
		{
			name: "NetworkPolicy private CIDR overlap without except",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				b.NetworkPolicy.Spec.Egress[1].To[0].IPBlock.Except = slices.DeleteFunc(
					slices.Clone(b.NetworkPolicy.Spec.Egress[1].To[0].IPBlock.Except),
					func(s string) bool { return s == "169.254.0.0/16" },
				)
			},
		},
		{
			name: "ClickStack/HyperDX exporter coupling",
			mutate: func(b *telemetry.CollectorManifestBundle) {
				b.ConfigMap.Data[telemetry.CollectorConfigFileName] = strings.ReplaceAll(
					b.ConfigMap.Data[telemetry.CollectorConfigFileName],
					"debug:\n    verbosity: basic",
					"clickhouse:\n    endpoint: tcp://clickstack:9000",
				)
			},
		},
	}

	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			cloned := &telemetry.CollectorManifestBundle{
				Namespace:      bundle.Namespace.DeepCopy(),
				ServiceAccount: bundle.ServiceAccount.DeepCopy(),
				ConfigMap:      bundle.ConfigMap.DeepCopy(),
				Deployment:     bundle.Deployment.DeepCopy(),
				Service:        bundle.Service.DeepCopy(),
				NetworkPolicy:  bundle.NetworkPolicy.DeepCopy(),
			}
			tc.mutate(cloned)
			if err := telemetry.ValidateReleaseReadiness(cloned); err == nil {
				t.Fatalf("expected ValidateReleaseReadiness to reject %s, got nil", tc.name)
			}
		})
	}
}
