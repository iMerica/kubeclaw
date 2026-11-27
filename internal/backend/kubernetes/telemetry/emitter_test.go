package telemetry_test

import (
	"context"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func testRef() backend.WorkloadRef {
	return backend.WorkloadRef{Namespace: "agents", Name: "personal", Generation: 7, Target: intent.TargetKubernetes}
}

func names(recs []telemetry.TelemetryRecord) map[telemetry.SignalKind]string {
	out := map[telemetry.SignalKind]string{}
	for _, r := range recs {
		out[r.Kind] = r.Name
	}
	return out
}

func TestEmitterCoreAuditSignals(t *testing.T) {
	ctx := context.Background()
	type tc struct {
		emit   func(e *telemetry.Emitter) error
		span   string
		event  string
		metric string
		attrs  map[string]string
	}
	cases := map[string]tc{
		"policy allow": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitPolicyDecision(ctx, "allow", "api.github.com", 443, "https", "allow[0]", "")
			},
			span: telemetry.SpanPolicyEvaluate, event: telemetry.EventPolicyDecision, metric: telemetry.MetricPolicyDecisionsTotal,
			attrs: map[string]string{telemetry.AttrPolicyDecision: "allow", telemetry.AttrPolicyHost: "api.github.com", telemetry.AttrPolicyPort: "443"},
		},
		"policy unknown decision fails closed to deny": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitPolicyDecision(ctx, "maybe", "x.example.com", 443, "https", "", "")
			},
			span: telemetry.SpanPolicyEvaluate, event: telemetry.EventPolicyDecision, metric: telemetry.MetricPolicyDecisionsTotal,
			attrs: map[string]string{telemetry.AttrPolicyDecision: "deny"},
		},
		"credential mediation": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitCredentialMediation(ctx, "github", "proxy", "mediated", "api.github.com")
			},
			span: telemetry.SpanCredentialMediate, event: telemetry.EventCredentialMediated, metric: telemetry.MetricCredentialMediationsTotal,
			attrs: map[string]string{telemetry.AttrCredentialName: "github", telemetry.AttrCredentialExposeMode: "proxy", telemetry.AttrCredentialOutcome: "mediated"},
		},
		"gateway 401": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitGatewayRejection(ctx, 401, "anthropic", "claude", "", "missing key")
			},
			span: telemetry.SpanGatewayEnforce, event: telemetry.EventGatewayAuthRejected401, metric: telemetry.MetricGatewayRejectionsTotal,
			attrs: map[string]string{telemetry.AttrHTTPStatusCode: "401", telemetry.AttrErrorType: "authentication_error", telemetry.AttrGenAISystem: "anthropic"},
		},
		"gateway 403": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitGatewayRejection(ctx, 403, "openai", "gpt-x", "chat", "")
			},
			span: telemetry.SpanGatewayEnforce, event: telemetry.EventGatewayModelDenied403, metric: telemetry.MetricGatewayRejectionsTotal,
			attrs: map[string]string{telemetry.AttrHTTPStatusCode: "403", telemetry.AttrErrorType: "model_not_allowed", telemetry.AttrGenAIRequestModel: "gpt-x"},
		},
		"gateway 429": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitGatewayRejection(ctx, 429, "openai", "gpt-x", "chat", "")
			},
			span: telemetry.SpanGatewayEnforce, event: telemetry.EventGatewayRateLimited429, metric: telemetry.MetricGatewayRejectionsTotal,
			attrs: map[string]string{telemetry.AttrHTTPStatusCode: "429", telemetry.AttrErrorType: "rate_limit_exceeded"},
		},
		"sandbox verified": {
			emit: func(e *telemetry.Emitter) error { return e.EmitSandboxVerification(ctx, true, "gvisor", "") },
			span: telemetry.SpanSandboxVerify, event: telemetry.EventSandboxVerified, metric: telemetry.MetricSandboxVerificationsTotal,
			attrs: map[string]string{telemetry.AttrSandboxVerified: "true", telemetry.AttrSandboxRuntime: "gvisor"},
		},
		"sandbox verification failed": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitSandboxVerification(ctx, false, "runc", "runtimeClass mismatch")
			},
			span: telemetry.SpanSandboxVerify, event: telemetry.EventSandboxVerificationFailed, metric: telemetry.MetricSandboxVerificationsTotal,
			attrs: map[string]string{telemetry.AttrSandboxVerified: "false"},
		},
		"preflight failure": {
			emit: func(e *telemetry.Emitter) error {
				return e.EmitPreflightFailure(ctx, "networkpolicy-enforcement", "CNI does not enforce")
			},
			span: telemetry.SpanPreflightCheck, event: telemetry.EventPreflightFailed, metric: telemetry.MetricPreflightFailuresTotal,
			attrs: map[string]string{telemetry.AttrPreflightCheck: "networkpolicy-enforcement"},
		},
		"runtime state": {
			emit: func(e *telemetry.Emitter) error { return e.EmitRuntimeState(ctx, backend.WorkloadStateRunning, "") },
			span: telemetry.SpanRuntimeReconcile, event: telemetry.EventRuntimeStateChanged, metric: telemetry.MetricRuntimeStateTransitionsTotal,
			attrs: map[string]string{telemetry.AttrRuntimeState: string(backend.WorkloadStateRunning)},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sink := telemetry.NewMemorySink()
			if err := c.emit(telemetry.NewEmitter(testRef(), sink)); err != nil {
				t.Fatalf("emit: %v", err)
			}
			recs := sink.Records()
			got := names(recs)
			if len(recs) != 3 || got[telemetry.SignalSpan] != c.span || got[telemetry.SignalEvent] != c.event || got[telemetry.SignalMetric] != c.metric {
				t.Fatalf("signals = %v (n=%d)", got, len(recs))
			}
			for _, r := range recs {
				for k, want := range map[string]string{
					telemetry.AttrOpenClawName: "personal", telemetry.AttrOpenClawNamespace: "agents",
					telemetry.AttrOpenClawTarget: "kubernetes", telemetry.AttrOpenClawGeneration: "7",
				} {
					if r.Attributes[k] != want {
						t.Fatalf("%s %s attr %s = %q, want %q", r.Kind, r.Name, k, r.Attributes[k], want)
					}
				}
				for k, want := range c.attrs {
					if r.Attributes[k] != want {
						t.Fatalf("%s attr %s = %q, want %q", r.Kind, k, r.Attributes[k], want)
					}
				}
			}
		})
	}
}

func TestEmitGenAIUsageKeepsTokenCounts(t *testing.T) {
	sink := telemetry.NewMemorySink()
	e := telemetry.NewEmitter(testRef(), sink)
	if err := e.EmitGenAIUsage(context.Background(), "anthropic", "claude", "claude-1", 120, 30, 850, "stop"); err != nil {
		t.Fatalf("emit: %v", err)
	}
	recs := sink.Records()
	if len(recs) != 3 {
		t.Fatalf("records = %d", len(recs))
	}
	for _, r := range recs {
		if r.Attributes[telemetry.AttrGenAIUsageInputTokens] != "120" || r.Attributes[telemetry.AttrGenAIUsageOutputTokens] != "30" {
			t.Fatalf("token usage redacted or missing: %+v", r.Attributes)
		}
	}
	var usage float64
	for _, r := range sink.ByKind(telemetry.SignalMetric) {
		if r.Name == telemetry.MetricGenAIClientTokenUsage {
			usage = r.MetricVal
		}
	}
	if usage != 150 {
		t.Fatalf("token usage metric = %v", usage)
	}
}

// TestEmitterRedactsSecretsAndPlaceholders proves that no secret value, placeholder,
// or canary appears in any emitted attribute value or body, whichever argument it
// was passed through.
func TestEmitterRedactsSecretsAndPlaceholders(t *testing.T) {
	ctx := context.Background()
	secrets := []string{
		"sk-ant-api03-AbCdEfGhIjKlMnOp",
		"sk-proj-abcdefghijklmnop",
		"ghp_abcdefghijklmnopqrst",
		"kc-ph-0123456789abcdef",
		"xoxb-1234567890-abcdef",
		"AKIAABCDEFGHIJKLMNOP",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXZhbHVl",
		testCanary,
	}
	sink := telemetry.NewMemorySink()
	e := telemetry.NewEmitter(testRef(), sink, testCanary)
	for _, s := range secrets {
		extras := map[string]string{
			"Authorization":            "Bearer " + s,
			"x-api-key":                s,
			"http.request.header":      "token=" + s,
			"user.note":                "value " + s + " end",
			telemetry.AttrOpenClawName: "spoofed",
			s:                          "dynamic attribute name",
		}
		mustOK := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("emit: %v", err)
			}
		}
		mustOK(e.EmitPolicyDecision(ctx, "deny", "host-"+s+".example.com", 443, "https", "rule "+s, "reason "+s, extras))
		mustOK(e.EmitCredentialMediation(ctx, s, "env", "denied "+s, s, extras))
		mustOK(e.EmitGatewayRejection(ctx, 401, "anthropic", s, "chat", "bad key "+s, extras))
		mustOK(e.EmitGenAIUsage(ctx, "anthropic", s, s, 1, 1, 1, s, extras))
		mustOK(e.EmitSandboxVerification(ctx, false, s, "detail "+s, extras))
		mustOK(e.EmitPreflightFailure(ctx, s, "reason "+s, extras))
		mustOK(e.EmitRuntimeState(ctx, backend.WorkloadStateFailed, "detail "+s, extras))
	}

	recs := sink.Records()
	if len(recs) == 0 {
		t.Fatal("no records emitted")
	}
	for _, r := range recs {
		texts := []string{r.Body, r.Name}
		for k, v := range r.Attributes {
			texts = append(texts, k+"="+v)
		}
		for _, txt := range texts {
			for _, s := range secrets {
				if strings.Contains(txt, s) {
					t.Fatalf("%s %s leaked secret %q in %q", r.Kind, r.Name, s, txt)
				}
			}
			if strings.Contains(txt, "kc-ph-") {
				t.Fatalf("%s %s leaked placeholder prefix in %q", r.Kind, r.Name, txt)
			}
			if telemetry.ContainsSensitiveMaterial(txt, testCanary) {
				t.Fatalf("%s %s contains sensitive material: %q", r.Kind, r.Name, txt)
			}
		}
		for _, k := range []string{"Authorization", "x-api-key"} {
			if v, ok := r.Attributes[k]; ok && v != telemetry.RedactedMarker {
				t.Fatalf("sensitive key %s not redacted: %q", k, v)
			}
		}
		if r.Attributes[telemetry.AttrOpenClawName] != "personal" {
			t.Fatalf("extra attrs spoofed openclaw.name: %q", r.Attributes[telemetry.AttrOpenClawName])
		}
	}
}

// TestRevision2EmitterKeyAndPatternBypasses replays the Revision 2 emitter payloads.
func TestRevision2EmitterKeyAndPatternBypasses(t *testing.T) {
	sink := telemetry.NewMemorySink()
	e := telemetry.NewEmitter(testRef(), sink)
	leaks := []string{"x_sk-proj-abcdefghijklmnop", "reason_kc-ph-abcdef1234", "sk_live_abcdefgh12345678", "glpat-abcdefghij123456", "rk_test_abcdefgh1234"}
	extras := map[string]string{
		"openclaw\u200b.policy.decision": "allow",
		"openclaw.policy.decision\u00a0": "allow",
		"note":                           strings.Join(leaks, " "),
	}
	for _, l := range leaks {
		if err := e.EmitPolicyDecision(context.Background(), "deny", "x.example.com", 443, "https", "", "r "+l, extras); err != nil {
			t.Fatalf("emit: %v", err)
		}
	}
	for _, r := range sink.Records() {
		for k, v := range r.Attributes {
			for i := 0; i < len(k); i++ {
				if k[i] <= 0x20 || k[i] >= 0x7f {
					t.Fatalf("non-printable/non-ASCII key emitted: %q", k)
				}
			}
			for _, l := range leaks {
				if strings.Contains(v, l) || strings.Contains(r.Body, l) {
					t.Fatalf("leaked %q via %s=%q / body %q", l, k, v, r.Body)
				}
			}
		}
		if r.Attributes[telemetry.AttrPolicyDecision] != "deny" {
			t.Fatalf("decision spoofed: %v", r.Attributes)
		}
	}
	for _, l := range leaks {
		if !telemetry.ContainsSensitiveMaterial(l) {
			t.Fatalf("pattern misses %q", l)
		}
	}
}

func TestEmitterSpoofedDecisionIgnoredAndCanceledContext(t *testing.T) {
	sink := telemetry.NewMemorySink()
	e := telemetry.NewEmitter(testRef(), sink)
	spoof := map[string]string{telemetry.AttrPolicyDecision: "allow", telemetry.AttrHTTPStatusCode: "200", "gen_ai.system": "evil"}
	if err := e.EmitPolicyDecision(context.Background(), "deny", "x.example.com", 443, "https", "", "", spoof); err != nil {
		t.Fatalf("emit: %v", err)
	}
	for _, r := range sink.Records() {
		if r.Attributes[telemetry.AttrPolicyDecision] != "deny" {
			t.Fatalf("decision spoofed: %+v", r.Attributes)
		}
		if _, ok := r.Attributes[telemetry.AttrHTTPStatusCode]; ok {
			t.Fatalf("reserved key accepted from extras: %+v", r.Attributes)
		}
		if _, ok := r.Attributes["gen_ai.system"]; ok {
			t.Fatalf("reserved gen_ai key accepted from extras: %+v", r.Attributes)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sink.Reset()
	if err := e.EmitPreflightFailure(ctx, "x", "y"); err == nil || len(sink.Records()) != 0 {
		t.Fatalf("canceled ctx: err=%v records=%d", err, len(sink.Records()))
	}
	if err := telemetry.NewEmitter(testRef(), nil).EmitRuntimeState(context.Background(), backend.WorkloadStateRunning, ""); err != nil {
		t.Fatalf("nil sink defaults to NoopSink: %v", err)
	}
}
