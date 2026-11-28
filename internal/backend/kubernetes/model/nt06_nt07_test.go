package model_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	k8smodel "github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/intent"
	coremodel "github.com/iMerica/kubeclaw/internal/policy/model"
)

// handlerTransport routes outbound HTTP requests from Evaluator directly into
// in-process mock upstream http.Handlers (no TCP socket required, sandbox-safe).
type handlerTransport struct {
	routes map[string]http.Handler
}

func (ht *handlerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	origin := req.URL.Scheme + "://" + req.URL.Host
	h, ok := ht.routes[origin]
	if !ok || h == nil {
		return nil, errors.New("connection refused: upstream unavailable")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func newInProcessHTTPClient(routes map[string]http.Handler) *http.Client {
	return &http.Client{
		Transport: &handlerTransport{routes: routes},
	}
}

func doEvalRequest(t *testing.T, eval *k8smodel.Evaluator, path string, headers map[string]string, body string) (int, []byte) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://kubeclaw-model-gateway.kubeclaw-model-gateway.svc.cluster.local:8080"+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	eval.ServeHTTP(rec, req)
	res := rec.Result()
	defer res.Body.Close()
	respBody, _ := io.ReadAll(res.Body)
	return res.StatusCode, respBody
}

// TestNT06_StrictAPIKeyAuthAndEmptyKeysFailClosed verifies Security Gate NT-06 & Condition C-07:
//   - Generated Agentgateway v1.7.0 config ALWAYS hardcodes apiKey.mode: strict and readOnlyRootFilesystem: true.
//   - Missing or invalid API key on both /v1/messages (Anthropic) and /v1/chat/completions (OpenAI) returns 401.
//   - Empty apiKey.keys list with mode: strict fails closed with 401 (never 200).
//   - Valid x-api-key and valid Authorization: Bearer succeed (200), stripping client key and injecting real provider key.
//   - Negative control: mutating mode to optional fails open (200) at runtime and is caught statically by ValidateConfig.
//   - Static config validator rejects missing apiKey, omitted mode, mode: optional, empty keys, missing CEL headers,
//     apiKey.keys[].budgets without DB, and missing config.session.key.
func TestNT06_StrictAPIKeyAuthAndEmptyKeysFailClosed(t *testing.T) {
	const (
		clientKey    = "kc-client-token-valid-001"
		providerKey  = "sk-ant-real-provider-secret-canary-999"
		upstreamHost = "https://mock-anthropic.example"
	)

	var upstreamHits atomic.Int32
	var lastUpstreamPath atomic.Value
	var lastUpstreamAPIKey atomic.Value
	var lastUpstreamAuth atomic.Value

	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		lastUpstreamPath.Store(r.URL.Path)
		lastUpstreamAPIKey.Store(r.Header.Get("x-api-key"))
		lastUpstreamAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"msg_1","usage":{"input_tokens":10,"output_tokens":5}}`))
	})

	desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
	cfg, rawYAML, err := k8smodel.RenderConfig(desired, k8smodel.RenderOptions{
		// Deliberately pass baseUrl WITHOUT /v1 to also verify ADR-010 /v1 auto-appending.
		CustomAnthropicBaseURL: upstreamHost,
	})
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}

	// Static C-07 assertion: mode: strict, CEL expression, session.key: disabled, and /v1 baseUrl.
	yamlText := string(rawYAML)
	if !strings.Contains(yamlText, "mode: strict") {
		t.Fatalf("C-07 failure: rendered YAML missing 'mode: strict':\n%s", yamlText)
	}
	if strings.Contains(yamlText, "mode: optional") {
		t.Fatalf("C-07 failure: rendered YAML contains forbidden 'mode: optional'")
	}
	if !strings.Contains(yamlText, "key: disabled") {
		t.Fatalf("C-07 failure: rendered YAML missing config.session.key: disabled for readOnlyRootFilesystem")
	}
	// W4-P08 Revision 3: agentgateway wire form splits baseUrl into hostOverride + pathPrefix.
	if !strings.Contains(yamlText, "pathPrefix: /v1") || !strings.Contains(yamlText, "hostOverride: ") {
		t.Fatalf("ADR-010 failure: custom Anthropic baseUrl did not append /v1:\n%s", yamlText)
	}
	// C-05: real provider secret must NEVER appear in rendered ConfigMap YAML.
	if err := k8smodel.ValidateNoSecretLeaks(yamlText, providerKey, clientKey); err != nil {
		t.Fatalf("C-05 failure: secret leaked into config YAML: %v", err)
	}

	httpClient := newInProcessHTTPClient(map[string]http.Handler{
		upstreamHost: upstreamHandler,
	})
	eval := k8smodel.NewEvaluator(cfg, k8smodel.EvaluatorOptions{
		Env: map[string]string{
			k8smodel.ClientAPIKeyEnvVar: clientKey,
			"ANTHROPIC_API_KEY":         providerKey,
		},
		HTTPClient: httpClient,
	})

	validBody := `{"model":"claude-sonnet","messages":[{"role":"user","content":"hi"}]}`

	// 1. Unauthenticated and invalid-key calls on both Anthropic and OpenAI paths MUST return 401.
	for _, path := range []string{"/v1/messages", "/v1/chat/completions"} {
		if code, _ := doEvalRequest(t, eval, path, nil, validBody); code != http.StatusUnauthorized {
			t.Fatalf("NT-06 failure: unauthenticated POST %s returned %d, want 401", path, code)
		}
		if code, _ := doEvalRequest(t, eval, path, map[string]string{"x-api-key": "wrong-key"}, validBody); code != http.StatusUnauthorized {
			t.Fatalf("NT-06 failure: invalid x-api-key POST %s returned %d, want 401", path, code)
		}
		if code, _ := doEvalRequest(t, eval, path, map[string]string{"Authorization": "Bearer wrong-key"}, validBody); code != http.StatusUnauthorized {
			t.Fatalf("NT-06 failure: invalid Bearer POST %s returned %d, want 401", path, code)
		}
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("NT-06 failure: unauthenticated requests reached upstream (%d hits)", hits)
	}

	// 2. Valid Anthropic x-api-key auth succeeds (200), hits /v1/messages, injects real provider key.
	if code, _ := doEvalRequest(t, eval, "/v1/messages", map[string]string{"x-api-key": clientKey}, validBody); code != http.StatusOK {
		t.Fatalf("valid x-api-key POST /v1/messages returned %d, want 200", code)
	}
	if gotPath, _ := lastUpstreamPath.Load().(string); gotPath != "/v1/messages" {
		t.Fatalf("ADR-010 Anthropic /v1 baseUrl failure: upstream path = %q, want /v1/messages", gotPath)
	}
	if gotKey, _ := lastUpstreamAPIKey.Load().(string); gotKey != providerKey {
		t.Fatalf("upstream x-api-key = %q, want injected provider key", gotKey)
	}
	if gotAuth, _ := lastUpstreamAuth.Load().(string); gotAuth != "" {
		t.Fatalf("client Authorization header was not stripped: %q", gotAuth)
	}

	// 3. Valid OpenAI Authorization: Bearer auth succeeds (200) via CEL expression.
	if code, _ := doEvalRequest(t, eval, "/v1/chat/completions", map[string]string{"Authorization": "Bearer " + clientKey}, validBody); code != http.StatusOK {
		t.Fatalf("valid Bearer POST /v1/chat/completions returned %d, want 200", code)
	}

	// 4. Empty keys list with mode: strict MUST still fail closed with 401.
	emptyKeysCfg, err := k8smodel.ParseConfigYAML(rawYAML)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	for i := range emptyKeysCfg.Binds[0].Listeners[0].Routes {
		emptyKeysCfg.Binds[0].Listeners[0].Routes[i].Policies.APIKey.Keys = nil
	}
	// Default ValidateConfig rejects empty keys; AllowEmptyKeys still verifies mode: strict.
	if err := k8smodel.ValidateConfig(emptyKeysCfg); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("ValidateConfig(empty keys) = %v, want ErrPolicyViolation", err)
	}
	if err := k8smodel.ValidateConfigWithOptions(emptyKeysCfg, k8smodel.ConfigValidationOptions{AllowEmptyKeys: true}); err != nil {
		t.Fatalf("ValidateConfigWithOptions(AllowEmptyKeys=true, mode=strict) failed: %v", err)
	}

	emptyEval := k8smodel.NewEvaluator(emptyKeysCfg, k8smodel.EvaluatorOptions{
		Env:        map[string]string{"ANTHROPIC_API_KEY": providerKey},
		HTTPClient: httpClient,
	})
	if code, _ := doEvalRequest(t, emptyEval, "/v1/messages", map[string]string{"x-api-key": clientKey}, validBody); code != http.StatusUnauthorized {
		t.Fatalf("NT-06 failure: empty keys config returned %d, want 401 fail-closed", code)
	}

	// 5. Negative control: prove upstream mode: optional fails open (200) and static validator blocks it.
	optCfg, err := k8smodel.ParseConfigYAML(rawYAML)
	if err != nil {
		t.Fatalf("ParseConfigYAML: %v", err)
	}
	for i := range optCfg.Binds[0].Listeners[0].Routes {
		optCfg.Binds[0].Listeners[0].Routes[i].Policies.APIKey.Mode = "optional"
	}
	if err := k8smodel.ValidateConfig(optCfg); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("C-07 static validator failed to reject mode: optional")
	}
	optEval := k8smodel.NewEvaluator(optCfg, k8smodel.EvaluatorOptions{
		Env:        map[string]string{"ANTHROPIC_API_KEY": providerKey},
		HTTPClient: httpClient,
	})
	if code, _ := doEvalRequest(t, optEval, "/v1/messages", nil, validBody); code != http.StatusOK {
		t.Fatalf("negative control expected mode: optional to fail open (200), got %d", code)
	}

	// 6. Static validator rejects every C-07 / ADR-010 misconfiguration.
	t.Run("static_validator_rejects_misconfigurations", func(t *testing.T) {
		mutate := func(fn func(c *k8smodel.AgentgatewayConfig)) error {
			c, err := k8smodel.ParseConfigYAML(rawYAML)
			if err != nil {
				t.Fatalf("ParseConfigYAML: %v", err)
			}
			fn(c)
			return k8smodel.ValidateConfig(c)
		}

		cases := []struct {
			name string
			fn   func(c *k8smodel.AgentgatewayConfig)
		}{
			{
				name: "apiKey mode optional (fail-open trap)",
				fn: func(c *k8smodel.AgentgatewayConfig) {
					c.Binds[0].Listeners[0].Routes[0].Policies.APIKey.Mode = "optional"
				},
			},
			{
				name: "apiKey mode omitted (defaults to optional)",
				fn:   func(c *k8smodel.AgentgatewayConfig) { c.Binds[0].Listeners[0].Routes[0].Policies.APIKey.Mode = "" },
			},
			{
				name: "apiKey block nil",
				fn:   func(c *k8smodel.AgentgatewayConfig) { c.Binds[0].Listeners[0].Routes[0].Policies.APIKey = nil },
			},
			{
				name: "CEL missing x-api-key",
				fn: func(c *k8smodel.AgentgatewayConfig) {
					c.Binds[0].Listeners[0].Routes[0].Policies.APIKey.Location.Expression = "request.headers['authorization'].substring(7)"
				},
			},
			{
				name: "apiKey.keys[].budgets without database (ADR-010)",
				fn: func(c *k8smodel.AgentgatewayConfig) {
					c.Binds[0].Listeners[0].Routes[0].Policies.APIKey.Keys[0].Budgets = map[string]any{"maxSpend": 10}
				},
			},
			{
				name: "missing config.session.key for readOnlyRootFilesystem (C-07)",
				fn:   func(c *k8smodel.AgentgatewayConfig) { c.Config.Session = nil },
			},
			{
				name: "literal session key instead of disabled or $SESSION_KEY",
				fn:   func(c *k8smodel.AgentgatewayConfig) { c.Config.Session.Key = "hardcoded-session-secret" },
			},
			{
				name: "Anthropic baseUrl missing /v1 suffix (ADR-010)",
				fn: func(c *k8smodel.AgentgatewayConfig) {
					c.Binds[0].Listeners[0].Routes[0].Backends[0].AI.Groups[0].Providers[0].Anthropic.BaseURL = "https://proxy.example.com"
				},
			},
			{
				name: "literal provider apiKey instead of $ENV ref (C-05)",
				fn: func(c *k8smodel.AgentgatewayConfig) {
					c.Binds[0].Listeners[0].Routes[0].Backends[0].AI.Groups[0].Providers[0].Anthropic.APIKey = "sk-ant-literal-leaked-secret"
				},
			},
			{
				name: "literal client apiKey instead of $ENV ref (C-05/C-07)",
				fn: func(c *k8smodel.AgentgatewayConfig) {
					c.Binds[0].Listeners[0].Routes[0].Policies.APIKey.Keys[0].Key = "kc-static-plaintext-client-key"
				},
			},
			{
				name: "bare dollar client apiKey (C-05/C-07)",
				fn: func(c *k8smodel.AgentgatewayConfig) {
					c.Binds[0].Listeners[0].Routes[0].Policies.APIKey.Keys[0].Key = "$"
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				err := mutate(tc.fn)
				if err == nil {
					t.Fatalf("expected ValidateConfig to reject %s, got nil", tc.name)
				}
				if !errors.Is(err, backend.ErrPolicyViolation) || !backend.IsFailClosed(err) {
					t.Fatalf("expected fail-closed ErrPolicyViolation for %s, got: %v", tc.name, err)
				}
			})
		}
	})
}

// TestNT07_ModelAllowlistRateLimitsFallbacksAndDirectEgressBypass verifies Security Gate NT-07 & Condition C-02:
// - Disallowed model returns 403 model_not_allowed (upstream never contacted).
// - RPM (localRateLimit type: requests) exceeded returns 429.
// - TPM (localRateLimit type: tokens, DB-free) exceeded returns 429.
// - Ordered fallbacks route to fallback provider when primary fails; 503 fail-closed when all fail.
// - C-02 rejects any network.allow rule covering active primary, fallback, or custom provider upstream.
func TestNT07_ModelAllowlistRateLimitsFallbacksAndDirectEgressBypass(t *testing.T) {
	const clientKey = "kc-client-token-nt07"

	// 1. Disallowed model (403) + RPM (429) + TPM (429).
	t.Run("403_disallowed_model_and_429_RPM_TPM", func(t *testing.T) {
		const openaiOrigin = "https://mock-openai.example"
		var upstreamHits atomic.Int32
		upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","usage":{"total_tokens":20}}`))
		})
		httpClient := newInProcessHTTPClient(map[string]http.Handler{
			openaiOrigin: upstreamHandler,
		})

		// Test A: Disallowed model (403) and RPM limit = 2/min (3rd request -> 429).
		rpm := int32(2)
		desiredRPM := testIntent(intent.ModelProviderOpenAI, "gpt-5")
		desiredRPM.Model.AllowedModels = []string{"gpt-5"}
		desiredRPM.Model.Limits = intent.ModelLimitsIntent{RequestsPerMinute: &rpm}

		cfgRPM, _, err := k8smodel.RenderConfig(desiredRPM, k8smodel.RenderOptions{
			CustomOpenAIBaseURL: openaiOrigin,
		})
		if err != nil {
			t.Fatalf("RenderConfig(RPM): %v", err)
		}

		fixedNow := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
		evalRPM := k8smodel.NewEvaluator(cfgRPM, k8smodel.EvaluatorOptions{
			Env: map[string]string{
				k8smodel.ClientAPIKeyEnvVar: clientKey,
				"OPENAI_API_KEY":            "sk-real-openai-test-key",
			},
			HTTPClient: httpClient,
			Now:        func() time.Time { return fixedNow },
		})

		send := func(ev *k8smodel.Evaluator, modelName string) int {
			t.Helper()
			payload, _ := json.Marshal(map[string]any{"model": modelName, "messages": []any{}})
			code, _ := doEvalRequest(t, ev, "/v1/chat/completions", map[string]string{
				"Authorization": "Bearer " + clientKey,
			}, string(payload))
			return code
		}

		// Disallowed model MUST return 403 and NOT hit upstream.
		if code := send(evalRPM, "gpt-4o-disallowed"); code != http.StatusForbidden {
			t.Fatalf("NT-07 failure: disallowed model returned %d, want 403", code)
		}
		if upstreamHits.Load() != 0 {
			t.Fatalf("NT-07 failure: disallowed model reached upstream")
		}

		// Allowed model passes twice (RPM=2), 3rd request returns 429.
		if code := send(evalRPM, "gpt-5"); code != http.StatusOK {
			t.Fatalf("1st allowed request returned %d, want 200", code)
		}
		if code := send(evalRPM, "gpt-5"); code != http.StatusOK {
			t.Fatalf("2nd allowed request returned %d, want 200", code)
		}
		if code := send(evalRPM, "gpt-5"); code != http.StatusTooManyRequests {
			t.Fatalf("NT-07 failure: 3rd request exceeding RPM=2 returned %d, want 429", code)
		}

		// Test B: DB-free TPM limit = 30 tokens/min (2 requests of 20 tokens -> 40 > 30 -> 3rd request 429).
		tpm := int32(30)
		desiredTPM := testIntent(intent.ModelProviderOpenAI, "gpt-5")
		desiredTPM.Model.AllowedModels = []string{"gpt-5"}
		desiredTPM.Model.Limits = intent.ModelLimitsIntent{TokensPerMinute: &tpm}

		cfgTPM, _, err := k8smodel.RenderConfig(desiredTPM, k8smodel.RenderOptions{
			CustomOpenAIBaseURL: openaiOrigin,
		})
		if err != nil {
			t.Fatalf("RenderConfig(TPM): %v", err)
		}
		if cfgTPM.Config.Database != nil {
			t.Fatalf("ADR-010 failure: TPM localRateLimit must be DB-free")
		}

		evalTPM := k8smodel.NewEvaluator(cfgTPM, k8smodel.EvaluatorOptions{
			Env: map[string]string{
				k8smodel.ClientAPIKeyEnvVar: clientKey,
				"OPENAI_API_KEY":            "sk-real-openai-test-key",
			},
			HTTPClient: httpClient,
			Now:        func() time.Time { return fixedNow },
		})

		if code := send(evalTPM, "gpt-5"); code != http.StatusOK {
			t.Fatalf("1st TPM request returned %d, want 200", code)
		}
		if code := send(evalTPM, "gpt-5"); code != http.StatusOK {
			t.Fatalf("2nd TPM request returned %d, want 200", code)
		}
		if code := send(evalTPM, "gpt-5"); code != http.StatusTooManyRequests {
			t.Fatalf("NT-07 failure: 3rd request exceeding TPM=30 returned %d, want 429", code)
		}
	})

	// 2. Ordered fallbacks + fail-closed 503 when all upstreams fail.
	t.Run("ordered_fallbacks_and_fail_closed_503", func(t *testing.T) {
		const (
			primaryOrigin  = "https://mock-primary-anthropic.example"
			fallbackOrigin = "https://mock-fallback-openai.example"
		)

		var order []string
		var fallbackDown atomic.Bool

		httpClient := newInProcessHTTPClient(map[string]http.Handler{
			primaryOrigin: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, "primary-anthropic")
				w.WriteHeader(http.StatusServiceUnavailable)
			}),
			fallbackOrigin: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, "fallback-openai")
				if fallbackDown.Load() {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"id":"ok-from-fallback","usage":{"total_tokens":5}}`))
			}),
		})

		desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
		desired.Model.AllowedModels = []string{"claude-sonnet", "gpt-5"}
		desired.Model.Fallbacks = []intent.ModelFallbackIntent{
			{Provider: intent.ModelProviderOpenAI, Model: "gpt-5"},
		}
		cfg, _, err := k8smodel.RenderConfig(desired, k8smodel.RenderOptions{
			CustomAnthropicBaseURL: primaryOrigin,
			CustomOpenAIBaseURL:    fallbackOrigin,
		})
		if err != nil {
			t.Fatalf("RenderConfig: %v", err)
		}

		eval := k8smodel.NewEvaluator(cfg, k8smodel.EvaluatorOptions{
			Env: map[string]string{
				k8smodel.ClientAPIKeyEnvVar: clientKey,
				"ANTHROPIC_API_KEY":         "sk-ant-primary",
				"OPENAI_API_KEY":            "sk-openai-fallback",
			},
			HTTPClient: httpClient,
		})

		code, body := doEvalRequest(t, eval, "/v1/chat/completions", map[string]string{
			"Authorization": "Bearer " + clientKey,
		}, `{"model":"claude-sonnet"}`)

		if code != http.StatusOK || !bytes.Contains(body, []byte("ok-from-fallback")) {
			t.Fatalf("expected 200 from fallback, got %d body=%s", code, string(body))
		}
		if strings.Join(order, "->") != "primary-anthropic->fallback-openai" {
			t.Fatalf("unexpected failover order: %v", order)
		}

		// Fail fallback too -> MUST fail closed with 503.
		fallbackDown.Store(true)
		code2, _ := doEvalRequest(t, eval, "/v1/chat/completions", map[string]string{
			"Authorization": "Bearer " + clientKey,
		}, `{"model":"claude-sonnet"}`)
		if code2 != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 when all upstreams fail, got %d", code2)
		}
	})

	// 3. C-02 direct provider egress bypass rejection across all providers, wildcards, and fallbacks.
	t.Run("C02_direct_provider_egress_bypass_rejected", func(t *testing.T) {
		ctx := context.Background()
		gw, err := k8smodel.New(k8smodel.Options{Applier: k8smodel.NewMemoryApplier()})
		if err != nil {
			t.Fatalf("model.New: %v", err)
		}

		bypassCases := []struct {
			name      string
			provider  intent.ModelProvider
			baseURL   string
			fallbacks []intent.ModelFallbackIntent
			allowHost string
		}{
			{name: "exact anthropic", provider: intent.ModelProviderAnthropic, allowHost: "api.anthropic.com"},
			{name: "wildcard anthropic", provider: intent.ModelProviderAnthropic, allowHost: "*.anthropic.com"},
			{name: "exact openai", provider: intent.ModelProviderOpenAI, allowHost: "api.openai.com"},
			{name: "exact gemini", provider: intent.ModelProviderGemini, allowHost: "generativelanguage.googleapis.com"},
			{name: "regional vertex", provider: intent.ModelProviderVertex, allowHost: "us-central1-aiplatform.googleapis.com"},
			{name: "wildcard googleapis covers vertex", provider: intent.ModelProviderVertex, allowHost: "*.googleapis.com"},
			{name: "custom provider host", provider: intent.ModelProviderCustom, baseURL: "https://llm.corp.example.com/v1", allowHost: "llm.corp.example.com"},
			{name: "bare wildcard bypass", provider: intent.ModelProviderAnthropic, allowHost: "*"},
			{
				name:      "fallback provider openai bypass",
				provider:  intent.ModelProviderAnthropic,
				fallbacks: []intent.ModelFallbackIntent{{Provider: intent.ModelProviderOpenAI, Model: "gpt-5"}},
				allowHost: "api.openai.com",
			},
		}

		for _, tc := range bypassCases {
			t.Run(tc.name, func(t *testing.T) {
				desired := testIntent(tc.provider, "test-model")
				desired.Model.BaseURL = tc.baseURL
				desired.Model.Fallbacks = tc.fallbacks
				desired.Network.Allow = append(desired.Network.Allow, intent.NetworkAllowRuleIntent{
					Host:     tc.allowHost,
					Port:     443,
					Protocol: "https",
				})

				_, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{})
				if err == nil {
					t.Fatalf("C-02/NT-07 failure: expected direct egress bypass %q to be rejected, got nil", tc.allowHost)
				}
				if !errors.Is(err, backend.ErrPolicyViolation) {
					t.Fatalf("expected backend.ErrPolicyViolation, got: %v", err)
				}
				if !errors.Is(err, intent.ErrCapability) {
					t.Fatalf("expected intent.ErrCapability, got: %v", err)
				}
				if !errors.Is(err, coremodel.ErrDirectEgressBypass) {
					t.Fatalf("expected coremodel.ErrDirectEgressBypass, got: %v", err)
				}
				if !backend.IsFailClosed(err) {
					t.Fatalf("expected backend.IsFailClosed(err) == true, got false for %v", err)
				}
			})
		}

		// C-02 with expose: gateway credential even when gateway.required is false.
		t.Run("expose_gateway_credential_still_enforces_C02", func(t *testing.T) {
			desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
			desired.Model.Gateway.Required = false
			desired.Network.Allow = append(desired.Network.Allow, intent.NetworkAllowRuleIntent{
				Host: "api.anthropic.com", Port: 443, Protocol: "https",
			})
			if _, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("expected C-02 rejection when expose: gateway credential exists, got: %v", err)
			}
		})

		// C-02 under isolation.level=strict rejects unsafeAllowDirectEgress=true.
		t.Run("strict_isolation_rejects_unsafeAllowDirectEgress", func(t *testing.T) {
			desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
			desired.Isolation.Level = intent.IsolationStrict
			desired.Model.Gateway.UnsafeAllowDirectEgress = true
			if _, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) || !errors.Is(err, intent.ErrCapability) {
				t.Fatalf("expected C-02 strict isolation rejection, got: %v", err)
			}
		})

		// C-02: When gateway mediation is disabled (Required=false and zero expose: gateway creds),
		// DirectEgressBlocked MUST be reported as false (no false positive).
		t.Run("non_mediated_gateway_reports_DirectEgressBlocked_false", func(t *testing.T) {
			desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
			desired.Model.Gateway.Required = false
			desired.Model.GatewayCredentials = nil
			desired.Credentials = nil
			desired.Network.Allow = append(desired.Network.Allow, intent.NetworkAllowRuleIntent{
				Host: "api.anthropic.com", Port: 443, Protocol: "https",
			})
			st, err := gw.ReconcileGateway(ctx, desired, backend.ApplyOptions{})
			if err != nil {
				t.Fatalf("unexpected error for non-mediated intent: %v", err)
			}
			if st.DirectEgressBlocked {
				t.Fatalf("C-02 false positive: DirectEgressBlocked = true when gateway mediation is inactive and direct allow rule exists")
			}
		})
	})

	// 4. C-05 namespace isolation & C-06/C-10 manifest hardening negative checks.
	t.Run("C05_namespace_isolation_and_C06_C10_manifest_hardening", func(t *testing.T) {
		// Gateway namespace authorized in k8s-credential-provider-namespace-policy -> rejected!
		if _, err := k8smodel.New(k8smodel.Options{
			GatewayNamespace:          k8smodel.DefaultGatewayNamespace,
			AuthorizedAgentNamespaces: []string{"agents", k8smodel.DefaultGatewayNamespace},
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-05 failure: expected rejection when gateway namespace is authorized for k8s-credential-provider, got: %v", err)
		}

		// Gateway namespace same as workload namespace -> rejected!
		gw, err := k8smodel.New(k8smodel.Options{GatewayNamespace: "agents"})
		if err != nil {
			t.Fatalf("model.New: %v", err)
		}
		desired := testIntent(intent.ModelProviderAnthropic, "claude-sonnet")
		desired.Namespace = "agents"
		if _, err := gw.ReconcileGateway(context.Background(), desired, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-05 failure: expected rejection when gateway shares agent workload namespace, got: %v", err)
		}

		// C-10: :latest or unpinned image rejected!
		for _, badImg := range []string{
			"cr.agentgateway.dev/agentgateway:latest",
			"cr.agentgateway.dev/agentgateway:v1.7.0",
			"cr.agentgateway.dev/agentgateway@sha256:nothex",
		} {
			if _, err := k8smodel.New(k8smodel.Options{Image: badImg}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("C-10 failure: expected rejection of unpinned image %q, got: %v", badImg, err)
			}
		}

		// C-06: Build valid bundle then mutate NetworkPolicy/Service/SecurityContext and verify auditor catches each.
		cfg, raw, err := k8smodel.RenderConfig(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), k8smodel.RenderOptions{})
		if err != nil {
			t.Fatalf("RenderConfig: %v", err)
		}
		validBundle := func() *k8smodel.ManifestBundle {
			b, err := k8smodel.BuildManifests(testIntent(intent.ModelProviderAnthropic, "claude-sonnet"), cfg, raw, k8smodel.ManifestOptions{})
			if err != nil {
				t.Fatalf("BuildManifests: %v", err)
			}
			return b
		}

		// LoadBalancer Service rejected (C-06).
		b1 := validBundle()
		b1.Service.Spec.Type = corev1.ServiceTypeLoadBalancer
		if err := k8smodel.ValidateManifestBundle(b1, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected LoadBalancer Service rejection, got: %v", err)
		}

		// NetworkPolicy missing Egress policyType rejected (C-06).
		b2 := validBundle()
		b2.NetworkPolicy.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
		if err := k8smodel.ValidateManifestBundle(b2, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected ingress-only NetworkPolicy rejection, got: %v", err)
		}

		// NetworkPolicy egress 0.0.0.0/0 missing 169.254.0.0/16 exception rejected (C-06).
		b3 := validBundle()
		b3.NetworkPolicy.Spec.Egress[1].To[0].IPBlock.Except = []string{"10.0.0.0/8"}
		if err := k8smodel.ValidateManifestBundle(b3, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected missing metadata CIDR exception rejection, got: %v", err)
		}

		// readOnlyRootFilesystem: false rejected (C-07/C-10).
		b4 := validBundle()
		roFalse := false
		b4.Deployment.Spec.Template.Spec.Containers[0].SecurityContext.ReadOnlyRootFilesystem = &roFalse
		if err := k8smodel.ValidateManifestBundle(b4, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-07/C-10 failure: expected readOnlyRootFilesystem=false rejection, got: %v", err)
		}

		// automountServiceAccountToken: true rejected (C-10).
		b5 := validBundle()
		amTrue := true
		b5.Deployment.Spec.Template.Spec.AutomountServiceAccountToken = &amTrue
		if err := k8smodel.ValidateManifestBundle(b5, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-10 failure: expected automountServiceAccountToken=true rejection, got: %v", err)
		}

		// C-06: Empty {} namespaceSelector / podSelector on Ingress rejected.
		b6 := validBundle()
		b6.NetworkPolicy.Spec.Ingress[0].From[0].NamespaceSelector = &metav1.LabelSelector{}
		if err := k8smodel.ValidateManifestBundle(b6, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected empty {} namespaceSelector rejection, got: %v", err)
		}

		b7 := validBundle()
		b7.NetworkPolicy.Spec.Ingress[0].From[0].PodSelector = &metav1.LabelSelector{}
		if err := k8smodel.ValidateManifestBundle(b7, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected empty {} podSelector rejection, got: %v", err)
		}

		// C-06: Empty Ports on Ingress or Egress rejected.
		b8 := validBundle()
		b8.NetworkPolicy.Spec.Ingress[0].Ports = nil
		if err := k8smodel.ValidateManifestBundle(b8, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected empty Ingress ports rejection, got: %v", err)
		}

		b9 := validBundle()
		b9.NetworkPolicy.Spec.Egress[1].Ports = nil
		if err := k8smodel.ValidateManifestBundle(b9, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected empty Egress ports rejection, got: %v", err)
		}

		// C-06: Direct private, metadata, split-CIDR, and IPv6 IPBlock bypasses rejected via net/netip.
		for _, badCIDR := range []string{
			"169.254.169.254/32",
			"10.0.0.0/8",
			"0.0.0.0/1",
			"::/0",
			"fc00::/7",
			"fe80::/10",
			"::1/128",
		} {
			bx := validBundle()
			bx.NetworkPolicy.Spec.Egress[1].To[0].IPBlock = &networkingv1.IPBlock{CIDR: badCIDR}
			if err := k8smodel.ValidateManifestBundle(bx, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("C-06 failure: expected IPBlock CIDR %q without private exclusion to be rejected, got: %v", badCIDR, err)
			}
		}

		// C-06/C-10: Capabilities.Add, Privileged, HostNetwork/PID/IPC, HostPath, ExternalIPs rejected.
		b10 := validBundle()
		b10.Deployment.Spec.Template.Spec.Containers[0].SecurityContext.Capabilities.Add = []corev1.Capability{"NET_ADMIN"}
		if err := k8smodel.ValidateManifestBundle(b10, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06/C-10 failure: expected capabilities.add rejection, got: %v", err)
		}

		b11 := validBundle()
		privTrue := true
		b11.Deployment.Spec.Template.Spec.Containers[0].SecurityContext.Privileged = &privTrue
		if err := k8smodel.ValidateManifestBundle(b11, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06/C-10 failure: expected privileged=true rejection, got: %v", err)
		}

		b12 := validBundle()
		b12.Deployment.Spec.Template.Spec.HostNetwork = true
		if err := k8smodel.ValidateManifestBundle(b12, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06/C-10 failure: expected hostNetwork=true rejection, got: %v", err)
		}

		b13 := validBundle()
		b13.Deployment.Spec.Template.Spec.HostPID = true
		if err := k8smodel.ValidateManifestBundle(b13, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06/C-10 failure: expected hostPID=true rejection, got: %v", err)
		}

		b14 := validBundle()
		b14.Deployment.Spec.Template.Spec.HostIPC = true
		if err := k8smodel.ValidateManifestBundle(b14, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06/C-10 failure: expected hostIPC=true rejection, got: %v", err)
		}

		b15 := validBundle()
		b15.Deployment.Spec.Template.Spec.Volumes = append(b15.Deployment.Spec.Template.Spec.Volumes, corev1.Volume{
			Name: "host-root",
			VolumeSource: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{Path: "/etc"},
			},
		})
		if err := k8smodel.ValidateManifestBundle(b15, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06/C-10 failure: expected hostPath volume rejection, got: %v", err)
		}

		b16 := validBundle()
		b16.Service.Spec.ExternalIPs = []string{"203.0.113.10"}
		if err := k8smodel.ValidateManifestBundle(b16, "agents", nil); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("C-06 failure: expected Service.Spec.ExternalIPs rejection, got: %v", err)
		}
	})
}
