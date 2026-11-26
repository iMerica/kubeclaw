package model

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"time"
)

// EvaluatorOptions configures the in-process Agentgateway v1.7.0 HTTP policy
// evaluator used to verify NT-06 and NT-07 security invariants end-to-end.
type EvaluatorOptions struct {
	// Env maps environment variable names (without leading '$') to values,
	// simulating Kubernetes SecretKeyRef env vars mounted in the gateway pod.
	Env map[string]string
	// Upstreams maps provider names ("anthropic", "openai", "gemini", "vertex", "custom")
	// to upstream HTTP base URLs (e.g. httptest.Server URLs) for forwarding tests.
	Upstreams map[string]string
	// HTTPClient optionally overrides the HTTP client used to forward upstream requests.
	HTTPClient *http.Client
	// Now optionally overrides the clock for deterministic rate-limit window tests.
	Now func() time.Time
}

// Evaluator implements the exact Agentgateway v1.7.0 request enforcement semantics
// verified in W0-P09:
//   - apiKey.mode: "strict" (401 on missing/invalid/empty keys) vs "optional" (fail-open 200!)
//   - CEL header extraction for both x-api-key and Authorization: Bearer
//   - allowedModels enforcement (403 model_not_allowed)
//   - DB-free localRateLimit enforcement for type: "requests" (RPM) and type: "tokens" (TPM) -> 429
//   - Ordered provider + fallback routing with client key stripping, provider key injection,
//     Anthropic /v1/messages path joining, and fail-closed 503 when all upstreams fail.
type Evaluator struct {
	cfg        *AgentgatewayConfig
	env        map[string]string
	upstreams  map[string]string
	httpClient *http.Client
	now        func() time.Time

	mu          sync.Mutex
	reqCounters map[string]*windowCounter
	tokCounters map[string]*windowCounter
}

type windowCounter struct {
	windowStart time.Time
	used        int32
}

// NewEvaluator constructs an HTTP policy evaluator from a parsed AgentgatewayConfig.
func NewEvaluator(cfg *AgentgatewayConfig, opts EvaluatorOptions) *Evaluator {
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	envCopy := make(map[string]string, len(opts.Env))
	for k, v := range opts.Env {
		envCopy[k] = v
	}
	upCopy := make(map[string]string, len(opts.Upstreams))
	for k, v := range opts.Upstreams {
		upCopy[strings.ToLower(k)] = v
	}
	return &Evaluator{
		cfg:         cfg,
		env:         envCopy,
		upstreams:   upCopy,
		httpClient:  client,
		now:         nowFn,
		reqCounters: make(map[string]*windowCounter),
		tokCounters: make(map[string]*windowCounter),
	}
}

// NewTestServer starts an httptest.Server backed by Evaluator for cfg.
func NewTestServer(cfg *AgentgatewayConfig, opts EvaluatorOptions) *httptest.Server {
	return httptest.NewServer(NewEvaluator(cfg, opts))
}

// ServeHTTP evaluates an incoming inference HTTP request against cfg.
func (e *Evaluator) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	route := e.matchRoute(r.URL.Path)
	if route == nil {
		writeJSONError(w, http.StatusNotFound, "route_not_found", "no route matched path "+r.URL.Path)
		return
	}

	// 1. Evaluate apiKey authentication (reproducing Agentgateway v1.7.0 mode: strict vs optional).
	callerKey := e.authenticate(route.Policies, r)
	if route.Policies != nil && route.Policies.APIKey != nil && route.Policies.APIKey.Mode == "strict" {
		if callerKey == "" {
			writeJSONError(w, http.StatusUnauthorized, "authentication_failed", "authentication failed")
			return
		}
	}

	// Read body for model inspection, token estimation, and upstream forwarding.
	bodyBytes, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid_request", "failed to read request body")
		return
	}

	var payload map[string]any
	if len(bytes.TrimSpace(bodyBytes)) > 0 {
		if err := json.Unmarshal(bodyBytes, &payload); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid_json", "invalid JSON request body")
			return
		}
	}

	// 2. Evaluate allowedModels (403 model_not_allowed).
	requestedModel, _ := payload["model"].(string)
	if route.Policies != nil && len(route.Policies.AllowedModels) > 0 && requestedModel != "" {
		if !slices.Contains(route.Policies.AllowedModels, requestedModel) {
			writeJSONError(w, http.StatusForbidden, "model_not_allowed", fmt.Sprintf("model %q is not allowed", requestedModel))
			return
		}
	}

	// 3. Evaluate DB-free localRateLimit (RPM & TPM -> 429 rate limit exceeded).
	bucketKey := route.Name + ":" + callerKey
	if route.Policies != nil {
		estTokens := estimateRequestTokens(payload, bodyBytes)
		if !e.checkRateLimits(bucketKey, route.Policies.LocalRateLimit, estTokens) {
			writeJSONError(w, http.StatusTooManyRequests, "rate_limit_exceeded", "rate limit exceeded")
			return
		}
	}

	// 4. Route through ordered provider failover groups (primary -> fallbacks).
	respStatus, respHeaders, respBody, usedTokens, ok := e.forwardWithFallbacks(r, route, bodyBytes)
	if !ok {
		writeJSONError(w, http.StatusServiceUnavailable, "upstream_unavailable", "all model provider upstreams failed")
		return
	}

	// Record actual upstream reported usage tokens toward TPM window if present.
	if route.Policies != nil && usedTokens > 0 {
		e.recordActualTokens(bucketKey, route.Policies.LocalRateLimit, usedTokens)
	}

	for k, vals := range respHeaders {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(respStatus)
	_, _ = w.Write(respBody)
}

func (e *Evaluator) matchRoute(path string) *Route {
	if e.cfg == nil {
		return nil
	}
	for bi := range e.cfg.Binds {
		for li := range e.cfg.Binds[bi].Listeners {
			for ri := range e.cfg.Binds[bi].Listeners[li].Routes {
				rt := &e.cfg.Binds[bi].Listeners[li].Routes[ri]
				if len(rt.Matches) == 0 {
					return rt
				}
				for _, m := range rt.Matches {
					if m.Path == nil {
						return rt
					}
					if m.Path.Exact != "" && path == m.Path.Exact {
						return rt
					}
					if m.Path.PathPrefix != "" && strings.HasPrefix(path, m.Path.PathPrefix) {
						return rt
					}
				}
			}
		}
	}
	return nil
}

func (e *Evaluator) authenticate(pol *RoutePolicies, r *http.Request) string {
	if pol == nil || pol.APIKey == nil {
		return ""
	}
	extracted := extractAPIKey(pol.APIKey.Location, r)
	if extracted == "" || len(pol.APIKey.Keys) == 0 {
		return ""
	}
	for _, entry := range pol.APIKey.Keys {
		resolved := e.resolveEnv(entry.Key)
		if resolved != "" && extracted == resolved {
			return entry.Name
		}
	}
	return ""
}

func extractAPIKey(loc *APIKeyLocation, r *http.Request) string {
	if loc != nil && strings.TrimSpace(loc.Expression) != "" {
		exprLower := strings.ToLower(loc.Expression)
		if strings.Contains(exprLower, "x-api-key") {
			if v := strings.TrimSpace(r.Header.Get("x-api-key")); v != "" {
				return v
			}
		}
		if strings.Contains(exprLower, "authorization") {
			auth := r.Header.Get("Authorization")
			if strings.HasPrefix(auth, "Bearer ") {
				return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
			}
		}
		return ""
	}
	// Default Agentgateway behavior when location.expression is omitted: Bearer header only.
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(auth, "Bearer ") {
		return strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	}
	return ""
}

func (e *Evaluator) checkRateLimits(bucket string, limits []LocalRateLimit, estTokens int32) bool {
	if len(limits) == 0 {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	for _, rl := range limits {
		interval, err := time.ParseDuration(rl.FillInterval)
		if err != nil || interval <= 0 {
			interval = time.Minute
		}
		switch rl.Type {
		case "requests":
			c := e.getCounterLocked(e.reqCounters, bucket, now, interval)
			if c.used+1 > rl.MaxTokens {
				return false
			}
		case "tokens":
			c := e.getCounterLocked(e.tokCounters, bucket, now, interval)
			if c.used >= rl.MaxTokens || (estTokens > 0 && c.used+estTokens > rl.MaxTokens && c.used > 0) {
				return false
			}
		}
	}

	// Commit request count immediately (token count is reconciled on response or via estimate).
	for _, rl := range limits {
		interval, err := time.ParseDuration(rl.FillInterval)
		if err != nil || interval <= 0 {
			interval = time.Minute
		}
		if rl.Type == "requests" {
			c := e.getCounterLocked(e.reqCounters, bucket, now, interval)
			c.used++
		}
	}
	return true
}

func (e *Evaluator) recordActualTokens(bucket string, limits []LocalRateLimit, tokens int32) {
	e.mu.Lock()
	defer e.mu.Unlock()

	now := e.now()
	for _, rl := range limits {
		if rl.Type != "tokens" {
			continue
		}
		interval, err := time.ParseDuration(rl.FillInterval)
		if err != nil || interval <= 0 {
			interval = time.Minute
		}
		c := e.getCounterLocked(e.tokCounters, bucket, now, interval)
		c.used += tokens
	}
}

func (e *Evaluator) getCounterLocked(m map[string]*windowCounter, key string, now time.Time, interval time.Duration) *windowCounter {
	c, ok := m[key]
	if !ok || now.Sub(c.windowStart) >= interval {
		c = &windowCounter{windowStart: now, used: 0}
		m[key] = c
	}
	return c
}

func (e *Evaluator) forwardWithFallbacks(
	inReq *http.Request,
	route *Route,
	bodyBytes []byte,
) (int, http.Header, []byte, int32, bool) {
	for _, be := range route.Backends {
		if be.AI == nil {
			continue
		}
		for _, grp := range be.AI.Groups {
			for _, prov := range grp.Providers {
				provKind, pc := activeProviderConfig(prov)
				if pc == nil {
					continue
				}
				targetURL := e.resolveTargetURL(provKind, pc, inReq.URL.Path)
				if targetURL == "" {
					continue
				}
				upReq, err := http.NewRequestWithContext(inReq.Context(), inReq.Method, targetURL, bytes.NewReader(bodyBytes))
				if err != nil {
					continue
				}
				upReq.Header.Set("Content-Type", "application/json")
				// Strip client gateway credentials; inject ONLY the real provider key from isolated env.
				realKey := e.resolveEnv(pc.APIKey)
				if provKind == "anthropic" {
					if realKey != "" {
						upReq.Header.Set("x-api-key", realKey)
					}
					upReq.Header.Set("anthropic-version", "2023-06-01")
				} else if realKey != "" {
					upReq.Header.Set("Authorization", "Bearer "+realKey)
				}
				upReq.Header.Set("X-KubeClaw-Provider", provKind)

				resp, err := e.httpClient.Do(upReq)
				if err != nil {
					continue
				}
				respBody, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if readErr != nil || resp.StatusCode >= 500 {
					continue
				}
				usedTokens := extractResponseUsageTokens(respBody)
				if usedTokens == 0 {
					usedTokens = estimateRequestTokens(nil, bodyBytes)
				}
				return resp.StatusCode, resp.Header.Clone(), respBody, usedTokens, true
			}
		}
	}
	return 0, nil, nil, 0, false
}

func (e *Evaluator) resolveTargetURL(provKind string, pc *ProviderConfig, reqPath string) string {
	base := strings.TrimRight(strings.TrimSpace(pc.BaseURL), "/")
	if base == "" {
		base = strings.TrimRight(strings.TrimSpace(e.upstreams[provKind]), "/")
	}
	if base == "" {
		return ""
	}
	// Reproduce Agentgateway v1.7.0 Anthropic baseUrl semantics (W0-P09 §3.3):
	// Agentgateway appends "/messages" directly to Anthropic baseUrl, so baseUrl
	// MUST end with "/v1" to reach "/v1/messages"!
	if provKind == "anthropic" {
		return base + "/messages"
	}
	if strings.HasSuffix(base, "/v1") && strings.HasPrefix(reqPath, "/v1/") {
		return base + strings.TrimPrefix(reqPath, "/v1")
	}
	return base + reqPath
}

func (e *Evaluator) resolveEnv(val string) string {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "$") {
		return e.env[strings.TrimPrefix(trimmed, "$")]
	}
	return trimmed
}

func activeProviderConfig(p AIProvider) (string, *ProviderConfig) {
	switch {
	case p.Anthropic != nil:
		return "anthropic", p.Anthropic
	case p.OpenAI != nil:
		return "openai", p.OpenAI
	case p.Gemini != nil:
		return "gemini", p.Gemini
	case p.Vertex != nil:
		return "vertex", p.Vertex
	case p.Custom != nil:
		return "custom", p.Custom
	default:
		return "", nil
	}
}

func estimateRequestTokens(payload map[string]any, body []byte) int32 {
	if payload != nil {
		if raw, ok := payload["max_tokens"].(float64); ok && raw > 0 {
			return int32(raw)
		}
	}
	if len(body) == 0 {
		return 1
	}
	est := int32(len(body) / 4)
	if est < 1 {
		est = 1
	}
	return est
}

func extractResponseUsageTokens(body []byte) int32 {
	var parsed struct {
		Usage struct {
			TotalTokens  int32 `json:"total_tokens"`
			InputTokens  int32 `json:"input_tokens"`
			OutputTokens int32 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return 0
	}
	if parsed.Usage.TotalTokens > 0 {
		return parsed.Usage.TotalTokens
	}
	return parsed.Usage.InputTokens + parsed.Usage.OutputTokens
}

func writeJSONError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
	})
}
