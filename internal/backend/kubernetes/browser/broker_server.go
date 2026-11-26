package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// CDPTarget represents a Chromium DevTools target scoped to a single BrowserContext.
type CDPTarget struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	URL                  string `json:"url"`
	BrowserContextID     string `json:"browserContextId"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// CDPVersionInfo represents Chromium's `/json/version` metadata.
type CDPVersionInfo struct {
	Browser              string `json:"Browser"`
	ProtocolVersion      string `json:"Protocol-Version"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// CDPCommandRequest models a JSON-RPC CDP command sent over `/cdp` or WebSocket.
type CDPCommandRequest struct {
	ID               int64           `json:"id"`
	Method           string          `json:"method"`
	Params           json.RawMessage `json:"params,omitempty"`
	TargetID         string          `json:"targetId,omitempty"`
	BrowserContextID string          `json:"browserContextId,omitempty"`
}

// CDPCommandResponse models a JSON-RPC CDP response returned by the broker.
type CDPCommandResponse struct {
	ID     int64           `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *CDPRPCError    `json:"error,omitempty"`
}

// CDPRPCError models a JSON-RPC error object.
type CDPRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// CDPUpstream abstracts the loopback-only (127.0.0.1:9222) Chromium DevTools upstream
// so the :9443 CDP Broker can be tested deterministically without launching Chromium.
type CDPUpstream interface {
	Version(ctx context.Context) (CDPVersionInfo, error)
	ListTargets(ctx context.Context, browserContextID string) ([]CDPTarget, error)
	CreateTarget(ctx context.Context, browserContextID, targetURL string) (CDPTarget, error)
	ActivateTarget(ctx context.Context, browserContextID, targetID string) error
	CloseTarget(ctx context.Context, browserContextID, targetID string) error
	ExecuteCDP(ctx context.Context, browserContextID string, req CDPCommandRequest) (CDPCommandResponse, error)
}

// BrokerServerConfig configures a runnable/testable :9443 CDPBroker HTTP handler.
type BrokerServerConfig struct {
	// UpstreamAddr must always be a loopback address (127.0.0.1:9222); non-loopback fails closed.
	UpstreamAddr string

	// Upstream executes validated CDP operations against 127.0.0.1:9222.
	Upstream CDPUpstream

	// Sessions maps sessionID -> BrokerPolicy for multi-session isolation on the broker.
	// Single-session brokers pass a single entry.
	Sessions []BrokerPolicy
}

type sessionRuntime struct {
	policy    BrokerPolicy
	evaluator *BrokerEvaluator
}

// CDPBroker implements the hardened :9443 HTTP + CDP JSON-RPC broker in front of
// loopback-only Chromium (127.0.0.1:9222), enforcing per-session mTLS SPIFFE / short-lived
// Bearer authentication, Host/Origin checks, URL scheme + SSRF filtering, CDP method
// denylisting, isolated BrowserContext/user-data-dir scoping, and :9222 URL scrubbing.
type CDPBroker struct {
	upstreamAddr string
	upstream     CDPUpstream

	mu       sync.RWMutex
	sessions map[string]*sessionRuntime
}

// NewCDPBroker validates configuration fail-closed and constructs a CDPBroker http.Handler.
func NewCDPBroker(cfg BrokerServerConfig) (*CDPBroker, error) {
	addr := strings.TrimSpace(cfg.UpstreamAddr)
	if addr == "" {
		addr = fmt.Sprintf("http://%s:%d", RawCDPAddress, RawCDPPort)
	}
	if err := validateLoopbackUpstream(addr); err != nil {
		return nil, err
	}
	if cfg.Upstream == nil {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"cdp broker requires a non-nil CDPUpstream",
			"provide a loopback 127.0.0.1:9222 CDPUpstream",
			intent.ErrValidation,
		)
	}
	if len(cfg.Sessions) == 0 {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"cdp broker requires at least one authenticated session policy (fail-closed)",
			"register per-session BrokerPolicy entries",
			backend.ErrPolicyViolation,
		)
	}

	b := &CDPBroker{
		upstreamAddr: addr,
		upstream:     cfg.Upstream,
		sessions:     make(map[string]*sessionRuntime, len(cfg.Sessions)),
	}
	usedContexts := make(map[string]string, len(cfg.Sessions))
	usedDirs := make(map[string]string, len(cfg.Sessions))
	for _, sp := range cfg.Sessions {
		if err := validateSessionID(sp.SessionID); err != nil {
			return nil, err
		}
		if strings.TrimSpace(sp.BrowserContextID) == "" {
			return nil, auditViolation(fmt.Sprintf("session %q missing isolated BrowserContextID", sp.SessionID))
		}
		if owner, dup := usedContexts[sp.BrowserContextID]; dup {
			return nil, auditViolation(fmt.Sprintf("duplicate BrowserContextID %q shared between sessions %q and %q", sp.BrowserContextID, owner, sp.SessionID))
		}
		usedContexts[sp.BrowserContextID] = sp.SessionID

		if strings.TrimSpace(sp.UserDataDir) != "" {
			cleaned := filepath.Clean(sp.UserDataDir)
			if !strings.HasPrefix(cleaned, TmpMountPath+"/") {
				return nil, auditViolation(fmt.Sprintf("session %q user-data-dir %q must be an isolated /tmp subdirectory", sp.SessionID, sp.UserDataDir))
			}
			if owner, dup := usedDirs[cleaned]; dup {
				return nil, auditViolation(fmt.Sprintf("shared user-data-dir %q between sessions %q and %q is forbidden", cleaned, owner, sp.SessionID))
			}
			usedDirs[cleaned] = sp.SessionID
		}

		eval, err := NewBrokerEvaluator(sp)
		if err != nil {
			return nil, err
		}
		b.sessions[sp.SessionID] = &sessionRuntime{
			policy:    sp,
			evaluator: eval,
		}
	}
	return b, nil
}

// ServeHTTP enforces fail-closed authentication, Host/Origin validation, policy filtering,
// session-scoped BrowserContext routing, and raw :9222 scrubbing.
func (b *CDPBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	authIn := AuthInput{
		Authorization: r.Header.Get("Authorization"),
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		authIn.PeerCertificates = r.TLS.PeerCertificates
	}

	sess, statusCode, err := b.authenticateSession(r.Header.Get("X-KubeClaw-Session"), authIn)
	if err != nil {
		writeJSON(w, statusCode, map[string]string{"error": err.Error()})
		return
	}

	reqInfo := HTTPRequestInfo{
		Method:     r.Method,
		Path:       r.URL.Path,
		RawQuery:   r.URL.RawQuery,
		Host:       r.Host,
		Origin:     r.Header.Get("Origin"),
		Auth:       authIn,
		Upgrade:    r.Header.Get("Upgrade"),
		Connection: r.Header.Get("Connection"),
	}
	if err := sess.evaluator.EvaluateHTTPRequest(r.Context(), reqInfo); err != nil {
		writeJSON(w, httpStatusForPolicyError(err), map[string]string{"error": err.Error()})
		return
	}

	switch {
	case r.URL.Path == "/json/version":
		info, err := b.upstream.Version(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream cdp unavailable"})
			return
		}
		// Never leak 127.0.0.1:9222 to callers.
		info.WebSocketDebuggerURL = scrubDebuggerURL(info.WebSocketDebuggerURL, r.Host)
		writeJSON(w, http.StatusOK, info)

	case r.URL.Path == "/json" || r.URL.Path == "/json/list":
		targets, err := b.upstream.ListTargets(r.Context(), sess.policy.BrowserContextID)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream cdp unavailable"})
			return
		}
		out := make([]CDPTarget, 0, len(targets))
		for _, t := range targets {
			if t.BrowserContextID != sess.policy.BrowserContextID {
				continue
			}
			t.WebSocketDebuggerURL = scrubDebuggerURL(t.WebSocketDebuggerURL, r.Host)
			out = append(out, t)
		}
		writeJSON(w, http.StatusOK, out)

	case r.URL.Path == "/json/new":
		targetURL := extractJSONNewURL(r.URL.RawQuery)
		t, err := b.upstream.CreateTarget(r.Context(), sess.policy.BrowserContextID, targetURL)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
			return
		}
		t.WebSocketDebuggerURL = scrubDebuggerURL(t.WebSocketDebuggerURL, r.Host)
		writeJSON(w, http.StatusOK, t)

	case strings.HasPrefix(r.URL.Path, "/json/activate/"):
		id := strings.TrimPrefix(r.URL.Path, "/json/activate/")
		if err := b.upstream.ActivateTarget(r.Context(), sess.policy.BrowserContextID, id); err != nil {
			writeJSON(w, httpStatusForUpstreamError(err), map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "activated", "id": id})

	case strings.HasPrefix(r.URL.Path, "/json/close/"):
		id := strings.TrimPrefix(r.URL.Path, "/json/close/")
		if err := b.upstream.CloseTarget(r.Context(), sess.policy.BrowserContextID, id); err != nil {
			writeJSON(w, httpStatusForUpstreamError(err), map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "closed", "id": id})

	case r.URL.Path == "/cdp":
		b.handleCDPCommand(w, r, sess)

	default:
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "path denied"})
	}
}

func (b *CDPBroker) handleCDPCommand(w http.ResponseWriter, r *http.Request, sess *sessionRuntime) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxCDPMessageBytes+1))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
		return
	}
	if len(body) > MaxCDPMessageBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "CDP payload exceeds maximum size"})
		return
	}

	if err := sess.evaluator.EvaluateCDPMessage(r.Context(), body); err != nil {
		writeJSON(w, httpStatusForPolicyError(err), map[string]string{"error": err.Error()})
		return
	}

	var cmd CDPCommandRequest
	if err := json.Unmarshal(body, &cmd); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed CDP command"})
		return
	}
	// Reject cross-session top-level browserContextId override as well.
	if cmd.BrowserContextID != "" && cmd.BrowserContextID != sess.policy.BrowserContextID {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-session browserContextId denied"})
		return
	}
	if cmd.TargetID == "" && len(cmd.Params) > 0 {
		var p struct {
			TargetID string `json:"targetId"`
		}
		if json.Unmarshal(cmd.Params, &p) == nil && p.TargetID != "" {
			cmd.TargetID = p.TargetID
		}
	}
	cmd.BrowserContextID = sess.policy.BrowserContextID

	resp, err := b.upstream.ExecuteCDP(r.Context(), sess.policy.BrowserContextID, cmd)
	if err != nil {
		writeJSON(w, httpStatusForUpstreamError(err), map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (b *CDPBroker) authenticateSession(requestedSession string, authIn AuthInput) (*sessionRuntime, int, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	reqSess := strings.TrimSpace(requestedSession)
	if reqSess != "" {
		rt, ok := b.sessions[reqSess]
		if !ok {
			// Unknown session header: check if credentials match any other session -> 403 cross-tenant, else 401.
			for _, other := range b.sessions {
				if other.evaluator.ValidateAuth(authIn) == nil {
					return nil, http.StatusForbidden, fmt.Errorf("%w: cross-session access to %q denied", ErrBrokerForbidden, reqSess)
				}
			}
			return nil, http.StatusUnauthorized, fmt.Errorf("%w: unknown session or invalid credentials", ErrBrokerUnauthorized)
		}
		if err := rt.evaluator.ValidateAuth(authIn); err != nil {
			// If credentials are valid for a DIFFERENT session, return 403 Forbidden (cross-tenant denial).
			for id, other := range b.sessions {
				if id != reqSess && other.evaluator.ValidateAuth(authIn) == nil {
					return nil, http.StatusForbidden, fmt.Errorf("%w: credentials belong to another session", ErrBrokerForbidden)
				}
			}
			return nil, httpStatusForPolicyError(err), err
		}
		return rt, http.StatusOK, nil
	}

	// No explicit X-KubeClaw-Session header: match the single session whose credentials validate.
	var lastErr error
	for _, rt := range b.sessions {
		if err := rt.evaluator.ValidateAuth(authIn); err == nil {
			return rt, http.StatusOK, nil
		} else {
			lastErr = err
		}
	}
	if lastErr == nil {
		lastErr = ErrBrokerUnauthorized
	}
	return nil, httpStatusForPolicyError(lastErr), lastErr
}

func validateLoopbackUpstream(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return auditViolation(fmt.Sprintf("invalid CDP upstream URL %q", raw))
	}
	host := strings.ToLower(u.Hostname())
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return auditViolation(fmt.Sprintf("CDP upstream %q must be loopback-only (127.0.0.1:9222, NT-10)", raw))
	}
	return nil
}

func scrubDebuggerURL(rawURL, brokerHost string) string {
	if rawURL == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	u.Scheme = "wss"
	u.Host = brokerHost
	return u.String()
}

func httpStatusForPolicyError(err error) int {
	switch {
	case errors.Is(err, ErrBrokerUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, ErrBrokerForbidden), errors.Is(err, ErrBrokerPolicyDenied):
		return http.StatusForbidden
	default:
		return http.StatusForbidden
	}
}

func httpStatusForUpstreamError(err error) int {
	if errors.Is(err, ErrBrokerForbidden) || errors.Is(err, ErrBrokerPolicyDenied) {
		return http.StatusForbidden
	}
	return http.StatusBadGateway
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// Cookie represents a browser cookie stored strictly within a single isolated BrowserContext.
type Cookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain"`
	Path   string `json:"path,omitempty"`
}

// FakeCDPUpstream is a thread-safe in-memory CDPUpstream modeling isolated per-session
// BrowserContexts, target lists, and isolated cookie jars for deterministic NT-11 testing.
type FakeCDPUpstream struct {
	mu      sync.RWMutex
	targets map[string]CDPTarget
	cookies map[string][]Cookie // browserContextID -> cookies
	seq     int
}

var _ CDPUpstream = (*FakeCDPUpstream)(nil)

// NewFakeCDPUpstream initializes a FakeCDPUpstream.
func NewFakeCDPUpstream() *FakeCDPUpstream {
	return &FakeCDPUpstream{
		targets: make(map[string]CDPTarget),
		cookies: make(map[string][]Cookie),
	}
}

// Version returns simulated Chromium 159 version info pointing at loopback 127.0.0.1:9222
// (which the broker MUST scrub to :9443 before returning to clients).
func (f *FakeCDPUpstream) Version(ctx context.Context) (CDPVersionInfo, error) {
	return CDPVersionInfo{
		Browser:              "HeadlessChrome/" + PinnedChromiumVersion,
		ProtocolVersion:      "1.3",
		WebSocketDebuggerURL: fmt.Sprintf("ws://%s:%d/devtools/browser/fake-browser-id", RawCDPAddress, RawCDPPort),
	}, nil
}

// ListTargets returns only targets belonging to browserContextID.
func (f *FakeCDPUpstream) ListTargets(ctx context.Context, browserContextID string) ([]CDPTarget, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []CDPTarget
	for _, t := range f.targets {
		if t.BrowserContextID == browserContextID {
			out = append(out, t)
		}
	}
	return out, nil
}

// CreateTarget creates a new target bound strictly to browserContextID.
func (f *FakeCDPUpstream) CreateTarget(ctx context.Context, browserContextID, targetURL string) (CDPTarget, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	id := fmt.Sprintf("target-%s-%d", browserContextID, f.seq)
	t := CDPTarget{
		ID:                   id,
		Type:                 "page",
		URL:                  targetURL,
		BrowserContextID:     browserContextID,
		WebSocketDebuggerURL: fmt.Sprintf("ws://%s:%d/devtools/page/%s", RawCDPAddress, RawCDPPort, id),
	}
	f.targets[id] = t
	return t, nil
}

// ActivateTarget activates targetID only if owned by browserContextID.
func (f *FakeCDPUpstream) ActivateTarget(ctx context.Context, browserContextID, targetID string) error {
	f.mu.RLock()
	defer f.mu.RUnlock()
	t, ok := f.targets[targetID]
	if !ok || t.BrowserContextID != browserContextID {
		return fmt.Errorf("%w: target %q not owned by session", ErrBrokerForbidden, targetID)
	}
	return nil
}

// CloseTarget closes targetID only if owned by browserContextID.
func (f *FakeCDPUpstream) CloseTarget(ctx context.Context, browserContextID, targetID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.targets[targetID]
	if !ok || t.BrowserContextID != browserContextID {
		return fmt.Errorf("%w: target %q not owned by session", ErrBrokerForbidden, targetID)
	}
	delete(f.targets, targetID)
	return nil
}

// ExecuteCDP executes a broker-validated CDP command strictly within browserContextID.
func (f *FakeCDPUpstream) ExecuteCDP(ctx context.Context, browserContextID string, req CDPCommandRequest) (CDPCommandResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if req.TargetID != "" {
		t, ok := f.targets[req.TargetID]
		if !ok || t.BrowserContextID != browserContextID {
			return CDPCommandResponse{}, fmt.Errorf("%w: target %q not owned by session BrowserContext", ErrBrokerForbidden, req.TargetID)
		}
	}

	switch strings.ToLower(req.Method) {
	case "target.createtarget":
		var params struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(req.Params, &params)
		f.seq++
		id := fmt.Sprintf("target-%s-%d", browserContextID, f.seq)
		f.targets[id] = CDPTarget{
			ID:                   id,
			Type:                 "page",
			URL:                  params.URL,
			BrowserContextID:     browserContextID,
			WebSocketDebuggerURL: fmt.Sprintf("ws://%s:%d/devtools/page/%s", RawCDPAddress, RawCDPPort, id),
		}
		res, _ := json.Marshal(map[string]string{"targetId": id, "browserContextId": browserContextID})
		return CDPCommandResponse{ID: req.ID, Result: res}, nil

	case "page.navigate":
		var params struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(req.Params, &params)
		if req.TargetID != "" {
			t := f.targets[req.TargetID]
			t.URL = params.URL
			f.targets[req.TargetID] = t
		}
		res, _ := json.Marshal(map[string]string{"frameId": "frame-1", "url": params.URL})
		return CDPCommandResponse{ID: req.ID, Result: res}, nil

	case "network.setcookie":
		var c Cookie
		if err := json.Unmarshal(req.Params, &c); err != nil {
			return CDPCommandResponse{ID: req.ID, Error: &CDPRPCError{Code: -32602, Message: "invalid cookie params"}}, nil
		}
		f.cookies[browserContextID] = append(f.cookies[browserContextID], c)
		res, _ := json.Marshal(map[string]bool{"success": true})
		return CDPCommandResponse{ID: req.ID, Result: res}, nil

	case "network.getallcookies", "network.getcookies", "storage.getcookies":
		// Strictly scoped to browserContextID — never leaks another session's cookies.
		jar := slices.Clone(f.cookies[browserContextID])
		if jar == nil {
			jar = []Cookie{}
		}
		res, _ := json.Marshal(map[string]any{"cookies": jar})
		return CDPCommandResponse{ID: req.ID, Result: res}, nil

	case "runtime.evaluate":
		res, _ := json.Marshal(map[string]any{"result": map[string]any{"type": "string", "value": "ok"}})
		return CDPCommandResponse{ID: req.ID, Result: res}, nil

	default:
		res, _ := json.Marshal(map[string]any{"ok": true})
		return CDPCommandResponse{ID: req.ID, Result: res}, nil
	}
}
