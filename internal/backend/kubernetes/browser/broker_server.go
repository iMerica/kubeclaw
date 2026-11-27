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

// CDPCommandRequest is the canonical, broker-validated CDP command forwarded upstream. It is only
// ever produced by BrokerEvaluator.CanonicalizeCDPCommand: Params holds canonical re-marshaled JSON
// (never the client's raw bytes) and TargetID is the broker routing key for a session-owned target.
type CDPCommandRequest struct {
	ID       int64           `json:"id"`
	Method   string          `json:"method"`
	Params   json.RawMessage `json:"params,omitempty"`
	TargetID string          `json:"-"`
}

// WireJSON returns the exact JSON-RPC frame an upstream adapter sends to Chromium for this command.
func (r CDPCommandRequest) WireJSON() ([]byte, error) {
	return marshalCanonicalJSON(r)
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
// Bearer authentication, Host/Origin checks, URL scheme + SSRF filtering, the CDP method
// allowlist, isolated BrowserContext/user-data-dir scoping, and :9222 URL scrubbing.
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
	usedSPIFFE := make(map[string]string, len(cfg.Sessions))
	usedTokens := make(map[string]string, len(cfg.Sessions))
	for _, sp := range cfg.Sessions {
		if err := validateSessionID(sp.SessionID); err != nil {
			return nil, err
		}
		if _, dup := b.sessions[sp.SessionID]; dup {
			return nil, auditViolation(fmt.Sprintf("duplicate broker session %q", sp.SessionID))
		}
		if strings.TrimSpace(sp.BrowserContextID) == "" {
			return nil, auditViolation(fmt.Sprintf("session %q missing isolated BrowserContextID", sp.SessionID))
		}
		if owner, dup := usedContexts[sp.BrowserContextID]; dup {
			return nil, auditViolation(fmt.Sprintf("duplicate BrowserContextID %q shared between sessions %q and %q", sp.BrowserContextID, owner, sp.SessionID))
		}
		usedContexts[sp.BrowserContextID] = sp.SessionID

		// Credentials must identify exactly one session; otherwise session selection without an
		// X-KubeClaw-Session header would depend on map iteration order.
		if id := strings.TrimSpace(sp.Auth.AllowedSPIFFEID); id != "" {
			if owner, dup := usedSPIFFE[id]; dup {
				return nil, auditViolation(fmt.Sprintf("SPIFFE ID shared between sessions %q and %q", owner, sp.SessionID))
			}
			usedSPIFFE[id] = sp.SessionID
		}
		if tok := sp.Auth.BearerToken; strings.TrimSpace(tok) != "" {
			if owner, dup := usedTokens[tok]; dup {
				return nil, auditViolation(fmt.Sprintf("bearer token shared between sessions %q and %q", owner, sp.SessionID))
			}
			usedTokens[tok] = sp.SessionID
		}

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

// Generic client-facing upstream error messages. Raw upstream errors are never returned because they
// may reveal the loopback 127.0.0.1:9222 endpoint or other internal details.
const (
	msgUpstreamUnavailable = "upstream cdp unavailable"
	msgTargetNotOwned      = "target not owned by session"
)

// ServeHTTP enforces fail-closed authentication, Host/Origin validation, policy filtering,
// session-scoped BrowserContext routing, and raw :9222 scrubbing.
func (b *CDPBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" && r.Method == http.MethodGet && r.URL.RawQuery == "" {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
		return
	}

	info, sessionHeader, err := RequestInfoFromHTTP(r)
	if err != nil {
		writeJSON(w, httpStatusForPolicyError(err), map[string]string{"error": err.Error()})
		return
	}

	sess, statusCode, err := b.authenticateSession(sessionHeader, info.Auth)
	if err != nil {
		writeJSON(w, statusCode, map[string]string{"error": err.Error()})
		return
	}

	d, err := sess.evaluator.evaluateHTTP(r.Context(), info)
	if err != nil {
		writeJSON(w, httpStatusForPolicyError(err), map[string]string{"error": err.Error()})
		return
	}
	bc := sess.policy.BrowserContextID

	switch d.route {
	case routeVersion:
		ver, err := b.upstream.Version(r.Context())
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msgUpstreamUnavailable})
			return
		}
		// Never leak 127.0.0.1:9222 to callers.
		ver.WebSocketDebuggerURL = scrubDebuggerURL(ver.WebSocketDebuggerURL, r.Host)
		writeJSON(w, http.StatusOK, ver)

	case routeList:
		targets, err := b.upstream.ListTargets(r.Context(), bc)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msgUpstreamUnavailable})
			return
		}
		out := make([]CDPTarget, 0, len(targets))
		for _, t := range targets {
			if t.BrowserContextID != bc || !isSafeTargetID(t.ID) {
				continue
			}
			t.WebSocketDebuggerURL = scrubDebuggerURL(t.WebSocketDebuggerURL, r.Host)
			out = append(out, t)
		}
		writeJSON(w, http.StatusOK, out)

	case routeNew:
		// d.targetURL is the canonical URL validated by policy; the raw query is never forwarded.
		t, err := b.upstream.CreateTarget(r.Context(), bc, d.targetURL)
		if err != nil {
			writeUpstreamError(w, err)
			return
		}
		if t.BrowserContextID != bc || !isSafeTargetID(t.ID) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msgUpstreamUnavailable})
			return
		}
		t.WebSocketDebuggerURL = scrubDebuggerURL(t.WebSocketDebuggerURL, r.Host)
		writeJSON(w, http.StatusOK, t)

	case routeActivate, routeClose:
		if !b.ownsTarget(r.Context(), bc, d.targetID) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": msgTargetNotOwned})
			return
		}
		op, status := b.upstream.ActivateTarget, "activated"
		if d.route == routeClose {
			op, status = b.upstream.CloseTarget, "closed"
		}
		if err := op(r.Context(), bc, d.targetID); err != nil {
			writeUpstreamError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": status, "id": d.targetID})

	case routeCDP:
		b.handleCDPCommand(w, r, sess)

	case routeDevtoolsPage, routeDevtoolsBrowser:
		if d.route == routeDevtoolsPage && !b.ownsTarget(r.Context(), bc, d.targetID) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": msgTargetNotOwned})
			return
		}
		b.handleWebSocket(w, r, sess, d)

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

	// Only the canonical command is forwarded; the raw body is discarded after this point.
	cmd, err := sess.evaluator.CanonicalizeCDPCommand(r.Context(), body)
	if err != nil {
		writeJSON(w, httpStatusForPolicyError(err), map[string]string{"error": err.Error()})
		return
	}
	if cmd.TargetID != "" && !b.ownsTarget(r.Context(), sess.policy.BrowserContextID, cmd.TargetID) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": msgTargetNotOwned})
		return
	}

	resp, err := b.upstream.ExecuteCDP(r.Context(), sess.policy.BrowserContextID, cmd)
	if err != nil {
		writeUpstreamError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ownsTarget verifies at the broker (independently of the upstream) that targetID belongs to the
// session's BrowserContext.
func (b *CDPBroker) ownsTarget(ctx context.Context, browserContextID, targetID string) bool {
	if targetID == "" || browserContextID == "" {
		return false
	}
	targets, err := b.upstream.ListTargets(ctx, browserContextID)
	if err != nil {
		return false
	}
	for _, t := range targets {
		if t.ID == targetID && t.BrowserContextID == browserContextID {
			return true
		}
	}
	return false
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

	// No explicit X-KubeClaw-Session header: credentials are unique per session (enforced by
	// NewCDPBroker), so at most one session can match.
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
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "ws" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	parts, err := validateBrokerPath(u.Path, u.EscapedPath())
	if err != nil || len(parts) != 3 || parts[0] != "devtools" ||
		(parts[1] != "browser" && parts[1] != "page") || !isSafeTargetID(parts[2]) {
		return ""
	}
	return (&url.URL{Scheme: "wss", Host: brokerHost, Path: u.Path}).String()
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

// writeUpstreamError maps upstream failures to a status code with a generic message only.
func writeUpstreamError(w http.ResponseWriter, err error) {
	status := httpStatusForUpstreamError(err)
	msg := msgUpstreamUnavailable
	if status == http.StatusForbidden {
		msg = msgTargetNotOwned
	}
	writeJSON(w, status, map[string]string{"error": msg})
}

// FakeCDPUpstream is a thread-safe in-memory CDPUpstream modeling Chromium semantics for
// deterministic NT-11 testing. It is deliberately faithful where the broker's safety depends on it:
//   - params are decoded with the same strict, exact-case decoder (no case-insensitive struct decoding);
//   - context-scoped commands (Target.createTarget, Storage.*) use params.browserContextId and fall
//     back to Chromium's shared DEFAULT context ("") when it is omitted;
//   - target-scoped commands act on the routed target's own BrowserContext.
type FakeCDPUpstream struct {
	mu      sync.RWMutex
	targets map[string]CDPTarget
	cookies map[string][]Cookie // browserContextID ("" = default context) -> cookies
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

// SeedCookie stores a cookie directly in browserContextID ("" = Chromium default context).
func (f *FakeCDPUpstream) SeedCookie(browserContextID string, c Cookie) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cookies[browserContextID] = append(f.cookies[browserContextID], c)
}

// TargetsInContext returns the targets currently bound to browserContextID ("" = default context).
func (f *FakeCDPUpstream) TargetsInContext(browserContextID string) []CDPTarget {
	f.mu.RLock()
	defer f.mu.RUnlock()
	var out []CDPTarget
	for _, t := range f.targets {
		if t.BrowserContextID == browserContextID {
			out = append(out, t)
		}
	}
	return out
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
	return f.TargetsInContext(browserContextID), nil
}

func (f *FakeCDPUpstream) newTargetLocked(browserContextID, targetURL string) CDPTarget {
	f.seq++
	id := fmt.Sprintf("target-%d", f.seq)
	t := CDPTarget{
		ID:                   id,
		Type:                 "page",
		URL:                  targetURL,
		BrowserContextID:     browserContextID,
		WebSocketDebuggerURL: fmt.Sprintf("ws://%s:%d/devtools/page/%s", RawCDPAddress, RawCDPPort, id),
	}
	f.targets[id] = t
	return t
}

// CreateTarget creates a new target bound strictly to browserContextID.
func (f *FakeCDPUpstream) CreateTarget(ctx context.Context, browserContextID, targetURL string) (CDPTarget, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.newTargetLocked(browserContextID, targetURL), nil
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

func decodeFakeCookie(v any) (Cookie, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return Cookie{}, false
	}
	c := Cookie{}
	c.Name, _ = m["name"].(string)
	c.Value, _ = m["value"].(string)
	c.Domain, _ = m["domain"].(string)
	c.Path, _ = m["path"].(string)
	return c, c.Name != ""
}

// ExecuteCDP executes a CDP command. Target routing (req.TargetID) is verified against
// browserContextID, modelling the upstream adapter's attach step.
func (f *FakeCDPUpstream) ExecuteCDP(ctx context.Context, browserContextID string, req CDPCommandRequest) (CDPCommandResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	params := map[string]any{}
	if len(req.Params) > 0 {
		p, err := decodeStrictJSONObject(req.Params)
		if err != nil {
			return CDPCommandResponse{ID: req.ID, Error: &CDPRPCError{Code: -32700, Message: "invalid params JSON"}}, nil
		}
		params = p
	}

	var routed CDPTarget
	if req.TargetID != "" {
		t, ok := f.targets[req.TargetID]
		if !ok || t.BrowserContextID != browserContextID {
			return CDPCommandResponse{}, fmt.Errorf("%w: target %q not owned by session BrowserContext", ErrBrokerForbidden, req.TargetID)
		}
		routed = t
	}
	ok := func(v any) (CDPCommandResponse, error) {
		res, _ := json.Marshal(v)
		return CDPCommandResponse{ID: req.ID, Result: res}, nil
	}
	needTarget := func() (CDPCommandResponse, error) {
		return CDPCommandResponse{ID: req.ID, Error: &CDPRPCError{Code: -32000, Message: "command requires a page target"}}, nil
	}
	// Chromium semantics: an omitted browserContextId means the shared default context.
	paramContext, _ := params["browserContextId"].(string)

	switch req.Method {
	case "Target.createTarget":
		u, _ := params["url"].(string)
		t := f.newTargetLocked(paramContext, u)
		return ok(map[string]string{"targetId": t.ID})

	case "Target.closeTarget":
		id, _ := params["targetId"].(string)
		delete(f.targets, id)
		return ok(map[string]bool{"success": true})

	case "Page.navigate":
		if req.TargetID == "" {
			return needTarget()
		}
		u, _ := params["url"].(string)
		routed.URL = u
		f.targets[routed.ID] = routed
		return ok(map[string]string{"frameId": "frame-" + routed.ID})

	case "Network.setCookie":
		if req.TargetID == "" {
			return needTarget()
		}
		c, valid := decodeFakeCookie(params)
		if !valid {
			return CDPCommandResponse{ID: req.ID, Error: &CDPRPCError{Code: -32602, Message: "invalid cookie params"}}, nil
		}
		f.cookies[routed.BrowserContextID] = append(f.cookies[routed.BrowserContextID], c)
		return ok(map[string]bool{"success": true})

	case "Network.getCookies":
		if req.TargetID == "" {
			return needTarget()
		}
		return ok(map[string]any{"cookies": cookieJar(f.cookies[routed.BrowserContextID])})

	case "Storage.setCookies":
		arr, _ := params["cookies"].([]any)
		for _, v := range arr {
			if c, valid := decodeFakeCookie(v); valid {
				f.cookies[paramContext] = append(f.cookies[paramContext], c)
			}
		}
		return ok(map[string]any{})

	case "Storage.getCookies":
		return ok(map[string]any{"cookies": cookieJar(f.cookies[paramContext])})

	case "Storage.clearCookies":
		delete(f.cookies, paramContext)
		return ok(map[string]any{})

	case "Runtime.evaluate":
		return ok(map[string]any{"result": map[string]any{"type": "string", "value": "ok"}})

	default:
		return ok(map[string]any{})
	}
}

func cookieJar(in []Cookie) []Cookie {
	out := slices.Clone(in)
	if out == nil {
		out = []Cookie{}
	}
	return out
}
