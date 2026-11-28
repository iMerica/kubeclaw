package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// MaxCDPMessageBytes bounds incoming WebSocket CDP JSON payloads to prevent DoS.
	MaxCDPMessageBytes = 4 << 20 // 4 MiB

	// MaxTargetURLLength bounds target navigation URLs inspected by the CDP broker.
	MaxTargetURLLength = 8192

	// MaxJSONNestingDepth prevents stack exhaustion in strict CDP JSON parsing.
	MaxJSONNestingDepth = 32
)

var (
	// ErrBrokerAuth is returned when a CDP Broker request fails bearer token authentication.
	ErrBrokerAuth = errors.New("cdp broker authentication failed")

	// ErrBrokerForbidden is returned when Host/Origin validation fails.
	ErrBrokerForbidden = errors.New("cdp broker request forbidden")

	// ErrBrokerPolicyDenied is returned when URL scheme, SSRF IP, or CDP method policy denies an action.
	ErrBrokerPolicyDenied = errors.New("cdp broker policy denied")
)

var allowedHTTPSchemes = map[string]struct{}{
	"http":  {},
	"https": {},
}

var blockedCDPSchemes = map[string]struct{}{
	"file":             {},
	"chrome":           {},
	"chrome-extension": {},
	"devtools":         {},
	"view-source":      {},
	"javascript":       {},
	"data":             {},
	"blob":             {},
	"about":            {},
	"ws":               {},
	"wss":              {},
	"ftp":              {},
	"filesystem":       {},
}

// allowedCDPMethods is the strict allowlist of permitted Chrome DevTools Protocol methods (C-08 / NT-11).
// Every method not in this exact-case allowlist is denied fail-closed — blocking
// DOM.setFileInputFiles, Page.handleFileChooser, Page.setInterceptFileChooserDialog,
// Browser.setDownloadBehavior, Page.setDownloadBehavior, Security.setIgnoreCertificateErrors,
// Target.sendMessageToTarget, Fetch.continueRequest, Network.continueInterceptedRequest,
// Network.getAllCookies, Storage.getCookies, Extensions.loadUnpacked, Page.setDocumentContent,
// Page.navigateToHistoryEntry, IO.read, SystemInfo.*, Tracing.*, and Target.attach*/getTargets/*BrowserContext.
var allowedCDPMethods = map[string]struct{}{
	"Page.enable":                          {},
	"Page.disable":                         {},
	"Page.navigate":                        {},
	"Page.reload":                          {},
	"Page.stopLoading":                     {},
	"Page.captureScreenshot":               {},
	"Page.getLayoutMetrics":                {},
	"Page.getFrameTree":                    {},
	"Page.printToPDF":                      {},
	"Page.bringToFront":                    {},
	"Runtime.enable":                       {},
	"Runtime.disable":                      {},
	"Runtime.evaluate":                     {},
	"Runtime.callFunctionOn":               {},
	"Runtime.getProperties":                {},
	"Runtime.releaseObject":                {},
	"DOM.enable":                           {},
	"DOM.disable":                          {},
	"DOM.getDocument":                      {},
	"DOM.querySelector":                    {},
	"DOM.querySelectorAll":                 {},
	"DOM.getOuterHTML":                     {},
	"DOM.getAttributes":                    {},
	"DOM.getBoxModel":                      {},
	"DOM.describeNode":                     {},
	"DOM.focus":                            {},
	"DOM.scrollIntoViewIfNeeded":           {},
	"Input.dispatchMouseEvent":             {},
	"Input.dispatchKeyEvent":               {},
	"Input.insertText":                     {},
	"Input.dispatchTouchEvent":             {},
	"Emulation.setDeviceMetricsOverride":   {},
	"Emulation.clearDeviceMetricsOverride": {},
	"Emulation.setUserAgentOverride":       {},
	"Emulation.setEmulatedMedia":           {},
	"Emulation.setTimezoneOverride":        {},
	"Network.enable":                       {},
	"Network.disable":                      {},
	"Network.setCacheDisabled":             {},
	"Network.setUserAgentOverride":         {},
	"Accessibility.enable":                 {},
	"Accessibility.disable":                {},
	"Accessibility.getFullAXTree":          {},
	"Accessibility.queryAXTree":            {},
	"CSS.enable":                           {},
	"CSS.disable":                          {},
	"CSS.getComputedStyleForNode":          {},
	"Target.createTarget":                  {},
	"Target.closeTarget":                   {},
	"Target.activateTarget":                {},
	// Flat sessions: attach only to owned targets with flatten=true; returned sessionId is owned.
	"Target.attachToTarget":   {},
	"Target.detachFromTarget": {},
	"Browser.getVersion":      {},
}

var allowedTopLevelCDPKeys = map[string]struct{}{
	"id":        {},
	"method":    {},
	"params":    {},
	"sessionId": {},
}

var blockedIPv4Prefixes = mustParsePrefixes(
	"0.0.0.0/8",      // Unspecified ("this network")
	"10.0.0.0/8",     // RFC 1918 private
	"100.64.0.0/10",  // CGNAT (RFC 6598)
	"127.0.0.0/8",    // Loopback
	"169.254.0.0/16", // Link-local & cloud metadata (169.254.169.254)
	"172.16.0.0/12",  // RFC 1918 private
	"192.0.0.0/24",   // IETF protocol assignments
	"192.168.0.0/16", // RFC 1918 private
	"198.18.0.0/15",  // Benchmarking
	"224.0.0.0/4",    // Multicast
	"240.0.0.0/4",    // Reserved / broadcast
)

var blockedIPv6Prefixes = mustParsePrefixes(
	"::/128",          // Unspecified
	"::1/128",         // Loopback
	"::ffff:0:0/96",   // IPv4-mapped IPv6 (also unmapped explicitly)
	"::ffff:0:0:0/96", // IPv4-translated IPv6 (RFC 2765)
	"::/96",           // Deprecated IPv4-compatible IPv6
	"64:ff9b::/96",    // NAT64 well-known prefix
	"64:ff9b:1::/48",  // NAT64 local-use
	"100::/64",        // Discard-only
	"2001::/32",       // Teredo tunneling (RFC 4380)
	"2001:db8::/32",   // Documentation
	"2002::/16",       // 6to4
	"fc00::/7",        // IPv6 ULA
	"fe80::/10",       // Link-local
	"fec0::/10",       // Deprecated site-local
	"ff00::/8",        // Multicast
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// HostResolver resolves hostnames during SSRF evaluation (pluggable for deterministic tests).
//
// Residual risk (documented, not solved here): broker DNS validation is a time-of-check
// control. Chromium resolves the host again at connect time, so a DNS-rebinding name can
// answer with a public IP to the broker and an internal IP to Chromium. HTTP 3xx redirects,
// meta refreshes, and in-page JavaScript navigations/fetches issued after an allowed
// navigation are also never seen by the broker; Runtime.evaluate, Runtime.callFunctionOn and
// Page.reload{scriptToEvaluateOnLoad} make that page JS trivially attacker-controlled. The
// Manager therefore forces every Chromium request (loopback included, via
// --proxy-bypass-list=<-loopback>) through the sbx egress proxy so network policy decides at
// connect time. This narrows the window but is unverified live (W3-P07).
type HostResolver interface {
	LookupIPs(ctx context.Context, host string) ([]netip.Addr, error)
}

// NetHostResolver uses the Go standard library DNS resolver.
type NetHostResolver struct{}

// LookupIPs resolves host to parsed netip.Addr values.
func (NetHostResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// BrokerPolicy configures fail-closed authentication, Host/Origin validation,
// URL scheme/SSRF filtering, session scoping, and CDP method allowlisting for the :9443 CDP Broker.
type BrokerPolicy struct {
	// SessionID identifies the owning OpenClaw session.
	SessionID string

	// BearerToken is a per-session bearer credential checked against the Authorization header.
	// Exactly one of BearerToken or Capability must be set.
	BearerToken string

	// Capability is the per-workload capability carried in the URL path (ADR-015): every
	// request must start with /s/<Capability>/. The broker compares it in constant time and
	// strips it before evaluating the rest of the path. OpenClaw cannot send headers, and the
	// sbx proxy substitutes placeholders only in headers (verified live), so the capability is
	// the broker-side value itself. It must match CapabilityPattern.
	Capability string

	// PublicHostPort is the host:port the sandbox uses to reach the broker; /json/version
	// advertises its webSocketDebuggerUrl on it (the sbx proxy rewrites Host to localhost).
	PublicHostPort string

	// AllowedHosts lists exact permitted HTTP Host header values (e.g., "127.0.0.1:9443").
	// If empty, defaults to loopback port 9443 ("127.0.0.1:9443", "localhost:9443").
	AllowedHosts []string

	// AllowedOrigins lists exact permitted Origin header values (no wildcards allowed).
	AllowedOrigins []string

	// RequireOrigin rejects requests with an empty Origin header.
	RequireOrigin bool

	// AllowedTargetHosts optionally restricts navigation targets to compiled spec.network.allow host rules.
	AllowedTargetHosts []string

	// SessionBrowserContextID scopes this broker strictly to one BrowserContext.
	// When non-empty:
	//   - Target.createTarget MUST specify browserContextId == SessionBrowserContextID.
	//   - /json and /json/list are denied (unless AllowTargetListing is true).
	//   - /json/activate/<id>, /json/close/<id>, /devtools/page/<id>, Target.closeTarget,
	//     and Target.activateTarget require <id> to be owned by this session.
	//   - Top-level sessionId on CDP frames must be in AllowedSessionIDs.
	SessionBrowserContextID string

	// ProvisionBrowserContext makes the broker create a dedicated BrowserContext upstream
	// (Target.createBrowserContext) on the first /devtools/browser/<id> connection and scope
	// every context-sensitive command to it. Until provisioning succeeds, context-scoped
	// commands fail closed. Implies session-scoped mode.
	ProvisionBrowserContext bool

	// AllowedTargetIDs pre-seeds target IDs owned by this session.
	AllowedTargetIDs []string

	// AllowedSessionIDs lists CDP sessionId values permitted for this session.
	AllowedSessionIDs []string

	// AllowTargetListing optionally permits /json and /json/list even when SessionBrowserContextID is set.
	AllowTargetListing bool

	// Resolver resolves non-IP hostnames to detect DNS-rebinding SSRF.
	Resolver HostResolver
}

// HTTPRequestInfo describes an incoming HTTP or WebSocket upgrade request to the CDP Broker.
type HTTPRequestInfo struct {
	Method        string
	Path          string
	RawPath       string
	RawQuery      string
	Host          string
	Origin        string
	Authorization string
	// Capability is the value the client presented in the /s/<capability>/ path prefix
	// (already stripped from Path and RawPath). Empty when absent.
	Capability     string
	Upgrade        string
	UpgradeHeaders []string
	Connection     string
	WebSocketKey   string
}

// NormalizedHTTPRequest holds canonical, validated components safe to forward upstream.
type NormalizedHTTPRequest struct {
	CanonicalPath  string
	CanonicalQuery string
}

// BrokerEvaluator enforces fail-closed CDP Broker security policy in pure testable Go.
type BrokerEvaluator struct {
	policy            BrokerPolicy
	allowedHosts      map[string]struct{}
	allowedOrigins    map[string]struct{}
	allowedSessionIDs map[string]struct{}

	mu                   sync.RWMutex
	ownedTargetIDs       map[string]struct{}
	provisionedContextID string
}

// resetForNewBrowser clears per-browser state when a fresh Chromium process is attached (each
// pipe connection is a new browser): provisioned context, owned targets and owned sessions go
// back to the policy-seeded values.
func (e *BrokerEvaluator) resetForNewBrowser() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.provisionedContextID = ""
	e.ownedTargetIDs = make(map[string]struct{}, len(e.policy.AllowedTargetIDs))
	for _, id := range e.policy.AllowedTargetIDs {
		if isSafeTargetID(id) {
			e.ownedTargetIDs[id] = struct{}{}
		}
	}
	e.allowedSessionIDs = make(map[string]struct{}, len(e.policy.AllowedSessionIDs))
	for _, id := range e.policy.AllowedSessionIDs {
		if isSafeTargetID(id) {
			e.allowedSessionIDs[id] = struct{}{}
		}
	}
}

// sessionScoped reports whether this broker enforces per-session BrowserContext isolation.
func (e *BrokerEvaluator) sessionScoped() bool {
	return e.policy.SessionBrowserContextID != "" || e.policy.ProvisionBrowserContext
}

// SessionContextID returns the BrowserContext this session is scoped to ("" when not yet provisioned).
func (e *BrokerEvaluator) SessionContextID() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.provisionedContextID != "" {
		return e.provisionedContextID
	}
	return e.policy.SessionBrowserContextID
}

// NeedsBrowserContextProvisioning reports whether the broker must create the session context upstream.
func (e *BrokerEvaluator) NeedsBrowserContextProvisioning() bool {
	if !e.policy.ProvisionBrowserContext {
		return false
	}
	return e.SessionContextID() == ""
}

// SetProvisionedBrowserContext records the upstream-created BrowserContext id (set once).
func (e *BrokerEvaluator) SetProvisionedBrowserContext(id string) error {
	if !isSafeTargetID(id) {
		return fmt.Errorf("%w: invalid provisioned browserContextId", ErrBrokerPolicyDenied)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.provisionedContextID != "" && e.provisionedContextID != id {
		return fmt.Errorf("%w: session browser context already provisioned", ErrBrokerPolicyDenied)
	}
	e.provisionedContextID = id
	return nil
}

// requireSessionContext returns the scoped context id or a fail-closed error when unprovisioned.
func (e *BrokerEvaluator) requireSessionContext() (string, error) {
	id := e.SessionContextID()
	if id == "" {
		return "", fmt.Errorf("%w: session browser context is not provisioned yet", ErrBrokerPolicyDenied)
	}
	return id, nil
}

// NewBrokerEvaluator validates policy fail-closed and constructs a BrokerEvaluator.
func NewBrokerEvaluator(policy BrokerPolicy) (*BrokerEvaluator, error) {
	hasBearer := strings.TrimSpace(policy.BearerToken) != ""
	hasCap := policy.Capability != ""
	if hasBearer == hasCap {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"cdp broker requires exactly one of a bearer token or a URL capability (fail-closed auth)",
			"issue a per-workload capability (or bearer token) for the CDP broker",
			backend.ErrPolicyViolation,
		)
	}
	if hasCap && !capabilityRegex.MatchString(policy.Capability) {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"cdp broker capability is malformed (fail-closed auth)",
			"mint the capability with NewBrokerCapability",
			backend.ErrPolicyViolation,
		)
	}

	hosts := policy.AllowedHosts
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1:9443", "localhost:9443"}
	}
	hostSet := make(map[string]struct{}, len(hosts))
	for _, h := range hosts {
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm == "" || strings.Contains(norm, "*") {
			return nil, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid allowed host %q in CDP broker policy", h),
				"use explicit host:port entries without wildcards",
				intent.ErrValidation,
			)
		}
		hostSet[norm] = struct{}{}
	}

	originSet := make(map[string]struct{}, len(policy.AllowedOrigins))
	for _, o := range policy.AllowedOrigins {
		norm := strings.ToLower(strings.TrimSpace(o))
		if norm == "" || strings.Contains(norm, "*") {
			return nil, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("wildcard or empty allowed origin %q is forbidden in CDP broker policy", o),
				"specify exact http(s)://host[:port] origins",
				intent.ErrValidation,
			)
		}
		u, err := url.Parse(norm)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid allowed origin %q in CDP broker policy", o),
				"use http:// or https:// origins with an explicit host",
				intent.ErrValidation,
			)
		}
		originSet[strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host)] = struct{}{}
	}

	ownedTargets := make(map[string]struct{}, len(policy.AllowedTargetIDs))
	for _, id := range policy.AllowedTargetIDs {
		if isSafeTargetID(id) {
			ownedTargets[id] = struct{}{}
		}
	}

	allowedSessions := make(map[string]struct{}, len(policy.AllowedSessionIDs))
	for _, sid := range policy.AllowedSessionIDs {
		if isSafeTargetID(sid) {
			allowedSessions[sid] = struct{}{}
		}
	}

	return &BrokerEvaluator{
		policy:            policy,
		allowedHosts:      hostSet,
		allowedOrigins:    originSet,
		allowedSessionIDs: allowedSessions,
		ownedTargetIDs:    ownedTargets,
	}, nil
}

// RegisterOwnedSession records a flat CDP sessionId returned by an owned Target.attachToTarget.
func (e *BrokerEvaluator) RegisterOwnedSession(id string) {
	if !isSafeTargetID(id) {
		return
	}
	e.mu.Lock()
	e.allowedSessionIDs[id] = struct{}{}
	e.mu.Unlock()
}

// IsOwnedSession reports whether sessionId belongs to this session.
func (e *BrokerEvaluator) IsOwnedSession(id string) bool {
	e.mu.RLock()
	_, ok := e.allowedSessionIDs[id]
	e.mu.RUnlock()
	return ok
}

// RegisterOwnedTarget records a target ID created by this session (e.g. via /json/new).
func (e *BrokerEvaluator) RegisterOwnedTarget(id string) {
	if !isSafeTargetID(id) {
		return
	}
	e.mu.Lock()
	e.ownedTargetIDs[id] = struct{}{}
	e.mu.Unlock()
}

// IsOwnedTarget reports whether targetID belongs to this session.
func (e *BrokerEvaluator) IsOwnedTarget(id string) bool {
	e.mu.RLock()
	_, ok := e.ownedTargetIDs[id]
	e.mu.RUnlock()
	return ok
}

// EvaluateHTTPRequest validates bearer auth, Host/Origin headers, HTTP route allowlist,
// and `/json/new` target URL. Non-WebSocket requests to `/devtools/*` are rejected fail-closed.
func (e *BrokerEvaluator) EvaluateHTTPRequest(ctx context.Context, req HTTPRequestInfo) error {
	_, err := e.EvaluateAndNormalizeHTTPRequest(ctx, req)
	return err
}

// EvaluateAndNormalizeHTTPRequest validates a plain HTTP CDP request and returns
// canonical path and query strings safe to forward upstream.
func (e *BrokerEvaluator) EvaluateAndNormalizeHTTPRequest(ctx context.Context, req HTTPRequestInfo) (NormalizedHTTPRequest, error) {
	if err := e.authenticate(req); err != nil {
		return NormalizedHTTPRequest{}, err
	}
	if err := e.ValidateHostHeader(req.Host); err != nil {
		return NormalizedHTTPRequest{}, err
	}
	if err := e.ValidateOriginHeader(req.Origin); err != nil {
		return NormalizedHTTPRequest{}, err
	}
	if err := validateRawPathClean(req.Path, req.RawPath); err != nil {
		return NormalizedHTTPRequest{}, err
	}
	// Reject any Upgrade header on the non-WebSocket HTTP path so ReverseProxy can never tunnel.
	if hasAnyUpgradeHeader(req) {
		return NormalizedHTTPRequest{}, fmt.Errorf("%w: Upgrade header forbidden on HTTP CDP endpoint", ErrBrokerForbidden)
	}

	method := req.Method
	path := req.Path
	if req.RawQuery != "" && path != "/json/new" {
		return NormalizedHTTPRequest{}, fmt.Errorf("%w: query strings are only accepted on /json/new", ErrBrokerPolicyDenied)
	}
	switch {
	case path == "/json/version" || path == "/json/protocol":
		if method != "GET" {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: method %s not allowed on %s", ErrBrokerPolicyDenied, method, path)
		}
		return NormalizedHTTPRequest{CanonicalPath: path}, nil

	case path == "/json" || path == "/json/list":
		if method != "GET" {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: method %s not allowed on %s", ErrBrokerPolicyDenied, method, path)
		}
		if e.sessionScoped() && !e.policy.AllowTargetListing {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: %s is denied in session-scoped mode (prevents cross-session target enumeration)", ErrBrokerPolicyDenied, path)
		}
		return NormalizedHTTPRequest{CanonicalPath: path}, nil

	case path == "/json/new":
		// PUT only: GET is CSRF-able and Chromium itself rejects it on current releases.
		if method != "PUT" {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: method %s not allowed on /json/new (PUT only)", ErrBrokerPolicyDenied, method)
		}
		targetURL, err := extractAndValidateJSONNewURL(ctx, e, req.RawQuery)
		if err != nil {
			return NormalizedHTTPRequest{}, err
		}
		// /json/new always opens the target in Chromium's shared default BrowserContext, so it
		// would escape session isolation. Session-scoped clients must use Target.createTarget.
		if e.sessionScoped() {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: /json/new is denied in session-scoped mode (use Target.createTarget)", ErrBrokerPolicyDenied)
		}
		return NormalizedHTTPRequest{CanonicalPath: "/json/new", CanonicalQuery: percentEncodeAll(targetURL)}, nil

	case strings.HasPrefix(path, "/json/activate/"):
		if method != "GET" {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: method %s not allowed on %s", ErrBrokerPolicyDenied, method, path)
		}
		idPart := strings.TrimPrefix(path, "/json/activate/")
		if !isSafeTargetID(idPart) {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: invalid target id %q", ErrBrokerPolicyDenied, idPart)
		}
		if e.sessionScoped() && !e.IsOwnedTarget(idPart) {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: target %q is not owned by session %q", ErrBrokerPolicyDenied, idPart, e.policy.SessionID)
		}
		return NormalizedHTTPRequest{CanonicalPath: "/json/activate/" + idPart}, nil

	case strings.HasPrefix(path, "/json/close/"):
		if method != "GET" {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: method %s not allowed on %s", ErrBrokerPolicyDenied, method, path)
		}
		idPart := strings.TrimPrefix(path, "/json/close/")
		if !isSafeTargetID(idPart) {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: invalid target id %q", ErrBrokerPolicyDenied, idPart)
		}
		if e.sessionScoped() && !e.IsOwnedTarget(idPart) {
			return NormalizedHTTPRequest{}, fmt.Errorf("%w: target %q is not owned by session %q", ErrBrokerPolicyDenied, idPart, e.policy.SessionID)
		}
		return NormalizedHTTPRequest{CanonicalPath: "/json/close/" + idPart}, nil

	default:
		// Includes /devtools/* over plain HTTP: rejected fail-closed!
		return NormalizedHTTPRequest{}, fmt.Errorf("%w: unsupported CDP HTTP path %q", ErrBrokerPolicyDenied, path)
	}
}

// EvaluateWebSocketUpgrade validates bearer auth, Host/Origin headers, WebSocket upgrade
// headers, RFC 6455 Sec-WebSocket-Key, and safe `/devtools/{browser|page}/<safeTargetID>` path.
func (e *BrokerEvaluator) EvaluateWebSocketUpgrade(ctx context.Context, req HTTPRequestInfo) error {
	_, err := e.EvaluateAndNormalizeWebSocketUpgrade(ctx, req)
	return err
}

// EvaluateAndNormalizeWebSocketUpgrade validates a WebSocket upgrade request and returns
// the canonical safe `/devtools/{browser|page}/<id>` path (never containing CRLF, query, or traversal).
func (e *BrokerEvaluator) EvaluateAndNormalizeWebSocketUpgrade(_ context.Context, req HTTPRequestInfo) (string, error) {
	if err := e.authenticate(req); err != nil {
		return "", err
	}
	if err := e.ValidateHostHeader(req.Host); err != nil {
		return "", err
	}
	if err := e.ValidateOriginHeader(req.Origin); err != nil {
		return "", err
	}
	if err := validateRawPathClean(req.Path, req.RawPath); err != nil {
		return "", err
	}
	if req.RawQuery != "" {
		return "", fmt.Errorf("%w: query strings are forbidden on /devtools WebSocket upgrades", ErrBrokerPolicyDenied)
	}
	if req.Method != "GET" {
		return "", fmt.Errorf("%w: WebSocket upgrade requires GET", ErrBrokerPolicyDenied)
	}
	if !hasUpgradeToken(collectUpgradeHeaders(req), "websocket") {
		return "", fmt.Errorf("%w: missing Upgrade: websocket header", ErrBrokerForbidden)
	}
	if !containsHeaderToken(req.Connection, "upgrade") {
		return "", fmt.Errorf("%w: missing Connection: Upgrade header", ErrBrokerForbidden)
	}
	if err := validateWebSocketKey(req.WebSocketKey); err != nil {
		return "", err
	}

	var prefix, idPart string
	switch {
	case strings.HasPrefix(req.Path, "/devtools/browser/"):
		prefix = "/devtools/browser/"
		idPart = strings.TrimPrefix(req.Path, prefix)
	case strings.HasPrefix(req.Path, "/devtools/page/"):
		prefix = "/devtools/page/"
		idPart = strings.TrimPrefix(req.Path, prefix)
		if e.sessionScoped() && !e.IsOwnedTarget(idPart) {
			return "", fmt.Errorf("%w: page target %q is not owned by session %q", ErrBrokerPolicyDenied, idPart, e.policy.SessionID)
		}
	default:
		return "", fmt.Errorf("%w: WebSocket upgrade only permitted on /devtools/browser/<id> or /devtools/page/<id>", ErrBrokerPolicyDenied)
	}

	if !isSafeTargetID(idPart) {
		return "", fmt.Errorf("%w: invalid devtools target id %q", ErrBrokerPolicyDenied, idPart)
	}
	return prefix + idPart, nil
}

// authenticate applies the configured auth mode: URL capability when Capability is set,
// otherwise the bearer header.
func (e *BrokerEvaluator) authenticate(req HTTPRequestInfo) error {
	if e.policy.Capability != "" {
		return e.ValidateCapability(req.Capability)
	}
	return e.ValidateAuthHeader(req.Authorization)
}

// ValidateCapability compares the presented path capability with the configured one in
// constant time. The presented value is never echoed.
func (e *BrokerEvaluator) ValidateCapability(presented string) error {
	if e.policy.Capability == "" {
		return fmt.Errorf("%w: broker capability not configured", ErrBrokerAuth)
	}
	if presented == "" {
		return fmt.Errorf("%w: missing capability", ErrBrokerAuth)
	}
	want := sha256.Sum256([]byte(e.policy.Capability))
	got := sha256.Sum256([]byte(presented))
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return fmt.Errorf("%w: invalid capability", ErrBrokerAuth)
	}
	return nil
}

// ValidateAuthHeader enforces constant-time bearer token authentication.
func (e *BrokerEvaluator) ValidateAuthHeader(authHeader string) error {
	if strings.TrimSpace(e.policy.BearerToken) == "" {
		return fmt.Errorf("%w: broker token not configured", ErrBrokerAuth)
	}
	parts := strings.SplitN(strings.TrimSpace(authHeader), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return fmt.Errorf("%w: missing or malformed Bearer token", ErrBrokerAuth)
	}
	presented := strings.TrimSpace(parts[1])
	if presented == "" {
		return fmt.Errorf("%w: empty Bearer token", ErrBrokerAuth)
	}
	if subtle.ConstantTimeCompare([]byte(presented), []byte(e.policy.BearerToken)) != 1 {
		return fmt.Errorf("%w: invalid session token", ErrBrokerAuth)
	}
	return nil
}

// Header-derived errors never echo the header value: the sbx proxy substitutes the real broker
// token for its placeholder in every header bound for the broker host, so echoing would let the
// sandbox read the token back.

// ValidateHostHeader enforces strict Host header allowlisting to block DNS rebinding and Pod-IP Host bypasses (W0-P08 / NT-11).
func (e *BrokerEvaluator) ValidateHostHeader(host string) error {
	norm := strings.ToLower(strings.TrimSpace(host))
	if norm == "" {
		return fmt.Errorf("%w: missing Host header", ErrBrokerForbidden)
	}
	if _, ok := e.allowedHosts[norm]; !ok {
		return fmt.Errorf("%w: Host header is not in allowlist", ErrBrokerForbidden)
	}
	return nil
}

// ValidateOriginHeader rejects unauthorized or wildcard Origin headers on HTTP/WebSocket upgrades.
func (e *BrokerEvaluator) ValidateOriginHeader(origin string) error {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		if e.policy.RequireOrigin {
			return fmt.Errorf("%w: Origin header is required", ErrBrokerForbidden)
		}
		return nil
	}
	if strings.Contains(trimmed, "*") {
		return fmt.Errorf("%w: wildcard Origin is forbidden", ErrBrokerForbidden)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid Origin header", ErrBrokerForbidden)
	}
	if len(e.allowedOrigins) == 0 {
		return fmt.Errorf("%w: Origin rejected because no allowed origins are configured", ErrBrokerForbidden)
	}
	normalized := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if _, ok := e.allowedOrigins[normalized]; !ok {
		return fmt.Errorf("%w: Origin is not in allowlist", ErrBrokerForbidden)
	}
	return nil
}

// EvaluateURL enforces scheme allowlisting (`http`/`https` only), SSRF IP/CIDR blocklisting
// (loopback, metadata, RFC 1918, CGNAT, link-local, ULA, IPv4-mapped/translated IPv6, Teredo,
// NAT64, non-canonical numeric IP literals, internal hostnames, and DNS-resolved IP checks),
// and optional target host allowlisting.
func (e *BrokerEvaluator) EvaluateURL(ctx context.Context, rawURL string) error {
	trimmed := rawURL
	if trimmed == "" {
		return fmt.Errorf("%w: target URL must not be empty", ErrBrokerPolicyDenied)
	}
	if len(trimmed) > MaxTargetURLLength {
		return fmt.Errorf("%w: target URL exceeds %d byte limit", ErrBrokerPolicyDenied, MaxTargetURLLength)
	}
	// No trimming: Chromium's URL parser strips or tolerates whitespace, control bytes and
	// backslashes differently from net/url, so any of them is a parser differential.
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' {
			return fmt.Errorf("%w: target URL contains whitespace, control, backslash or non-ASCII bytes", ErrBrokerPolicyDenied)
		}
	}
	if err := checkRawAuthority(trimmed); err != nil {
		return err
	}

	if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
		rawScheme := strings.ToLower(trimmed[:colon])
		if _, blocked := blockedCDPSchemes[rawScheme]; blocked {
			return fmt.Errorf("%w: scheme %q is blocked", ErrBrokerPolicyDenied, rawScheme)
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: malformed URL: %v", ErrBrokerPolicyDenied, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if _, ok := allowedHTTPSchemes[scheme]; !ok {
		return fmt.Errorf("%w: scheme %q is not allowed (only http and https are permitted)", ErrBrokerPolicyDenied, scheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: embedded userinfo in target URL is forbidden", ErrBrokerPolicyDenied)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("%w: target URL must include a host", ErrBrokerPolicyDenied)
	}
	if strings.ContainsRune(host, '%') {
		return fmt.Errorf("%w: IPv6 zone IDs in target host %q are forbidden", ErrBrokerPolicyDenied, host)
	}

	if err := checkHostSSRF(host); err != nil {
		return err
	}

	if len(e.policy.AllowedTargetHosts) > 0 && !matchesAllowedHostList(host, e.policy.AllowedTargetHosts) {
		return fmt.Errorf("%w: target host %q is not permitted by network policy", ErrBrokerPolicyDenied, host)
	}

	if e.policy.Resolver != nil {
		if _, parseErr := netip.ParseAddr(host); parseErr != nil {
			addrs, err := e.policy.Resolver.LookupIPs(ctx, host)
			if err != nil {
				return fmt.Errorf("%w: DNS lookup failed for %q: %v", ErrBrokerPolicyDenied, host, err)
			}
			if len(addrs) == 0 {
				return fmt.Errorf("%w: DNS lookup returned no addresses for %q", ErrBrokerPolicyDenied, host)
			}
			for _, addr := range addrs {
				if err := checkAddrSSRF(addr, host); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

// EvaluateCDPMessage strictly validates a single JSON-RPC CDP request payload.
func (e *BrokerEvaluator) EvaluateCDPMessage(ctx context.Context, payload []byte) error {
	_, err := e.EvaluateAndCanonicalizeCDPMessage(ctx, payload)
	return err
}

// EvaluateAndCanonicalizeCDPMessage performs strict token-level JSON parsing (rejecting
// duplicate keys case-insensitively and unknown top-level keys), enforces the strict CDP
// method allowlist, URL/SSRF validation, and session BrowserContext scoping, and returns
// canonical re-marshaled JSON bytes safe to forward upstream (eliminating parser differentials).
func (e *BrokerEvaluator) EvaluateAndCanonicalizeCDPMessage(ctx context.Context, payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, fmt.Errorf("%w: empty CDP message", ErrBrokerPolicyDenied)
	}
	if len(payload) > MaxCDPMessageBytes {
		return nil, fmt.Errorf("%w: CDP message exceeds %d bytes", ErrBrokerPolicyDenied, MaxCDPMessageBytes)
	}

	obj, err := parseStrictJSONObject(payload)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBrokerPolicyDenied, err)
	}

	// Enforce exact-case top-level key allowlist (rejects "METHOD", "PARAMS", unknown keys).
	for k := range obj {
		if _, ok := allowedTopLevelCDPKeys[k]; !ok {
			return nil, fmt.Errorf("%w: unexpected top-level CDP key %q", ErrBrokerPolicyDenied, k)
		}
	}

	idNum, ok := obj["id"].(json.Number)
	if !ok {
		return nil, fmt.Errorf("%w: CDP message requires integer id", ErrBrokerPolicyDenied)
	}
	if _, err := strconv.ParseInt(string(idNum), 10, 64); err != nil {
		return nil, fmt.Errorf("%w: CDP message id must be an integer", ErrBrokerPolicyDenied)
	}

	method, ok := obj["method"].(string)
	if !ok || strings.TrimSpace(method) == "" {
		return nil, fmt.Errorf("%w: CDP message missing string method", ErrBrokerPolicyDenied)
	}
	if _, allowed := allowedCDPMethods[method]; !allowed {
		return nil, fmt.Errorf("%w: CDP method %q is not in broker allowlist", ErrBrokerPolicyDenied, method)
	}

	var params map[string]any
	if rawParams, hasParams := obj["params"]; hasParams && rawParams != nil {
		pMap, ok := rawParams.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: CDP params must be a JSON object", ErrBrokerPolicyDenied)
		}
		params = pMap
	}
	if allowedKeys, inspected := inspectedMethodParamKeys[method]; inspected {
		for k := range params {
			if _, ok := allowedKeys[k]; !ok {
				return nil, fmt.Errorf("%w: unexpected %s param %q", ErrBrokerPolicyDenied, method, k)
			}
		}
	}

	// Enforce sessionId scoping when session isolation is active.
	if rawSID, hasSID := obj["sessionId"]; hasSID {
		sid, ok := rawSID.(string)
		if !ok || !isSafeTargetID(sid) {
			return nil, fmt.Errorf("%w: invalid CDP sessionId", ErrBrokerPolicyDenied)
		}
		if e.sessionScoped() {
			if !e.IsOwnedSession(sid) {
				return nil, fmt.Errorf("%w: cross-session CDP sessionId %q denied", ErrBrokerPolicyDenied, sid)
			}
		}
	}

	// Enforce BrowserContext scoping on all commands that name a context.
	if e.sessionScoped() && params != nil {
		if bcRaw, exists := params["browserContextId"]; exists {
			sessionCtx, err := e.requireSessionContext()
			if err != nil {
				return nil, err
			}
			bc, ok := bcRaw.(string)
			if !ok || bc != sessionCtx {
				return nil, fmt.Errorf("%w: cross-session browserContextId denied", ErrBrokerPolicyDenied)
			}
		}
	}

	switch method {
	case "Target.createTarget":
		if params == nil {
			return nil, fmt.Errorf("%w: Target.createTarget requires params object", ErrBrokerPolicyDenied)
		}
		rawURL, _ := params["url"].(string)
		if strings.TrimSpace(rawURL) == "" {
			return nil, fmt.Errorf("%w: Target.createTarget requires an explicit http(s) url", ErrBrokerPolicyDenied)
		}
		if err := e.EvaluateURL(ctx, rawURL); err != nil {
			return nil, fmt.Errorf("%w (Target.createTarget): %v", ErrBrokerPolicyDenied, err)
		}
		if e.sessionScoped() {
			// Inject the session context when omitted (clients cannot know it); a foreign
			// value was already rejected above. Never fall back to the shared default context.
			sessionCtx, err := e.requireSessionContext()
			if err != nil {
				return nil, err
			}
			params["browserContextId"] = sessionCtx
		}

	case "Target.attachToTarget":
		if params == nil {
			return nil, fmt.Errorf("%w: Target.attachToTarget requires params", ErrBrokerPolicyDenied)
		}
		if flat, ok := params["flatten"].(bool); !ok || !flat {
			return nil, fmt.Errorf("%w: Target.attachToTarget requires flatten=true", ErrBrokerPolicyDenied)
		}
		targetID, _ := params["targetId"].(string)
		if !isSafeTargetID(targetID) || !e.IsOwnedTarget(targetID) {
			return nil, fmt.Errorf("%w: Target.attachToTarget targetId is not owned by session %q", ErrBrokerPolicyDenied, e.policy.SessionID)
		}

	case "Target.detachFromTarget":
		sid, _ := params["sessionId"].(string)
		if !isSafeTargetID(sid) || !e.IsOwnedSession(sid) {
			return nil, fmt.Errorf("%w: Target.detachFromTarget sessionId is not owned", ErrBrokerPolicyDenied)
		}

	case "Target.closeTarget", "Target.activateTarget":
		if params == nil {
			return nil, fmt.Errorf("%w: %s requires params object", ErrBrokerPolicyDenied, method)
		}
		targetID, _ := params["targetId"].(string)
		if !isSafeTargetID(targetID) {
			return nil, fmt.Errorf("%w: %s requires valid targetId", ErrBrokerPolicyDenied, method)
		}
		if e.sessionScoped() && !e.IsOwnedTarget(targetID) {
			return nil, fmt.Errorf("%w: %s targetId %q not owned by session %q", ErrBrokerPolicyDenied, method, targetID, e.policy.SessionID)
		}

	case "Page.navigate":
		if params == nil {
			return nil, fmt.Errorf("%w: Page.navigate requires params object", ErrBrokerPolicyDenied)
		}
		rawURL, _ := params["url"].(string)
		if strings.TrimSpace(rawURL) == "" {
			return nil, fmt.Errorf("%w: Page.navigate requires an explicit http(s) url", ErrBrokerPolicyDenied)
		}
		if err := e.EvaluateURL(ctx, rawURL); err != nil {
			return nil, fmt.Errorf("%w (Page.navigate): %v", ErrBrokerPolicyDenied, err)
		}
	}

	// Re-marshal canonical JSON so upstream Chromium parses the exact structure we validated.
	canonical, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to canonicalize CDP JSON: %v", ErrBrokerPolicyDenied, err)
	}
	return canonical, nil
}

// parseStrictJSONObject parses a JSON object token-by-token, rejecting duplicate keys
// (both exact and case-insensitive) at every nesting level and rejecting trailing data.
func parseStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeStrictJSONValue(dec, 0)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("CDP payload must be a JSON object")
	}
	// Reject trailing tokens after top-level object.
	if tok, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON token %v", tok)
	}
	return obj, nil
}

func decodeStrictJSONValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxJSONNestingDepth {
		return nil, errors.New("JSON nesting depth exceeds limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("malformed JSON: %v", err)
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		out := make(map[string]any)
		seenLower := make(map[string]string)
		for dec.More() {
			keyTok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("malformed JSON object key: %v", err)
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("JSON object key must be a string")
			}
			lowerKey := strings.ToLower(key)
			if prev, dup := seenLower[lowerKey]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q (conflicts with %q)", key, prev)
			}
			seenLower[lowerKey] = key
			val, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			out[key] = val
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim('}') {
			return nil, errors.New("unterminated JSON object")
		}
		return out, nil

	case '[':
		out := make([]any, 0)
		for dec.More() {
			item, err := decodeStrictJSONValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, item)
		}
		endTok, err := dec.Token()
		if err != nil || endTok != json.Delim(']') {
			return nil, errors.New("unterminated JSON array")
		}
		return out, nil

	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func extractAndValidateJSONNewURL(ctx context.Context, e *BrokerEvaluator, rawQuery string) (string, error) {
	trimmed := rawQuery
	if trimmed == "" {
		return "", fmt.Errorf("%w: /json/new requires an explicit http(s) target URL", ErrBrokerPolicyDenied)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", fmt.Errorf("%w: /json/new query contains control characters", ErrBrokerPolicyDenied)
		}
	}
	// Chromium opens the ENTIRE raw query string of /json/new?<url> as the navigation URL.
	// Never prefer a `url=` sub-parameter (which enables `?http://169.254.169.254/?a=1&url=https://example.com` bypasses).
	// Chromium unescapes the query exactly once without '+' to space translation, so mirror
	// that with PathUnescape and validate the decoded string. The caller forwards a fully
	// re-encoded copy of this exact string, never the client's raw query.
	decoded, err := url.PathUnescape(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: malformed percent-encoding in /json/new query", ErrBrokerPolicyDenied)
	}
	if err := e.EvaluateURL(ctx, decoded); err != nil {
		return "", err
	}
	return decoded, nil
}

func validateRawPathClean(path, rawPath string) error {
	for _, p := range []string{path, rawPath} {
		if p == "" {
			continue
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if c <= 0x20 || c == 0x7f {
				return fmt.Errorf("%w: request path contains forbidden whitespace or control characters", ErrBrokerForbidden)
			}
		}
		if strings.Contains(p, "..") || strings.Contains(p, "\\") {
			return fmt.Errorf("%w: path traversal detected", ErrBrokerForbidden)
		}
	}
	if rawPath != "" && strings.Contains(rawPath, "%") {
		return fmt.Errorf("%w: percent-encoded path segments are forbidden on CDP broker endpoints", ErrBrokerForbidden)
	}
	return nil
}

func validateWebSocketKey(key string) error {
	if key == "" || strings.TrimSpace(key) != key || strings.ContainsAny(key, "\r\n\x00 \t") {
		return fmt.Errorf("%w: invalid Sec-WebSocket-Key header", ErrBrokerForbidden)
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil || len(raw) != 16 {
		return fmt.Errorf("%w: Sec-WebSocket-Key must be 16-byte base64", ErrBrokerForbidden)
	}
	return nil
}

func collectUpgradeHeaders(req HTTPRequestInfo) []string {
	if len(req.UpgradeHeaders) > 0 {
		return req.UpgradeHeaders
	}
	if req.Upgrade != "" {
		return []string{req.Upgrade}
	}
	return nil
}

func hasAnyUpgradeHeader(req HTTPRequestInfo) bool {
	for _, h := range collectUpgradeHeaders(req) {
		if strings.TrimSpace(h) != "" {
			return true
		}
	}
	return false
}

func hasUpgradeToken(headers []string, token string) bool {
	for _, h := range headers {
		if containsHeaderToken(h, token) {
			return true
		}
	}
	return false
}

func checkHostSSRF(host string) error {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "" {
		return fmt.Errorf("%w: empty target host", ErrBrokerPolicyDenied)
	}

	if lower == "localhost" ||
		strings.HasSuffix(lower, ".localhost") ||
		strings.HasSuffix(lower, ".local") ||
		strings.HasSuffix(lower, ".internal") ||
		strings.HasSuffix(lower, ".localdomain") ||
		lower == "kubernetes" ||
		strings.HasPrefix(lower, "kubernetes.") ||
		strings.HasSuffix(lower, ".svc") ||
		strings.HasSuffix(lower, ".svc.cluster.local") {
		return fmt.Errorf("%w: internal hostname %q is blocked (SSRF protection)", ErrBrokerPolicyDenied, host)
	}

	if err := checkHostSyntax(lower); err != nil {
		return err
	}
	if isNonCanonicalNumericHost(lower) {
		return fmt.Errorf("%w: non-canonical numeric host %q is blocked (SSRF protection)", ErrBrokerPolicyDenied, host)
	}

	if addr, err := netip.ParseAddr(lower); err == nil {
		return checkAddrSSRF(addr, host)
	}

	return nil
}

func checkAddrSSRF(addr netip.Addr, label string) error {
	if !addr.IsValid() {
		return fmt.Errorf("%w: invalid IP address for %q", ErrBrokerPolicyDenied, label)
	}
	if addr.Zone() != "" {
		return fmt.Errorf("%w: IPv6 zone address %q is blocked", ErrBrokerPolicyDenied, addr.String())
	}

	unmapped := addr.Unmap()
	if unmapped.Is4() {
		for _, p := range blockedIPv4Prefixes {
			if p.Contains(unmapped) {
				return fmt.Errorf("%w: IP %s (%s) falls in blocked SSRF range %s", ErrBrokerPolicyDenied, unmapped, label, p)
			}
		}
		return nil
	}

	for _, p := range blockedIPv6Prefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: IPv6 %s (%s) falls in blocked SSRF range %s", ErrBrokerPolicyDenied, addr, label, p)
		}
	}
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsPrivate() || addr.IsUnspecified() {
		return fmt.Errorf("%w: IPv6 %s (%s) is non-public (SSRF protection)", ErrBrokerPolicyDenied, addr, label)
	}
	return nil
}

// isNonCanonicalNumericHost rejects decimal integers (2130706433), hex (0x7f000001),
// leading-zero octets including non-octal digits (0177.0.0.1, 127.0.0.08, 08.0.0.1),
// and shortened dotted forms (127.1, 10.1).
func isNonCanonicalNumericHost(lower string) bool {
	if strings.HasPrefix(lower, "0x") {
		if _, err := strconv.ParseUint(lower[2:], 16, 64); err == nil {
			return true
		}
	}
	if _, err := strconv.ParseUint(lower, 10, 64); err == nil {
		return true
	}
	parts := strings.Split(lower, ".")
	if len(parts) >= 2 && len(parts) <= 4 {
		allNumericParts := true
		hasLeadingZeroOrHex := false
		for _, p := range parts {
			if p == "" {
				allNumericParts = false
				break
			}
			if strings.HasPrefix(p, "0x") {
				if _, err := strconv.ParseUint(p[2:], 16, 64); err == nil {
					hasLeadingZeroOrHex = true
					continue
				}
				allNumericParts = false
				break
			}
			if _, err := strconv.ParseUint(p, 10, 64); err != nil {
				allNumericParts = false
				break
			}
			if len(p) > 1 && p[0] == '0' {
				hasLeadingZeroOrHex = true
			}
		}
		if allNumericParts && (len(parts) < 4 || hasLeadingZeroOrHex) {
			return true
		}
	}
	return false
}

func matchesAllowedHostList(host string, rules []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, r := range rules {
		rule := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r), "."))
		if rule == "" {
			continue
		}
		if strings.HasPrefix(rule, "*.") {
			suffix := rule[1:]
			if strings.HasSuffix(h, suffix) {
				prefix := strings.TrimSuffix(h, suffix)
				if prefix != "" && !strings.ContainsRune(prefix, '.') {
					return true
				}
			}
			continue
		}
		if h == rule {
			return true
		}
	}
	return false
}

func isSafeTargetID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		isSafe := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_'
		if !isSafe {
			return false
		}
	}
	return true
}

func containsHeaderToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// inspectedMethodParamKeys is the exact-case params allowlist for every method whose params
// the broker inspects. Unknown keys are rejected so no unvalidated field reaches Chromium.
var inspectedMethodParamKeys = map[string]map[string]struct{}{
	"Page.navigate": keySet("url", "referrer", "transitionType", "frameId", "referrerPolicy"),
	"Target.createTarget": keySet("url", "left", "top", "width", "height", "windowState",
		"browserContextId", "enableBeginFrameControl", "newWindow", "background", "forTab", "hidden"),
	"Target.closeTarget":      keySet("targetId"),
	"Target.activateTarget":   keySet("targetId"),
	"Target.attachToTarget":   keySet("targetId", "flatten"),
	"Target.detachFromTarget": keySet("sessionId"),
	"Browser.getVersion":      keySet(),
}

func keySet(keys ...string) map[string]struct{} {
	out := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		out[k] = struct{}{}
	}
	return out
}

// checkRawAuthority rejects percent-encoding and userinfo in the raw authority so Chromium's
// host canonicalization (which decodes %XX) cannot diverge from net/url.
func checkRawAuthority(raw string) error {
	idx := strings.Index(raw, "://")
	if idx < 0 {
		return nil // scheme checks reject non-hierarchical URLs
	}
	rest := raw[idx+3:]
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	if strings.ContainsAny(rest, "%@") {
		return fmt.Errorf("%w: percent-encoding or userinfo in target URL authority is forbidden", ErrBrokerPolicyDenied)
	}
	return nil
}

// percentEncodeAll encodes every byte outside the RFC 3986 unreserved set so that Chromium's
// single unescape of the /json/new query yields exactly the validated URL string.
func percentEncodeAll(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) * 3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}

// checkHostSyntax enforces RFC 1123 label syntax and WHATWG IPv4 semantics: when the last label
// is numeric (decimal or 0x-hex), Chromium parses the whole host as IPv4 and rejects it on
// overflow, so anything that is not a canonical dotted quad is refused here
// (e.g. 99999999999999999999999, 1.2.3.99999999999).
func checkHostSyntax(lower string) error {
	if strings.HasPrefix(lower, "[") || strings.Contains(lower, ":") {
		return nil // IPv6 literal, validated by netip
	}
	if len(lower) > 253 {
		return fmt.Errorf("%w: target host exceeds 253 bytes", ErrBrokerPolicyDenied)
	}
	labels := strings.Split(lower, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("%w: invalid target host label in %q", ErrBrokerPolicyDenied, lower)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return fmt.Errorf("%w: invalid character in target host %q", ErrBrokerPolicyDenied, lower)
			}
		}
	}
	last := labels[len(labels)-1]
	if isNumericLabel(last) {
		addr, err := netip.ParseAddr(lower)
		if err != nil || !addr.Is4() || addr.String() != lower {
			return fmt.Errorf("%w: numeric target host %q is not a canonical IPv4 address", ErrBrokerPolicyDenied, lower)
		}
	}
	return nil
}

func isNumericLabel(l string) bool {
	if strings.HasPrefix(l, "0x") {
		l = l[2:]
		if l == "" {
			return true
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(l); i++ {
		if l[i] < '0' || l[i] > '9' {
			return false
		}
	}
	return l != ""
}
