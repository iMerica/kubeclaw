package browser

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// MaxCDPMessageBytes bounds incoming CDP JSON-RPC payloads to prevent DoS.
	MaxCDPMessageBytes = 4 << 20 // 4 MiB

	// MaxTargetURLLength bounds navigation target URLs inspected by the CDP broker.
	MaxTargetURLLength = 8192
)

var (
	// ErrBrokerUnauthorized indicates missing, malformed, expired, or invalid credentials (HTTP 401).
	ErrBrokerUnauthorized = errors.New("cdp broker unauthorized")

	// ErrBrokerForbidden indicates cross-session/tenant mismatch or Host/Origin rejection (HTTP 403).
	ErrBrokerForbidden = errors.New("cdp broker forbidden")

	// ErrBrokerPolicyDenied indicates a blocked URL scheme, SSRF target, or denied CDP method (HTTP 403).
	ErrBrokerPolicyDenied = errors.New("cdp broker policy denied")

	spiffeTrustDomainLabelRegex = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	spiffePathSegmentRegex      = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
)

var allowedHTTPSchemes = map[string]struct{}{
	"http":  {},
	"https": {},
}

var blockedURLSchemes = map[string]struct{}{
	"file":             {},
	"chrome":           {},
	"chrome-extension": {},
	"chrome-untrusted": {},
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
	"gopher":           {},
}

var deniedCDPMethods = map[string]string{
	"dom.setfileinputfiles":                 "DOM.setFileInputFiles is blocked (prevents sandbox/host file exfiltration)",
	"browser.setdownloadbehavior":           "Browser.setDownloadBehavior is blocked (prevents arbitrary filesystem writes)",
	"page.setdownloadbehavior":              "Page.setDownloadBehavior is blocked (prevents arbitrary filesystem writes)",
	"security.setignorecertificateerrors":   "Security.setIgnoreCertificateErrors is blocked (TLS verification cannot be disabled)",
	"security.setoverridecertificateerrors": "Security.setOverrideCertificateErrors is blocked (TLS verification cannot be disabled)",
	"browser.close":                         "Browser.close is blocked (sessions cannot terminate the shared browser daemon)",
	"browser.crash":                         "Browser.crash is blocked (DoS protection)",
	"browser.crashgpuprocess":               "Browser.crashGpuProcess is blocked (DoS protection)",
	"target.createbrowsercontext":           "Target.createBrowserContext is blocked (BrowserContexts are broker-managed per session)",
	"target.getbrowsercontexts":             "Target.getBrowserContexts is blocked (prevents cross-session enumeration)",
	"target.disposebrowsercontext":          "Target.disposeBrowserContext is blocked (BrowserContext lifecycle is broker-managed)",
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
	"::/128",         // Unspecified
	"::1/128",        // Loopback
	"::ffff:0:0/96",  // IPv4-mapped IPv6 (also unmapped explicitly)
	"::/96",          // Deprecated IPv4-compatible IPv6
	"64:ff9b::/96",   // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use
	"100::/64",       // Discard-only
	"2002::/16",      // 6to4
	"fc00::/7",       // IPv6 ULA
	"fe80::/10",      // Link-local
	"ff00::/8",       // Multicast
)

func mustParsePrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// HostResolver resolves hostnames to IP addresses during SSRF checks (injectable for deterministic tests).
type HostResolver interface {
	LookupIPs(ctx context.Context, host string) ([]netip.Addr, error)
}

// NetHostResolver uses Go's standard DNS resolver.
type NetHostResolver struct{}

// LookupIPs resolves host via net.DefaultResolver.
func (NetHostResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// SessionAuth configures per-session authentication credentials for the :9443 CDP Broker.
// At least one of AllowedSPIFFEID or BearerToken MUST be configured (fail-closed).
type SessionAuth struct {
	// AllowedSPIFFEID authorizes mTLS client certificates carrying this exact URI SAN.
	AllowedSPIFFEID string

	// BearerToken authorizes short-lived per-session HTTP Bearer tokens (constant-time compare).
	BearerToken string

	// TokenExpiresAt optionally bounds BearerToken validity (zero means caller manages short TTL externally).
	TokenExpiresAt time.Time
}

// BrokerPolicy configures fail-closed authentication, Host/Origin validation, URL scheme/SSRF
// filtering, CDP method denylisting, and BrowserContext isolation for a single session.
type BrokerPolicy struct {
	SessionID               string
	BrowserContextID        string
	UserDataDir             string
	Auth                    SessionAuth
	AllowedHosts            []string
	AllowedOrigins          []string
	RequireOrigin           bool
	AllowedTargetHosts      []string
	BlockedTargetHosts      []string
	Resolver                HostResolver
	Now                     func() time.Time
}

// AuthInput carries presented credentials from an incoming HTTP/TLS request.
type AuthInput struct {
	Authorization    string
	PeerCertificates []*x509.Certificate
	PeerSPIFFEID     string // Optional pre-extracted SPIFFE ID for unit tests.
}

// HTTPRequestInfo describes an incoming HTTP or WebSocket upgrade request to the CDP Broker.
type HTTPRequestInfo struct {
	Method     string
	Path       string
	RawQuery   string
	Host       string
	Origin     string
	Auth       AuthInput
	Upgrade    string
	Connection string
}

// BrokerEvaluator enforces fail-closed :9443 CDP Broker policy in pure testable Go.
type BrokerEvaluator struct {
	policy         BrokerPolicy
	allowedHosts   map[string]struct{}
	allowedOrigins map[string]struct{}
	blockedHosts   map[string]struct{}
	now            func() time.Time
}

// NewBrokerEvaluator validates policy fail-closed and constructs a BrokerEvaluator.
func NewBrokerEvaluator(policy BrokerPolicy) (*BrokerEvaluator, error) {
	hasSPIFFE := strings.TrimSpace(policy.Auth.AllowedSPIFFEID) != ""
	hasBearer := strings.TrimSpace(policy.Auth.BearerToken) != ""
	if !hasSPIFFE && !hasBearer {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"cdp broker requires per-session SPIFFE mTLS identity or short-lived bearer token (fail-closed auth)",
			"configure Auth.AllowedSPIFFEID or Auth.BearerToken",
			backend.ErrPolicyViolation,
		)
	}
	if hasSPIFFE {
		if err := validateSPIFFEID(policy.Auth.AllowedSPIFFEID); err != nil {
			return nil, err
		}
	}

	if len(policy.AllowedHosts) == 0 {
		return nil, backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			"cdp broker requires explicit AllowedHosts (never allow arbitrary Host headers)",
			"configure exact broker host:9443 allowlist",
			intent.ErrValidation,
		)
	}
	hostSet := make(map[string]struct{}, len(policy.AllowedHosts))
	for _, h := range policy.AllowedHosts {
		norm := strings.ToLower(strings.TrimSpace(h))
		if norm == "" || strings.Contains(norm, "*") {
			return nil, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid AllowedHost %q in CDP broker policy", h),
				"use explicit host:port entries without wildcards",
				intent.ErrValidation,
			)
		}
		if strings.HasSuffix(norm, fmt.Sprintf(":%d", RawCDPPort)) {
			return nil, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("raw CDP port %d must not be listed in broker AllowedHosts (%q)", RawCDPPort, h),
				"bind broker exclusively to port 9443",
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
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("wildcard or empty AllowedOrigin %q is forbidden in CDP broker policy", o),
				"specify exact http(s)://host[:port] origins",
				intent.ErrValidation,
			)
		}
		u, err := url.Parse(norm)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return nil, backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid AllowedOrigin %q in CDP broker policy", o),
				"use exact http:// or https:// origins without userinfo",
				intent.ErrValidation,
			)
		}
		originSet[strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host)] = struct{}{}
	}

	blockedHostSet := make(map[string]struct{}, len(policy.BlockedTargetHosts))
	for _, bh := range policy.BlockedTargetHosts {
		if norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(bh), ".")); norm != "" {
			blockedHostSet[norm] = struct{}{}
		}
	}

	nowFn := policy.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &BrokerEvaluator{
		policy:         policy,
		allowedHosts:   hostSet,
		allowedOrigins: originSet,
		blockedHosts:   blockedHostSet,
		now:            nowFn,
	}, nil
}

// ValidateAuth validates per-session SPIFFE mTLS identity or constant-time short-lived Bearer token.
// Returns ErrBrokerUnauthorized (401) for missing/malformed/expired/invalid credentials and
// ErrBrokerForbidden (403) when a valid SPIFFE identity belongs to a different session/tenant.
func (e *BrokerEvaluator) ValidateAuth(in AuthInput) error {
	// 1. Check SPIFFE mTLS identity if presented.
	presentedSPIFFE, spiffePresent := extractSPIFFEID(in)
	if spiffePresent {
		if strings.TrimSpace(e.policy.Auth.AllowedSPIFFEID) == "" {
			return fmt.Errorf("%w: mTLS SPIFFE auth not enabled for session", ErrBrokerForbidden)
		}
		if err := validateSPIFFEID(presentedSPIFFE); err != nil {
			return fmt.Errorf("%w: invalid peer SPIFFE ID", ErrBrokerUnauthorized)
		}
		if subtle.ConstantTimeCompare([]byte(presentedSPIFFE), []byte(e.policy.Auth.AllowedSPIFFEID)) != 1 {
			return fmt.Errorf("%w: peer SPIFFE ID %q does not match owning session", ErrBrokerForbidden, presentedSPIFFE)
		}
		return nil
	}

	// 2. Check Bearer token if presented.
	rawAuth := strings.TrimSpace(in.Authorization)
	if rawAuth == "" {
		return fmt.Errorf("%w: missing per-session mTLS identity or Bearer token", ErrBrokerUnauthorized)
	}
	if strings.TrimSpace(e.policy.Auth.BearerToken) == "" {
		return fmt.Errorf("%w: bearer auth not enabled for session (mTLS SPIFFE required)", ErrBrokerUnauthorized)
	}
	parts := strings.SplitN(rawAuth, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return fmt.Errorf("%w: malformed Authorization header", ErrBrokerUnauthorized)
	}
	presented := strings.TrimSpace(parts[1])
	if presented == "" {
		return fmt.Errorf("%w: empty Bearer token", ErrBrokerUnauthorized)
	}
	if !e.policy.Auth.TokenExpiresAt.IsZero() && !e.now().Before(e.policy.Auth.TokenExpiresAt) {
		return fmt.Errorf("%w: session bearer token expired", ErrBrokerUnauthorized)
	}
	if subtle.ConstantTimeCompare([]byte(presented), []byte(e.policy.Auth.BearerToken)) != 1 {
		return fmt.Errorf("%w: invalid session bearer token", ErrBrokerUnauthorized)
	}
	return nil
}

// ValidateHostHeader enforces strict Host header allowlisting (blocks DNS rebinding & Pod-IP bypass).
func (e *BrokerEvaluator) ValidateHostHeader(host string) error {
	norm := strings.ToLower(strings.TrimSpace(host))
	if norm == "" {
		return fmt.Errorf("%w: missing Host header", ErrBrokerForbidden)
	}
	if _, ok := e.allowedHosts[norm]; !ok {
		return fmt.Errorf("%w: Host header %q is not in broker allowlist", ErrBrokerForbidden, host)
	}
	return nil
}

// ValidateOriginHeader rejects unauthorized or wildcard Origin headers.
func (e *BrokerEvaluator) ValidateOriginHeader(origin string) error {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		if e.policy.RequireOrigin {
			return fmt.Errorf("%w: Origin header is required", ErrBrokerForbidden)
		}
		return nil
	}
	if strings.Contains(trimmed, "*") {
		return fmt.Errorf("%w: wildcard Origin %q is forbidden", ErrBrokerForbidden, origin)
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return fmt.Errorf("%w: invalid Origin %q", ErrBrokerForbidden, origin)
	}
	if len(e.allowedOrigins) == 0 {
		return fmt.Errorf("%w: Origin %q rejected because no allowed origins are configured", ErrBrokerForbidden, origin)
	}
	normalized := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	if _, ok := e.allowedOrigins[normalized]; !ok {
		return fmt.Errorf("%w: Origin %q is not in allowlist", ErrBrokerForbidden, origin)
	}
	return nil
}

// EvaluateHTTPRequest validates auth, Host, Origin, HTTP endpoint allowlist, and `/json/new` target URL.
func (e *BrokerEvaluator) EvaluateHTTPRequest(ctx context.Context, req HTTPRequestInfo) error {
	if err := e.ValidateAuth(req.Auth); err != nil {
		return err
	}
	if err := e.ValidateHostHeader(req.Host); err != nil {
		return err
	}
	if err := e.ValidateOriginHeader(req.Origin); err != nil {
		return err
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	path := strings.TrimSpace(req.Path)
	switch {
	case path == "/json" || path == "/json/list" || path == "/json/version" || path == "/json/protocol":
		if method != "GET" {
			return fmt.Errorf("%w: method %s not allowed on %s", ErrBrokerPolicyDenied, method, path)
		}
		return nil
	case path == "/json/new":
		if method != "PUT" && method != "POST" && method != "GET" {
			return fmt.Errorf("%w: method %s not allowed on /json/new", ErrBrokerPolicyDenied, method)
		}
		targetURL := extractJSONNewURL(req.RawQuery)
		if targetURL == "" {
			return fmt.Errorf("%w: /json/new requires an explicit http(s) target URL", ErrBrokerPolicyDenied)
		}
		return e.EvaluateURL(ctx, targetURL)
	case strings.HasPrefix(path, "/json/activate/") || strings.HasPrefix(path, "/json/close/"):
		if method != "GET" {
			return fmt.Errorf("%w: method %s not allowed on %s", ErrBrokerPolicyDenied, method, path)
		}
		idPart := strings.TrimPrefix(strings.TrimPrefix(path, "/json/activate/"), "/json/close/")
		if !isSafeTargetID(idPart) {
			return fmt.Errorf("%w: invalid target id %q", ErrBrokerPolicyDenied, idPart)
		}
		return nil
	case path == "/cdp":
		if method != "POST" {
			return fmt.Errorf("%w: /cdp requires POST", ErrBrokerPolicyDenied)
		}
		return nil
	case strings.HasPrefix(path, "/devtools/browser/") || strings.HasPrefix(path, "/devtools/page/"):
		if method != "GET" {
			return fmt.Errorf("%w: WebSocket upgrade requires GET", ErrBrokerPolicyDenied)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported CDP HTTP path %q", ErrBrokerPolicyDenied, path)
	}
}

// EvaluateWebSocketUpgrade validates auth, Host/Origin, upgrade headers, and `/devtools/` path.
func (e *BrokerEvaluator) EvaluateWebSocketUpgrade(ctx context.Context, req HTTPRequestInfo) error {
	if err := e.EvaluateHTTPRequest(ctx, req); err != nil {
		return err
	}
	if !strings.HasPrefix(req.Path, "/devtools/browser/") && !strings.HasPrefix(req.Path, "/devtools/page/") {
		return fmt.Errorf("%w: WebSocket upgrade only permitted on /devtools/browser/ or /devtools/page/", ErrBrokerPolicyDenied)
	}
	if !strings.EqualFold(strings.TrimSpace(req.Upgrade), "websocket") {
		return fmt.Errorf("%w: missing Upgrade: websocket header", ErrBrokerForbidden)
	}
	if !containsHeaderToken(req.Connection, "upgrade") {
		return fmt.Errorf("%w: missing Connection: Upgrade header", ErrBrokerForbidden)
	}
	return nil
}

// EvaluateURL enforces http/https scheme allowlisting, exhaustive SSRF blocklisting
// (loopback, 169.254.0.0/16, RFC1918, CGNAT, link-local, IPv6 ULA/link-local, IPv4-mapped IPv6,
// decimal/hex/octal/shorthand IP forms, internal cluster/metadata hostnames, DNS names resolving
// to internal IPs via injected HostResolver), and optional target host allowlisting.
func (e *BrokerEvaluator) EvaluateURL(ctx context.Context, rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return fmt.Errorf("%w: target URL must not be empty", ErrBrokerPolicyDenied)
	}
	if len(trimmed) > MaxTargetURLLength {
		return fmt.Errorf("%w: target URL exceeds %d byte limit", ErrBrokerPolicyDenied, MaxTargetURLLength)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return fmt.Errorf("%w: target URL contains control characters", ErrBrokerPolicyDenied)
		}
	}

	// Pre-check opaque schemes before url.Parse (e.g., view-source:https://..., javascript:..., file://...).
	if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
		rawScheme := strings.ToLower(trimmed[:colon])
		if _, blocked := blockedURLSchemes[rawScheme]; blocked {
			return fmt.Errorf("%w: URL scheme %q is blocked", ErrBrokerPolicyDenied, rawScheme)
		}
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: malformed URL: %v", ErrBrokerPolicyDenied, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if _, ok := allowedHTTPSchemes[scheme]; !ok {
		return fmt.Errorf("%w: URL scheme %q is not allowed (only http and https are permitted)", ErrBrokerPolicyDenied, scheme)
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

	normHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if _, blocked := e.blockedHosts[normHost]; blocked {
		return fmt.Errorf("%w: target host %q is explicitly denied", ErrBrokerPolicyDenied, host)
	}

	if len(e.policy.AllowedTargetHosts) > 0 && !matchesAllowedHostList(normHost, e.policy.AllowedTargetHosts) {
		return fmt.Errorf("%w: target host %q is not permitted by network policy", ErrBrokerPolicyDenied, host)
	}

	// Resolve DNS names via injected HostResolver to defeat DNS-rebinding SSRF.
	if e.policy.Resolver != nil {
		if _, parseErr := netip.ParseAddr(normHost); parseErr != nil {
			addrs, err := e.policy.Resolver.LookupIPs(ctx, normHost)
			if err != nil {
				return fmt.Errorf("%w: DNS lookup failed for %q (fail-closed): %v", ErrBrokerPolicyDenied, host, err)
			}
			if len(addrs) == 0 {
				return fmt.Errorf("%w: DNS lookup returned zero addresses for %q (fail-closed)", ErrBrokerPolicyDenied, host)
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

// EvaluateCDPMessage evaluates a single JSON-RPC CDP request against the method denylist,
// Target.createTarget / Page.navigate URL policy, and strict per-session BrowserContext isolation.
func (e *BrokerEvaluator) EvaluateCDPMessage(ctx context.Context, payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("%w: empty CDP message", ErrBrokerPolicyDenied)
	}
	if len(payload) > MaxCDPMessageBytes {
		return fmt.Errorf("%w: CDP message exceeds %d bytes", ErrBrokerPolicyDenied, MaxCDPMessageBytes)
	}

	var msg struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(payload, &msg); err != nil {
		return fmt.Errorf("%w: malformed CDP JSON: %v", ErrBrokerPolicyDenied, err)
	}
	method := strings.TrimSpace(msg.Method)
	if method == "" {
		return fmt.Errorf("%w: CDP message missing method", ErrBrokerPolicyDenied)
	}

	lowerMethod := strings.ToLower(method)
	if reason, denied := deniedCDPMethods[lowerMethod]; denied {
		return fmt.Errorf("%w: %s", ErrBrokerPolicyDenied, reason)
	}

	var params map[string]any
	if len(msg.Params) > 0 && strings.TrimSpace(string(msg.Params)) != "null" {
		if err := json.Unmarshal(msg.Params, &params); err != nil {
			return fmt.Errorf("%w: CDP params must be a JSON object: %v", ErrBrokerPolicyDenied, err)
		}
	}

	// Cross-session BrowserContext isolation check.
	if e.policy.BrowserContextID != "" && params != nil {
		if bcRaw, exists := params["browserContextId"]; exists {
			bc, _ := bcRaw.(string)
			if bc != e.policy.BrowserContextID {
				return fmt.Errorf("%w: cross-session browserContextId %q denied", ErrBrokerPolicyDenied, bc)
			}
		}
	}

	switch lowerMethod {
	case "target.createtarget":
		rawURL, _ := params["url"].(string)
		if strings.TrimSpace(rawURL) == "" {
			return fmt.Errorf("%w: Target.createTarget requires an explicit http(s) url", ErrBrokerPolicyDenied)
		}
		if err := e.EvaluateURL(ctx, rawURL); err != nil {
			return fmt.Errorf("%w (Target.createTarget): %v", ErrBrokerPolicyDenied, err)
		}
	case "page.navigate":
		rawURL, _ := params["url"].(string)
		if strings.TrimSpace(rawURL) == "" {
			return fmt.Errorf("%w: Page.navigate requires an explicit http(s) url", ErrBrokerPolicyDenied)
		}
		if err := e.EvaluateURL(ctx, rawURL); err != nil {
			return fmt.Errorf("%w (Page.navigate): %v", ErrBrokerPolicyDenied, err)
		}
	}

	return nil
}

func extractSPIFFEID(in AuthInput) (string, bool) {
	if id := strings.TrimSpace(in.PeerSPIFFEID); id != "" {
		return id, true
	}
	if len(in.PeerCertificates) == 0 || in.PeerCertificates[0] == nil {
		return "", false
	}
	for _, u := range in.PeerCertificates[0].URIs {
		if u != nil && strings.EqualFold(u.Scheme, "spiffe") {
			return u.String(), true
		}
	}
	return "", false
}

func validateSPIFFEID(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "spiffe://") {
		return backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid SPIFFE ID %q: must start with spiffe://", raw),
			"use spiffe://<trust-domain>/<path>",
			intent.ErrValidation,
		)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "spiffe" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Port() != "" {
		return backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid SPIFFE ID %q", raw),
			"use canonical spiffe://<trust-domain>/<path> without port, query, or fragment",
			intent.ErrValidation,
		)
	}
	for _, label := range strings.Split(strings.ToLower(u.Host), ".") {
		if !spiffeTrustDomainLabelRegex.MatchString(label) {
			return backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid SPIFFE trust domain in %q", raw),
				"use valid RFC 1123 trust domain labels",
				intent.ErrValidation,
			)
		}
	}
	if u.Path == "" || u.Path == "/" || strings.HasSuffix(u.Path, "/") {
		return backend.NewError(
			intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid SPIFFE path in %q", raw),
			"provide a non-empty SPIFFE workload path",
			intent.ErrValidation,
		)
	}
	for _, seg := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." || !spiffePathSegmentRegex.MatchString(seg) {
			return backend.NewError(
				intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
				fmt.Sprintf("invalid SPIFFE path segment %q in %q", seg, raw),
				"avoid empty, '.', or '..' path segments in SPIFFE IDs",
				intent.ErrValidation,
			)
		}
	}
	return nil
}

func checkHostSSRF(host string) error {
	lower := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if lower == "" {
		return fmt.Errorf("%w: empty target host", ErrBrokerPolicyDenied)
	}

	if lower == "localhost" ||
		lower == "metadata" ||
		lower == "metadata.google.internal" ||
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

	// Unmap IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1 or ::ffff:a9fe:a9fe) so all IPv4 blocklists apply.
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
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsPrivate() || addr.IsUnspecified() {
		return fmt.Errorf("%w: IPv6 %s (%s) is non-public (SSRF protection)", ErrBrokerPolicyDenied, addr, label)
	}
	return nil
}

// isNonCanonicalNumericHost rejects decimal (2130706433), hex (0x7f000001), octal (0177.0.0.1),
// and shortened dotted IPv4 forms (127.1, 169.254.43518) that bypass canonical IP parsing.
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
		allNumeric := true
		hasObfuscatedPart := false
		for _, p := range parts {
			if p == "" {
				allNumeric = false
				break
			}
			if strings.HasPrefix(p, "0x") {
				if _, err := strconv.ParseUint(p[2:], 16, 64); err == nil {
					hasObfuscatedPart = true
					continue
				}
				allNumeric = false
				break
			}
			if len(p) > 1 && p[0] == '0' {
				if _, err := strconv.ParseUint(p, 8, 64); err == nil {
					hasObfuscatedPart = true
					continue
				}
				if _, err := strconv.ParseUint(p, 10, 64); err == nil {
					hasObfuscatedPart = true
					continue
				}
			}
			if _, err := strconv.ParseUint(p, 10, 64); err != nil {
				allNumeric = false
				break
			}
		}
		if allNumeric && (len(parts) < 4 || hasObfuscatedPart) {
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
			suffix := rule[1:] // ".example.com"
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

func extractJSONNewURL(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	if vals, err := url.ParseQuery(rawQuery); err == nil {
		if u := strings.TrimSpace(vals.Get("url")); u != "" {
			return u
		}
	}
	decoded, err := url.QueryUnescape(rawQuery)
	if err == nil && strings.TrimSpace(decoded) != "" {
		return strings.TrimSpace(decoded)
	}
	return strings.TrimSpace(rawQuery)
}

func isSafeTargetID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_'
		if !ok {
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
