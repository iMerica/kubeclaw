package browser

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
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
	dnsHostnameRegex            = regexp.MustCompile(`^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$`)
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

var blockedIPv4Prefixes = mustParsePrefixes(
	"0.0.0.0/8",       // Unspecified ("this network")
	"10.0.0.0/8",      // RFC 1918 private
	"100.64.0.0/10",   // CGNAT (RFC 6598)
	"127.0.0.0/8",     // Loopback
	"169.254.0.0/16",  // Link-local & cloud metadata (169.254.169.254)
	"172.16.0.0/12",   // RFC 1918 private
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // TEST-NET-1
	"192.88.99.0/24",  // Deprecated 6to4 relay anycast
	"192.168.0.0/16",  // RFC 1918 private
	"198.18.0.0/15",   // Benchmarking
	"198.51.100.0/24", // TEST-NET-2
	"203.0.113.0/24",  // TEST-NET-3
	"224.0.0.0/4",     // Multicast
	"240.0.0.0/4",     // Reserved / broadcast
)

var blockedIPv6Prefixes = mustParsePrefixes(
	"::/128",          // Unspecified
	"::1/128",         // Loopback
	"::ffff:0:0/96",   // IPv4-mapped IPv6 (also unmapped explicitly)
	"::ffff:0:0:0/96", // IPv4-translated IPv6 (RFC 2765 / SIIT)
	"::/96",           // Deprecated IPv4-compatible IPv6
	"64:ff9b::/96",    // NAT64 well-known prefix
	"64:ff9b:1::/48",  // NAT64 local-use
	"100::/64",        // Discard-only
	"2001::/32",       // Teredo (embeds IPv4)
	"2001:db8::/32",   // Documentation
	"2002::/16",       // 6to4 (embeds IPv4)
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

// HostResolver resolves hostnames to IP addresses during SSRF checks (injectable for deterministic tests).
type HostResolver interface {
	LookupIPs(ctx context.Context, host string) ([]netip.Addr, error)
}

// NetHostResolver uses Go's standard DNS resolver. It is the default when BrokerPolicy.Resolver is nil.
type NetHostResolver struct{}

// LookupIPs resolves host via net.DefaultResolver.
func (NetHostResolver) LookupIPs(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// SessionAuth configures per-session authentication credentials for the :9443 CDP Broker.
// At least one of AllowedSPIFFEID or BearerToken MUST be configured (fail-closed).
type SessionAuth struct {
	// AllowedSPIFFEID authorizes mTLS client certificates carrying this exact (single) URI SAN.
	AllowedSPIFFEID string

	// BearerToken authorizes short-lived per-session HTTP Bearer tokens (constant-time compare).
	BearerToken string

	// TokenExpiresAt optionally bounds BearerToken validity (zero means caller manages short TTL externally).
	TokenExpiresAt time.Time

	// CapabilitySHA256 is the lowercase hex SHA-256 of the ADR-015 capability carried in the
	// cdpUrl path (/s/<capability>/). When set, every request must present the capability; an
	// mTLS SPIFFE identity, if presented and configured, is checked as well.
	CapabilitySHA256 string
}

// BrokerPolicy configures fail-closed authentication, Host/Origin validation, URL scheme/SSRF
// filtering, CDP method allowlisting, and BrowserContext isolation for a single session.
type BrokerPolicy struct {
	SessionID        string
	BrowserContextID string
	UserDataDir      string
	Auth             SessionAuth
	AllowedHosts     []string
	AllowedOrigins   []string
	RequireOrigin    bool
	// AllowedTargetHosts mirrors spec.network.allow hosts. Empty means default-deny: no navigation
	// or target creation is permitted at all.
	AllowedTargetHosts []string
	BlockedTargetHosts []string
	// Resolver resolves target hostnames for SSRF checks. Nil defaults to NetHostResolver{}.
	Resolver HostResolver
	Now      func() time.Time
}

// AuthInput carries presented credentials from an incoming HTTP/TLS request.
type AuthInput struct {
	Authorization    string
	PeerCertificates []*x509.Certificate
	PeerSPIFFEID     string // Optional pre-extracted SPIFFE ID for unit tests.
	// Capability is the /s/<capability>/ path segment, stripped from the path before routing.
	Capability string
}

// HTTPRequestInfo describes an incoming HTTP or WebSocket upgrade request to the CDP Broker.
// Multi-valued headers are carried as slices so policy can reject ambiguity instead of picking one.
type HTTPRequestInfo struct {
	Method string
	// Path is the decoded request path. EscapedPath, when set, is the on-the-wire path and MUST equal
	// Path (percent-encoded paths are rejected to avoid decode differentials).
	Path                string
	EscapedPath         string
	RawQuery            string
	Host                string
	Origin              string
	Auth                AuthInput
	Upgrade             []string
	Connection          []string
	SecWebSocketKey     string
	SecWebSocketVersion string
}

// RequestInfoFromHTTP extracts HTTPRequestInfo from r, rejecting multi-valued Origin, Authorization,
// X-KubeClaw-Session, Sec-WebSocket-Key and Sec-WebSocket-Version headers. It returns the single
// X-KubeClaw-Session value.
func RequestInfoFromHTTP(r *http.Request) (HTTPRequestInfo, string, error) {
	single := func(name string) (string, error) {
		vals := r.Header.Values(name)
		if len(vals) > 1 {
			return "", fmt.Errorf("%w: multiple %s headers are forbidden", ErrBrokerForbidden, name)
		}
		if len(vals) == 0 {
			return "", nil
		}
		return vals[0], nil
	}
	info := HTTPRequestInfo{
		Method:      r.Method,
		Path:        r.URL.Path,
		EscapedPath: r.URL.EscapedPath(),
		RawQuery:    r.URL.RawQuery,
		Host:        r.Host,
		Upgrade:     r.Header.Values("Upgrade"),
		Connection:  r.Header.Values("Connection"),
	}
	if info.EscapedPath != info.Path && strings.HasPrefix(info.Path, CapabilityPathPrefix) {
		// Never decode-and-strip: a percent-encoded capability path is rejected without echo.
		return HTTPRequestInfo{}, "", fmt.Errorf("%w: percent-encoded request paths are forbidden", ErrBrokerPolicyDenied)
	}
	capability, rest, present, err := splitCapabilityPath(info.Path)
	if err != nil {
		return HTTPRequestInfo{}, "", err
	}
	if present {
		info.Auth.Capability = capability
		info.Path, info.EscapedPath = rest, rest
	}
	if info.Origin, err = single("Origin"); err != nil {
		return HTTPRequestInfo{}, "", err
	}
	if info.Auth.Authorization, err = single("Authorization"); err != nil {
		return HTTPRequestInfo{}, "", err
	}
	if info.SecWebSocketKey, err = single("Sec-WebSocket-Key"); err != nil {
		return HTTPRequestInfo{}, "", err
	}
	if info.SecWebSocketVersion, err = single("Sec-WebSocket-Version"); err != nil {
		return HTTPRequestInfo{}, "", err
	}
	sessionHeader, err := single("X-KubeClaw-Session")
	if err != nil {
		return HTTPRequestInfo{}, "", err
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		info.Auth.PeerCertificates = r.TLS.PeerCertificates
	}
	return info, sessionHeader, nil
}

// brokerRoute identifies the single endpoint an evaluated request is permitted to reach.
type brokerRoute int

const (
	routeVersion brokerRoute = iota + 1
	routeList
	routeNew
	routeActivate
	routeClose
	routeCDP
	routeDevtoolsPage
	routeDevtoolsBrowser
)

// httpDecision is the canonical result of HTTP policy evaluation. ServeHTTP forwards only these values.
type httpDecision struct {
	route     brokerRoute
	targetID  string
	targetURL string
}

// BrokerEvaluator enforces fail-closed :9443 CDP Broker policy in pure testable Go.
type BrokerEvaluator struct {
	policy         BrokerPolicy
	allowedHosts   map[string]struct{}
	allowedOrigins map[string]struct{}
	blockedHosts   map[string]struct{}
	resolver       HostResolver
	now            func() time.Time
	capDigest      []byte
}

// NewBrokerEvaluator validates policy fail-closed and constructs a BrokerEvaluator.
func NewBrokerEvaluator(policy BrokerPolicy) (*BrokerEvaluator, error) {
	hasSPIFFE := strings.TrimSpace(policy.Auth.AllowedSPIFFEID) != ""
	hasBearer := strings.TrimSpace(policy.Auth.BearerToken) != ""
	var capDigest []byte
	if policy.Auth.CapabilitySHA256 != "" {
		if !capabilityDigestRegex.MatchString(policy.Auth.CapabilitySHA256) {
			return nil, policyConfigError("capability digest must be 64 lowercase hex characters", "pass --capability-sha256=<sha256 hex>")
		}
		capDigest, _ = hex.DecodeString(policy.Auth.CapabilitySHA256)
	}
	if !hasSPIFFE && !hasBearer && capDigest == nil {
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
	if hasBearer && (policy.Auth.BearerToken != strings.TrimSpace(policy.Auth.BearerToken) || strings.ContainsAny(policy.Auth.BearerToken, " \t\r\n")) {
		return nil, policyConfigError("bearer token must not contain whitespace", "use an opaque token without whitespace")
	}

	if len(policy.AllowedHosts) == 0 {
		return nil, policyConfigError("cdp broker requires explicit AllowedHosts (never allow arbitrary Host headers)", "configure exact broker host:9443 allowlist")
	}
	hostSet := make(map[string]struct{}, len(policy.AllowedHosts))
	for _, h := range policy.AllowedHosts {
		norm := strings.ToLower(h)
		if norm == "" || norm != strings.TrimSpace(norm) || strings.Contains(norm, "*") {
			return nil, policyConfigError(fmt.Sprintf("invalid AllowedHost %q in CDP broker policy", h), "use explicit host:port entries without wildcards")
		}
		if strings.HasSuffix(norm, fmt.Sprintf(":%d", RawCDPPort)) {
			return nil, policyConfigError(fmt.Sprintf("raw CDP port %d must not be listed in broker AllowedHosts (%q)", RawCDPPort, h), "bind broker exclusively to port 9443")
		}
		hostSet[norm] = struct{}{}
	}

	originSet := make(map[string]struct{}, len(policy.AllowedOrigins))
	for _, o := range policy.AllowedOrigins {
		norm, err := canonicalOrigin(o)
		if err != nil {
			return nil, policyConfigError(fmt.Sprintf("invalid AllowedOrigin %q in CDP broker policy: %v", o, err), "use exact http(s)://host[:port] origins without path, query, fragment, userinfo or wildcards")
		}
		originSet[norm] = struct{}{}
	}

	for _, th := range policy.AllowedTargetHosts {
		norm := strings.ToLower(strings.TrimSuffix(th, "."))
		bare := strings.TrimPrefix(norm, "*.")
		if norm == "" || norm == "*" || bare == "" || strings.Contains(bare, "*") || !dnsHostnameRegex.MatchString(bare) {
			if _, ipErr := netip.ParseAddr(norm); ipErr != nil {
				return nil, policyConfigError(fmt.Sprintf("invalid AllowedTargetHost %q", th), "use explicit FQDNs or single-label *.domain entries (never bare '*')")
			}
		}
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
	resolver := policy.Resolver
	if resolver == nil {
		// Fail closed: DNS SSRF checks are never silently skipped.
		resolver = NetHostResolver{}
	}

	return &BrokerEvaluator{
		policy:         policy,
		allowedHosts:   hostSet,
		allowedOrigins: originSet,
		blockedHosts:   blockedHostSet,
		resolver:       resolver,
		now:            nowFn,
		capDigest:      capDigest,
	}, nil
}

func policyConfigError(msg, remediation string) error {
	return backend.NewError(
		intent.TargetKubernetes, backend.ComponentRuntime, backend.ErrorCodePolicyViolation,
		msg, remediation, intent.ErrValidation,
	)
}

// canonicalOrigin parses an Origin value strictly: http(s) scheme, non-empty host, and NOTHING else
// (no path, query, fragment, userinfo, wildcard or surrounding whitespace).
func canonicalOrigin(raw string) (string, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return "", errors.New("empty or whitespace-padded origin")
	}
	if strings.Contains(raw, "*") {
		return "", errors.New("wildcard origin")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", errors.New("origin contains control, space or non-ASCII characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" {
		return "", errors.New("origin must be exactly scheme://host[:port]")
	}
	norm := scheme + "://" + strings.ToLower(u.Host)
	if !strings.EqualFold(raw, norm) {
		return "", errors.New("origin is not in canonical scheme://host[:port] form")
	}
	return norm, nil
}

// ValidateAuth validates per-session SPIFFE mTLS identity or constant-time short-lived Bearer token.
// Returns ErrBrokerUnauthorized (401) for missing/malformed/expired/invalid credentials and
// ErrBrokerForbidden (403) when a valid SPIFFE identity belongs to a different session/tenant.
func (e *BrokerEvaluator) ValidateAuth(in AuthInput) error {
	presentedSPIFFE, spiffePresent, err := extractSPIFFEID(in)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBrokerUnauthorized, err)
	}

	// 0. ADR-015 capability URL. Constant-time on the SHA-256 so length is not leaked either.
	if e.capDigest != nil {
		if in.Capability == "" {
			return fmt.Errorf("%w: missing broker capability", ErrBrokerUnauthorized)
		}
		d := sha256.Sum256([]byte(in.Capability))
		if subtle.ConstantTimeCompare(d[:], e.capDigest) != 1 {
			return fmt.Errorf("%w: invalid broker capability", ErrBrokerUnauthorized)
		}
		if spiffePresent && strings.TrimSpace(e.policy.Auth.AllowedSPIFFEID) != "" {
			if validateSPIFFEID(presentedSPIFFE) != nil ||
				subtle.ConstantTimeCompare([]byte(presentedSPIFFE), []byte(e.policy.Auth.AllowedSPIFFEID)) != 1 {
				return fmt.Errorf("%w: peer SPIFFE ID does not match owning session", ErrBrokerForbidden)
			}
		}
		return nil
	}
	if in.Capability != "" {
		return fmt.Errorf("%w: capability auth not enabled for session", ErrBrokerUnauthorized)
	}

	// 1. Check SPIFFE mTLS identity if presented.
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

	// 2. Check Bearer token if presented. Exact "Bearer <token>" form only.
	rawAuth := in.Authorization
	if rawAuth == "" {
		return fmt.Errorf("%w: missing per-session mTLS identity or Bearer token", ErrBrokerUnauthorized)
	}
	if strings.TrimSpace(e.policy.Auth.BearerToken) == "" {
		return fmt.Errorf("%w: bearer auth not enabled for session (mTLS SPIFFE required)", ErrBrokerUnauthorized)
	}
	scheme, presented, found := strings.Cut(rawAuth, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") || presented == "" || strings.ContainsAny(presented, " \t\r\n,") {
		return fmt.Errorf("%w: malformed Authorization header", ErrBrokerUnauthorized)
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
	if host == "" {
		return fmt.Errorf("%w: missing Host header", ErrBrokerForbidden)
	}
	if _, ok := e.allowedHosts[strings.ToLower(host)]; !ok {
		return fmt.Errorf("%w: Host header %q is not in broker allowlist", ErrBrokerForbidden, host)
	}
	return nil
}

// ValidateOriginHeader rejects unauthorized, wildcard, or non-canonical Origin headers.
func (e *BrokerEvaluator) ValidateOriginHeader(origin string) error {
	if origin == "" {
		if e.policy.RequireOrigin {
			return fmt.Errorf("%w: Origin header is required", ErrBrokerForbidden)
		}
		return nil
	}
	norm, err := canonicalOrigin(origin)
	if err != nil {
		return fmt.Errorf("%w: invalid Origin %q: %v", ErrBrokerForbidden, origin, err)
	}
	if len(e.allowedOrigins) == 0 {
		return fmt.Errorf("%w: Origin %q rejected because no allowed origins are configured", ErrBrokerForbidden, origin)
	}
	if _, ok := e.allowedOrigins[norm]; !ok {
		return fmt.Errorf("%w: Origin %q is not in allowlist", ErrBrokerForbidden, origin)
	}
	return nil
}

// EvaluateHTTPRequest validates auth, Host, Origin, the exact HTTP endpoint allowlist and the
// `/json/new` target URL. `/devtools/*` paths are only accepted as WebSocket upgrades.
func (e *BrokerEvaluator) EvaluateHTTPRequest(ctx context.Context, req HTTPRequestInfo) error {
	_, err := e.evaluateHTTP(ctx, req)
	return err
}

// EvaluateWebSocketUpgrade validates a WebSocket upgrade: auth, Host/Origin, a `/devtools/{page,browser}/<id>`
// path, and RFC 6455 upgrade headers.
func (e *BrokerEvaluator) EvaluateWebSocketUpgrade(ctx context.Context, req HTTPRequestInfo) error {
	d, err := e.evaluateHTTP(ctx, req)
	if err != nil {
		return err
	}
	if d.route != routeDevtoolsPage && d.route != routeDevtoolsBrowser {
		return fmt.Errorf("%w: WebSocket upgrade only permitted on /devtools/browser/<id> or /devtools/page/<id>", ErrBrokerPolicyDenied)
	}
	return nil
}

func (e *BrokerEvaluator) evaluateHTTP(ctx context.Context, req HTTPRequestInfo) (httpDecision, error) {
	if err := e.ValidateAuth(req.Auth); err != nil {
		return httpDecision{}, err
	}
	if err := e.ValidateHostHeader(req.Host); err != nil {
		return httpDecision{}, err
	}
	if err := e.ValidateOriginHeader(req.Origin); err != nil {
		return httpDecision{}, err
	}
	segs, err := validateBrokerPath(req.Path, req.EscapedPath)
	if err != nil {
		return httpDecision{}, err
	}

	wsRequested, err := evaluateUpgradeHeaders(req)
	if err != nil {
		return httpDecision{}, err
	}

	method := req.Method
	requireNoQuery := func() error {
		if req.RawQuery != "" {
			return fmt.Errorf("%w: query string not permitted on %s", ErrBrokerPolicyDenied, req.Path)
		}
		return nil
	}
	requireMethod := func(want string) error {
		if method != want {
			return fmt.Errorf("%w: method %q not allowed on %s (requires %s)", ErrBrokerPolicyDenied, method, req.Path, want)
		}
		return nil
	}

	isDevtools := len(segs) >= 1 && segs[0] == "devtools"
	if isDevtools && !wsRequested {
		return httpDecision{}, fmt.Errorf("%w: /devtools/* is only reachable via WebSocket upgrade", ErrBrokerPolicyDenied)
	}
	if !isDevtools && wsRequested {
		return httpDecision{}, fmt.Errorf("%w: WebSocket upgrade only permitted on /devtools/*", ErrBrokerPolicyDenied)
	}

	var d httpDecision
	switch {
	case len(segs) == 1 && segs[0] == "json", len(segs) == 2 && segs[0] == "json" && segs[1] == "list":
		d.route = routeList
		err = errors.Join(requireMethod(http.MethodGet), requireNoQuery())
	case len(segs) == 2 && segs[0] == "json" && segs[1] == "version":
		d.route = routeVersion
		err = errors.Join(requireMethod(http.MethodGet), requireNoQuery())
	case len(segs) == 2 && segs[0] == "json" && segs[1] == "new":
		// Chromium only honours PUT (GET is disabled for CSRF since Chromium 111).
		if err = requireMethod(http.MethodPut); err == nil {
			d.route = routeNew
			d.targetURL, err = e.JSONNewTargetURL(ctx, req.RawQuery)
		}
	case len(segs) == 3 && segs[0] == "json" && (segs[1] == "activate" || segs[1] == "close"):
		d.route = routeActivate
		if segs[1] == "close" {
			d.route = routeClose
		}
		d.targetID = segs[2]
		err = errors.Join(requireMethod(http.MethodGet), requireNoQuery())
		if !isSafeTargetID(d.targetID) {
			err = fmt.Errorf("%w: invalid target id %q", ErrBrokerPolicyDenied, d.targetID)
		}
	case len(segs) == 1 && segs[0] == "cdp":
		d.route = routeCDP
		err = errors.Join(requireMethod(http.MethodPost), requireNoQuery())
	case len(segs) == 3 && segs[0] == "devtools" && (segs[1] == "page" || segs[1] == "browser"):
		d.route = routeDevtoolsPage
		if segs[1] == "browser" {
			d.route = routeDevtoolsBrowser
		}
		d.targetID = segs[2]
		err = errors.Join(requireMethod(http.MethodGet), requireNoQuery())
		if !isSafeTargetID(d.targetID) {
			err = fmt.Errorf("%w: invalid DevTools target id %q", ErrBrokerPolicyDenied, d.targetID)
		}
	default:
		err = fmt.Errorf("%w: unsupported CDP HTTP path %q", ErrBrokerPolicyDenied, req.Path)
	}
	if err != nil {
		return httpDecision{}, err
	}
	return d, nil
}

// validateBrokerPath rejects (never trims) paths with percent-encoding, whitespace, control or
// non-ASCII characters, empty segments, or dot segments, and returns the path segments.
func validateBrokerPath(path, escaped string) ([]string, error) {
	if path == "" || path[0] != '/' {
		return nil, fmt.Errorf("%w: invalid request path", ErrBrokerPolicyDenied)
	}
	if escaped != "" && escaped != path {
		return nil, fmt.Errorf("%w: percent-encoded request paths are forbidden", ErrBrokerPolicyDenied)
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '/' || c == '-' || c == '_' || c == '.'
		if !ok {
			return nil, fmt.Errorf("%w: request path contains forbidden character 0x%02x", ErrBrokerPolicyDenied, c)
		}
	}
	segs := strings.Split(path[1:], "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return nil, fmt.Errorf("%w: request path contains empty or dot segment", ErrBrokerPolicyDenied)
		}
	}
	return segs, nil
}

// evaluateUpgradeHeaders inspects every Upgrade/Connection value. It returns true for a well-formed
// RFC 6455 WebSocket upgrade, false when no upgrade is requested, and an error for anything ambiguous.
func evaluateUpgradeHeaders(req HTTPRequestInfo) (bool, error) {
	var upgradeTokens []string
	for _, v := range req.Upgrade {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				upgradeTokens = append(upgradeTokens, t)
			}
		}
	}
	connUpgrade := false
	for _, v := range req.Connection {
		if containsHeaderToken(v, "upgrade") {
			connUpgrade = true
		}
	}
	if len(upgradeTokens) == 0 && !connUpgrade && req.SecWebSocketKey == "" && req.SecWebSocketVersion == "" {
		return false, nil
	}
	if len(upgradeTokens) != 1 || !strings.EqualFold(upgradeTokens[0], "websocket") {
		return false, fmt.Errorf("%w: Upgrade must be exactly one 'websocket' token", ErrBrokerForbidden)
	}
	if !connUpgrade {
		return false, fmt.Errorf("%w: missing Connection: Upgrade header", ErrBrokerForbidden)
	}
	if req.SecWebSocketVersion != "13" {
		return false, fmt.Errorf("%w: Sec-WebSocket-Version must be 13", ErrBrokerForbidden)
	}
	key, err := base64.StdEncoding.DecodeString(req.SecWebSocketKey)
	if err != nil || len(key) != 16 {
		return false, fmt.Errorf("%w: invalid Sec-WebSocket-Key", ErrBrokerForbidden)
	}
	return true, nil
}

// JSONNewTargetURL derives the `/json/new` target exactly as Chromium does (the ENTIRE raw query,
// percent-decoded, with no key=value parsing) and returns its validated canonical form.
func (e *BrokerEvaluator) JSONNewTargetURL(ctx context.Context, rawQuery string) (string, error) {
	if rawQuery == "" {
		return "", fmt.Errorf("%w: /json/new requires an explicit http(s) target URL", ErrBrokerPolicyDenied)
	}
	decoded, err := url.PathUnescape(rawQuery)
	if err != nil {
		return "", fmt.Errorf("%w: malformed /json/new query", ErrBrokerPolicyDenied)
	}
	return e.CanonicalTargetURL(ctx, decoded)
}

// EvaluateURL enforces http/https scheme allowlisting, exhaustive SSRF blocklisting, DNS resolution
// checks, and default-deny target host allowlisting. See CanonicalTargetURL.
func (e *BrokerEvaluator) EvaluateURL(ctx context.Context, rawURL string) error {
	_, err := e.CanonicalTargetURL(ctx, rawURL)
	return err
}

// CanonicalTargetURL validates rawURL and returns the canonical URL string the broker forwards.
// It rejects (never trims) whitespace, control, backslash and non-ASCII characters, non-http(s)
// schemes, userinfo, percent-encoded or non-DNS hosts, loopback/link-local/metadata/RFC1918/CGNAT/
// IPv6 internal ranges (including IPv4-mapped/translated, NAT64, 6to4, Teredo), non-canonical numeric
// IPv4 forms, internal cluster hostnames, hosts outside AllowedTargetHosts (empty list = deny all),
// and DNS names resolving to any blocked address.
//
// DNS note: this lookup is a point-in-time check. Chromium re-resolves names and follows redirects
// after it, so it does not defeat DNS rebinding or a `302` to an internal address. Since Revision 3
// that no longer reaches CDP: Chromium has no TCP DevTools listener (--remote-debugging-pipe only),
// and non-loopback internal destinations remain blocked by atenet-egress / NetworkPolicy.
func (e *BrokerEvaluator) CanonicalTargetURL(ctx context.Context, rawURL string) (string, error) {
	if rawURL == "" {
		return "", fmt.Errorf("%w: target URL must not be empty", ErrBrokerPolicyDenied)
	}
	if len(rawURL) > MaxTargetURLLength {
		return "", fmt.Errorf("%w: target URL exceeds %d byte limit", ErrBrokerPolicyDenied, MaxTargetURLLength)
	}
	for i := 0; i < len(rawURL); i++ {
		c := rawURL[i]
		if c <= 0x20 || c >= 0x7f {
			return "", fmt.Errorf("%w: target URL contains whitespace, control or non-ASCII characters", ErrBrokerPolicyDenied)
		}
		if c == '\\' {
			return "", fmt.Errorf("%w: target URL contains a backslash", ErrBrokerPolicyDenied)
		}
	}

	// Pre-check opaque schemes before url.Parse (e.g., view-source:https://..., javascript:..., file://...).
	if colon := strings.IndexByte(rawURL, ':'); colon > 0 {
		rawScheme := strings.ToLower(rawURL[:colon])
		if _, blocked := blockedURLSchemes[rawScheme]; blocked {
			return "", fmt.Errorf("%w: URL scheme %q is blocked", ErrBrokerPolicyDenied, rawScheme)
		}
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("%w: malformed URL: %v", ErrBrokerPolicyDenied, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if _, ok := allowedHTTPSchemes[scheme]; !ok {
		return "", fmt.Errorf("%w: URL scheme %q is not allowed (only http and https are permitted)", ErrBrokerPolicyDenied, scheme)
	}
	if u.Opaque != "" {
		return "", fmt.Errorf("%w: opaque URLs are forbidden", ErrBrokerPolicyDenied)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: embedded userinfo in target URL is forbidden", ErrBrokerPolicyDenied)
	}
	if authority := rawAuthority(rawURL); strings.ContainsAny(authority, "%@") {
		return "", fmt.Errorf("%w: percent-encoded or userinfo authority is forbidden", ErrBrokerPolicyDenied)
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("%w: target URL must include a host", ErrBrokerPolicyDenied)
	}
	if strings.ContainsRune(host, '%') {
		return "", fmt.Errorf("%w: IPv6 zone IDs in target host %q are forbidden", ErrBrokerPolicyDenied, host)
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("%w: invalid port %q", ErrBrokerPolicyDenied, p)
		}
	}

	normHost := strings.ToLower(strings.TrimSuffix(host, "."))
	_, ipErr := netip.ParseAddr(normHost)
	isIP := ipErr == nil
	if !isIP && !dnsHostnameRegex.MatchString(normHost) {
		return "", fmt.Errorf("%w: target host %q is not a valid DNS hostname", ErrBrokerPolicyDenied, host)
	}

	if err := checkHostSSRF(normHost); err != nil {
		return "", err
	}

	if _, blocked := e.blockedHosts[normHost]; blocked {
		return "", fmt.Errorf("%w: target host %q is explicitly denied", ErrBrokerPolicyDenied, host)
	}

	if len(e.policy.AllowedTargetHosts) == 0 {
		return "", fmt.Errorf("%w: no target hosts are permitted (spec.network.allow is empty: default-deny)", ErrBrokerPolicyDenied)
	}
	if !matchesAllowedHostList(normHost, e.policy.AllowedTargetHosts) {
		return "", fmt.Errorf("%w: target host %q is not permitted by network policy", ErrBrokerPolicyDenied, host)
	}

	// Resolve DNS names and reject any blocked address. This is a point-in-time check only; see the
	// TOCTOU note above (Chromium re-resolves and follows redirects).
	if !isIP {
		addrs, err := e.resolver.LookupIPs(ctx, normHost)
		if err != nil {
			return "", fmt.Errorf("%w: DNS lookup failed for %q (fail-closed): %v", ErrBrokerPolicyDenied, host, err)
		}
		if len(addrs) == 0 {
			return "", fmt.Errorf("%w: DNS lookup returned zero addresses for %q (fail-closed)", ErrBrokerPolicyDenied, host)
		}
		for _, addr := range addrs {
			if err := checkAddrSSRF(addr, host); err != nil {
				return "", err
			}
		}
	}

	return u.String(), nil
}

// rawAuthority returns the authority component of a hierarchical URL string as written on the wire.
func rawAuthority(raw string) string {
	i := strings.Index(raw, "//")
	if i < 0 {
		return ""
	}
	rest := raw[i+2:]
	if end := strings.IndexAny(rest, "/?#"); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// EvaluateCDPMessage evaluates a single JSON-RPC CDP request. See CanonicalizeCDPCommand.
func (e *BrokerEvaluator) EvaluateCDPMessage(ctx context.Context, payload []byte) error {
	_, err := e.CanonicalizeCDPCommand(ctx, payload)
	return err
}

// extractSPIFFEID returns the peer SPIFFE ID. Per the X.509-SVID spec a certificate MUST carry
// exactly one URI SAN; certificates with several URI SANs are rejected rather than picking one.
func extractSPIFFEID(in AuthInput) (string, bool, error) {
	if id := strings.TrimSpace(in.PeerSPIFFEID); id != "" {
		return id, true, nil
	}
	if len(in.PeerCertificates) == 0 || in.PeerCertificates[0] == nil {
		return "", false, nil
	}
	uris := in.PeerCertificates[0].URIs
	spiffeCount := 0
	var id string
	for _, u := range uris {
		if u != nil && strings.EqualFold(u.Scheme, "spiffe") {
			spiffeCount++
			id = u.String()
		}
	}
	switch {
	case spiffeCount == 0:
		return "", false, nil
	case spiffeCount > 1 || len(uris) != 1:
		return "", false, errors.New("X.509-SVID must contain exactly one URI SAN")
	}
	return id, true, nil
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
