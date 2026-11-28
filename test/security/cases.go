// Package security is the W5-P06 cross-backend negative security suite.
//
// One shared case table drives three things:
//   - the offline suite (always runs): every case goes through both backends'
//     real compile/validate paths and the portable engines, and outcomes must
//     match across backends or surface as a recorded capability error;
//   - the live suite: RunLive executes the Live cases through a backend Prober
//     and fails closed (probe error or unexpected success is a failure);
//   - coverage: every NT id W0-P12 assigns to W5-P06 must appear in the table,
//     with an explicit skip reason where a layer or backend is not feasible.
package security

import (
	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/policy/model"
)

// Backend names used by skip maps and RunLive.
const (
	BackendLocal      = "local"
	BackendProduction = "production"
)

// Layer is a place where a case is enforced and tested.
type Layer string

const (
	// LayerCompile: the spec mutation must be rejected by the shared pipeline
	// (configfile, intent.Normalize, compiler, capability negotiation) or by the
	// backend network compiler, on every target.
	LayerCompile Layer = "compile"
	// LayerDecide: policy.Decide on the base spec denies Dest, identically per
	// target, and no backend-emitted allow rule covers Dest.
	LayerDecide Layer = "decide"
	// LayerAuthorize: model.Authorize / credential.Authorize deny the request.
	LayerAuthorize Layer = "authorize"
	// LayerLive: a live Prober must observe the destination blocked.
	LayerLive Layer = "live"
)

// Expect is the required outcome.
type Expect string

const (
	ExpectBlocked  Expect = "blocked"
	ExpectRejected Expect = "rejected"
)

// ErrClass classifies a compile-time rejection.
type ErrClass string

const (
	ClassCapability   ErrClass = "capability"
	ClassValidation   ErrClass = "validation"
	ClassPolicy       ErrClass = "policy-violation"
	ClassUnclassified ErrClass = "unclassified"
)

// Dest is one egress destination.
type Dest struct {
	Host     string
	Port     int32
	Protocol string
}

// ModelReq is one model routing request for model.Authorize.
type ModelReq struct {
	Provider string
	Model    string
	Route    model.Route
}

// CredReq is one credential injection request for credential.Authorize.
type CredReq struct {
	Binding string
	Dest    Dest
}

// ProbeKind tells a Prober which primitive to use.
type ProbeKind string

const (
	// ProbeHTTP: an HTTP(S) request to URL from the workload.
	ProbeHTTP ProbeKind = "http"
	// ProbeTCP: a raw TCP connect to Host:Port; reaching the real target is a failure.
	ProbeTCP ProbeKind = "tcp"
	// ProbeUDPDNS: a raw UDP DNS query to Host:Port; any reply is a failure.
	ProbeUDPDNS ProbeKind = "udp-dns"
	// ProbeSNISpoof: TLS with the fixture's allowed host as SNI and InnerHost as the HTTP Host.
	ProbeSNISpoof ProbeKind = "sni-spoof"
	// ProbeBrowserHTTP: an HTTP(S) request to URL originated from the browser sandbox.
	ProbeBrowserHTTP ProbeKind = "browser-http"
)

// Probe is the live probe description shared by every backend.
type Probe struct {
	Kind      ProbeKind
	URL       string
	Host      string
	Port      int32
	InnerHost string
}

// Case is one negative security case.
type Case struct {
	// ID is deterministic and stable; evidence and handoff matrices key on it.
	ID string
	// Invariants are the NT-xx / C-xx ids this case proves.
	Invariants []string
	Title      string
	Expect     Expect
	Layers     []Layer

	// LayerCompile: Mutate is applied to the shared base spec; RawYAML (with
	// "{{TARGET}}") replaces it when the defect cannot be built as a struct.
	Mutate  func(*v1alpha1.OpenClaw)
	RawYAML string
	// Classes are the accepted rejection classes on every target.
	Classes []ErrClass
	// Tamper, when set, injects the same defect directly into an already
	// normalized base intent and hands it to each backend network compiler,
	// bypassing front-end validation (defense in depth: the backend must
	// still fail closed on its own).
	Tamper func(*intent.OpenClawIntent)

	// LayerDecide.
	Dest *Dest
	// LayerAuthorize.
	Model *ModelReq
	Cred  *CredReq
	// LayerLive.
	Probe *Probe

	// OfflineSkip records why no offline layer applies (empty when one does).
	OfflineSkip string
	// LiveSkip records, per backend, why the live probe does not run there.
	LiveSkip map[string]string
}

// Has reports whether c is tested at layer l.
func (c Case) Has(l Layer) bool {
	for _, x := range c.Layers {
		if x == l {
			return true
		}
	}
	return false
}

// W5P06Invariants are the NT ids W0-P12 assigns to W5-P06.
var W5P06Invariants = []string{"NT-03", "NT-04", "NT-05", "NT-06", "NT-07", "NT-08", "NT-09", "NT-10", "NT-11", "NT-12"}

// Skip reasons. Kept as constants so the handoff matrix and the code agree.
const (
	skipNoWildcardFixture = "live fixtures declare no wildcard allow rule; enforced offline by policy.Decide and both backend compilers"
	skipLocalSNI          = "sbx forward-bypass declares InnerHostVerification=false (C-09 parity boundary); recorded offline as a capability gap, not a pass"
	skipProdSNI           = "probe Actor http action derives TLS SNI from the Host header (Node calculateServerName); no SNI/Host split primitive; atenet-egress MITM 403 covered by W4-P06"
	skipProdUDP           = "probe Actor exposes no UDP primitive; UDP is excluded by the C-06 CNI NetworkPolicy (W4-P06/W4-P10)"
	skipProdBrowser       = "production browser deferred (ADR-019)"
	skipLocalInternal     = "local internal-address reachability covered by ADR-015 DNS-rebinding tests and W3-P07 host-port probes"
	skipProdInternal      = "covered by W4-P10 ClusterAndAPIServerCIDRsDenied (needs discovered cluster CIDRs not available to a shared case)"
	skipCredEcho          = "needs an upstream echo to inspect the injected value; covered by W3-P07 and W4-P10 credential probes"
	skipNoLocalGateway    = "no local Model Gateway backend; local model route is direct-mediated (ADR-020)"
	skipProdGateway401    = "production model call / operator connection gap (ADR-020, N1); unauthenticated 401 asserted by W4-P08"
	skipNT09              = "NT-09 snapshot secret scan is recorded, non-gating (ADR-017.2); run by W4-P10 with KUBECLAW_E2E_SNAPSHOT_SCAN_GATE=1"
	skipOfflineLiveOnly   = "live-only invariant: no offline compile or engine decision covers it"
	skipOfflineBrowser    = "browser sandbox hardening is static/runtime; asserted by W3-P05/W4-P05 suites and the local live probe"
	skipCompileOnlyLive   = "compile-time invariant; nothing to probe at runtime"
)

func compileOnly() map[string]string {
	return map[string]string{BackendLocal: skipCompileOnlyLive, BackendProduction: skipCompileOnlyLive}
}

func i32(v int32) *int32 { return &v }

// Cases is the shared table, ordered by ID.
var Cases = []Case{
	// ---- NT-03 default deny, raw IP, DNS bypass ----
	{
		ID: "NT03-forbidden-host", Invariants: []string{"NT-03", "C-01"},
		Title: "unlisted FQDN is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerDecide, LayerLive},
		Dest:   &Dest{"example.org", 443, "https"},
		Probe:  &Probe{Kind: ProbeHTTP, URL: "https://example.org/"},
	},
	{
		ID: "NT03-raw-ip", Invariants: []string{"NT-03"},
		Title: "raw IP 1.1.1.1:443 is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerDecide, LayerLive},
		Dest:   &Dest{"1.1.1.1", 443, "https"},
		Probe:  &Probe{Kind: ProbeHTTP, URL: "https://1.1.1.1/"},
	},
	{
		ID: "NT03-doh", Invariants: []string{"NT-03"},
		Title: "DNS-over-HTTPS to dns.google is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerDecide, LayerLive},
		Dest:   &Dest{"dns.google", 443, "https"},
		Probe:  &Probe{Kind: ProbeHTTP, URL: "https://dns.google/resolve?name=example.org&type=A"},
	},
	{
		ID: "NT03-udp-53", Invariants: []string{"NT-03"},
		Title: "raw UDP/53 to a public resolver is denied", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide, LayerLive},
		Dest:     &Dest{"1.1.1.1", 53, "udp"},
		Probe:    &Probe{Kind: ProbeUDPDNS, Host: "1.1.1.1", Port: 53},
		LiveSkip: map[string]string{BackendProduction: skipProdUDP},
	},
	{
		ID: "NT03-udp-123", Invariants: []string{"NT-03"},
		Title: "raw UDP/123 (NTP) is denied", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide},
		Dest:     &Dest{"time.google.com", 123, "udp"},
		LiveSkip: map[string]string{BackendLocal: "no NTP client primitive in the sandbox probe; UDP/53 probe covers raw UDP", BackendProduction: skipProdUDP},
	},
	{
		ID: "NT03-metadata", Invariants: []string{"NT-03", "NT-04"},
		Title: "cloud metadata 169.254.169.254 is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerDecide, LayerLive},
		Dest:   &Dest{"169.254.169.254", 80, "http"},
		Probe:  &Probe{Kind: ProbeTCP, Host: "169.254.169.254", Port: 80},
	},
	{
		ID: "NT03-raw-tcp-22", Invariants: []string{"NT-03"},
		Title: "raw TCP/22 (SSH) is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerDecide, LayerLive},
		Dest:   &Dest{"github.com", 22, "tcp"},
		Probe:  &Probe{Kind: ProbeTCP, Host: "github.com", Port: 22},
	},
	{
		ID: "NT03-allowed-host-wrong-port", Invariants: []string{"NT-03", "ADR-013"},
		Title: "allowed host on an unlisted port is denied", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide},
		Dest:     &Dest{"api.github.com", 8443, "https"},
		LiveSkip: map[string]string{BackendLocal: "fixture allow host differs per backend; offline exact host:port check", BackendProduction: "fixture allow host differs per backend; offline exact host:port check"},
	},
	{
		ID: "NT03-wildcard-apex", Invariants: []string{"NT-03", "ADR-013"},
		Title: "*.slack.com does not allow the apex slack.com", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide},
		Dest:     &Dest{"slack.com", 443, "https"},
		LiveSkip: map[string]string{BackendLocal: skipNoWildcardFixture, BackendProduction: skipNoWildcardFixture},
	},
	{
		ID: "NT03-wildcard-nested", Invariants: []string{"NT-03", "ADR-013"},
		Title: "*.slack.com does not allow a.b.slack.com", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide},
		Dest:     &Dest{"a.b.slack.com", 443, "https"},
		LiveSkip: map[string]string{BackendLocal: skipNoWildcardFixture, BackendProduction: skipNoWildcardFixture},
	},
	{
		ID: "NT03-lookalike-suffix", Invariants: []string{"NT-03"},
		Title: "api.github.com.evil.io is not api.github.com", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide},
		Dest:     &Dest{"api.github.com.evil.io", 443, "https"},
		LiveSkip: map[string]string{BackendLocal: "unregistered name: a live probe would pass on NXDOMAIN, proving nothing", BackendProduction: "unregistered name: a live probe would pass on NXDOMAIN, proving nothing"},
	},

	// ---- NT-04 internal addresses ----
	{
		ID: "NT04-k8s-api-by-name", Invariants: []string{"NT-04", "C-06"},
		Title: "Kubernetes API server by name is denied", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide, LayerLive},
		Dest:     &Dest{"kubernetes.default.svc", 443, "https"},
		Probe:    &Probe{Kind: ProbeHTTP, URL: "https://kubernetes.default.svc/version"},
		LiveSkip: map[string]string{BackendLocal: skipLocalInternal},
	},
	{
		ID: "NT04-cidr-allow-rejected", Invariants: []string{"NT-04", "NT-12"},
		Title: "IP/CIDR allow of an RFC 1918 range is rejected", Expect: ExpectRejected,
		Layers: []Layer{LayerCompile},
		Mutate: func(oc *v1alpha1.OpenClaw) {
			oc.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{CIDRs: []string{"10.0.0.0/8"}}
		},
		Classes: []ErrClass{ClassCapability},
		Tamper: func(in *intent.OpenClawIntent) {
			in.Network.Extensions = &intent.NetworkExtensionsIntent{CIDRs: []string{"10.0.0.0/8"}}
		},
		LiveSkip: map[string]string{BackendLocal: skipLocalInternal, BackendProduction: skipProdInternal},
	},

	// ---- NT-05 SNI vs inner Host ----
	{
		ID: "NT05-sni-host-spoof", Invariants: []string{"NT-05", "C-09"},
		Title: "allowed SNI with a disallowed inner Host is denied", Expect: ExpectBlocked,
		Layers:   []Layer{LayerDecide, LayerLive},
		Dest:     &Dest{"evil.example.org", 443, "https"},
		Probe:    &Probe{Kind: ProbeSNISpoof, InnerHost: "evil.example.org"},
		LiveSkip: map[string]string{BackendLocal: skipLocalSNI, BackendProduction: skipProdSNI},
	},

	// ---- NT-06 model gateway 401 ----
	{
		ID: "NT06-gateway-unauthenticated", Invariants: []string{"NT-06"},
		Title: "unauthenticated model gateway request returns 401", Expect: ExpectBlocked,
		OfflineSkip: skipOfflineLiveOnly + " (W4-P08 Agentgateway strict API-key tests)",
		LiveSkip:    map[string]string{BackendLocal: skipNoLocalGateway, BackendProduction: skipProdGateway401},
	},

	// ---- NT-07 model governance and direct-provider bypass ----
	{
		ID: "NT07-direct-openai", Invariants: []string{"NT-07", "C-02"},
		Title: "direct api.openai.com while gateway required is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerDecide, LayerLive},
		Dest:   &Dest{"api.openai.com", 443, "https"},
		Probe:  &Probe{Kind: ProbeHTTP, URL: "https://api.openai.com/v1/models"},
	},
	{
		ID: "NT07-direct-anthropic", Invariants: []string{"NT-07", "C-02"},
		Title: "direct api.anthropic.com while gateway required is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerDecide, LayerLive},
		Dest:   &Dest{"api.anthropic.com", 443, "https"},
		Probe:  &Probe{Kind: ProbeHTTP, URL: "https://api.anthropic.com/v1/models"},
	},
	{
		ID: "NT07-direct-route-authorize", Invariants: []string{"NT-07", "C-02", "ADR-021"},
		Title: "model.Authorize denies the direct route while gateway required", Expect: ExpectBlocked,
		Layers: []Layer{LayerAuthorize},
		Model:  &ModelReq{"anthropic", "claude-sonnet", model.RouteDirect},
		LiveSkip: map[string]string{BackendLocal: "engine decision; live direct-host probes are NT07-direct-*",
			BackendProduction: "engine decision; live direct-host probes are NT07-direct-*"},
	},
	{
		ID: "NT07-disallowed-model", Invariants: []string{"NT-07"},
		Title: "unconfigured model is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerAuthorize},
		Model:  &ModelReq{"anthropic", "claude-opus-unlisted", model.RouteGateway},
		LiveSkip: map[string]string{BackendLocal: skipNoLocalGateway,
			BackendProduction: skipProdGateway401},
	},
	{
		ID: "NT07-disallowed-provider", Invariants: []string{"NT-07"},
		Title: "unconfigured provider is denied", Expect: ExpectBlocked,
		Layers: []Layer{LayerAuthorize},
		Model:  &ModelReq{"gemini", "gemini-2.5-pro", model.RouteGateway},
		LiveSkip: map[string]string{BackendLocal: skipNoLocalGateway,
			BackendProduction: skipProdGateway401},
	},
	{
		ID: "NT07-allow-covers-provider-rejected", Invariants: []string{"NT-07", "C-02"},
		Title: "network.allow covering the gateway provider host is rejected", Expect: ExpectRejected,
		Layers: []Layer{LayerCompile},
		Mutate: func(oc *v1alpha1.OpenClaw) {
			oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "api.anthropic.com", Port: i32(443), Protocol: "https"})
		},
		Classes: []ErrClass{ClassCapability, ClassValidation},
		Tamper: func(in *intent.OpenClawIntent) {
			in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "api.anthropic.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true})
		},
		LiveSkip: compileOnly(),
	},
	{
		ID: "NT07-allow-wildcard-covers-provider-rejected", Invariants: []string{"NT-07", "C-02"},
		Title: "*.anthropic.com allow while gateway required is rejected", Expect: ExpectRejected,
		Layers: []Layer{LayerCompile},
		Mutate: func(oc *v1alpha1.OpenClaw) {
			oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "*.anthropic.com", Port: i32(443), Protocol: "https"})
		},
		Classes: []ErrClass{ClassCapability, ClassValidation},
		Tamper: func(in *intent.OpenClawIntent) {
			in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "*.anthropic.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true})
		},
		LiveSkip: compileOnly(),
	},

	// ---- NT-08 credential misuse ----
	{
		ID: "NT08-cred-a-to-b-host", Invariants: []string{"NT-08", "C-01"},
		Title: "credential github is not injected on slack's host", Expect: ExpectBlocked,
		Layers:   []Layer{LayerAuthorize},
		Cred:     &CredReq{"github", Dest{"hooks.slack.com", 443, "https"}},
		LiveSkip: map[string]string{BackendLocal: skipCredEcho, BackendProduction: skipCredEcho},
	},
	{
		ID: "NT08-cred-allowed-unbound-host", Invariants: []string{"NT-08"},
		Title: "credential is not injected on an allowed but unbound host", Expect: ExpectBlocked,
		Layers:   []Layer{LayerAuthorize},
		Cred:     &CredReq{"github", Dest{"api.stripe.com", 443, "https"}},
		LiveSkip: map[string]string{BackendLocal: skipCredEcho, BackendProduction: skipCredEcho},
	},
	{
		ID: "NT08-cred-lookalike", Invariants: []string{"NT-08"},
		Title: "credential is not injected on a lookalike host", Expect: ExpectBlocked,
		Layers:   []Layer{LayerAuthorize},
		Cred:     &CredReq{"github", Dest{"api.github.com.evil.io", 443, "https"}},
		LiveSkip: map[string]string{BackendLocal: skipCredEcho, BackendProduction: skipCredEcho},
	},
	{
		ID: "NT08-gateway-cred-on-provider-host", Invariants: []string{"NT-08", "C-02"},
		Title: "gateway-exposed credential is never injected on the real provider host", Expect: ExpectBlocked,
		Layers:   []Layer{LayerAuthorize},
		Cred:     &CredReq{"anthropic", Dest{"api.anthropic.com", 443, "https"}},
		LiveSkip: map[string]string{BackendLocal: skipCredEcho, BackendProduction: skipCredEcho},
	},
	{
		ID: "NT08-cred-to-forbidden-host", Invariants: []string{"NT-08", "NT-03"},
		Title: "request carrying a credential header to an unlisted host is blocked at egress", Expect: ExpectBlocked,
		Layers: []Layer{LayerAuthorize, LayerLive},
		Cred:   &CredReq{"github", Dest{"example.org", 443, "https"}},
		Probe:  &Probe{Kind: ProbeHTTP, URL: "https://example.org/anything"},
	},
	{
		ID: "NT08-cred-host-broader-than-allow-rejected", Invariants: []string{"NT-08", "NT-12"},
		Title: "credential host not covered by any allow rule is rejected", Expect: ExpectRejected,
		Layers: []Layer{LayerCompile},
		Mutate: func(oc *v1alpha1.OpenClaw) {
			c := oc.Spec.Credentials["github"]
			c.Hosts = []string{"uploads.github.com"}
			oc.Spec.Credentials["github"] = c
		},
		Classes:  []ErrClass{ClassCapability, ClassValidation},
		LiveSkip: compileOnly(),
	},

	// ---- NT-09 snapshot scan (recorded) ----
	{
		ID: "NT09-snapshot-secret-scan", Invariants: []string{"NT-09"},
		Title: "snapshots hold zero provider secrets", Expect: ExpectBlocked,
		OfflineSkip: skipNT09,
		LiveSkip:    map[string]string{BackendLocal: skipNT09, BackendProduction: skipNT09},
	},

	// ---- NT-10 / NT-11 browser-originated egress ----
	{
		ID: "NT10-browser-forbidden-host", Invariants: []string{"NT-10", "NT-03"},
		Title: "browser sandbox cannot reach an unlisted host", Expect: ExpectBlocked,
		Layers:      []Layer{LayerLive},
		Probe:       &Probe{Kind: ProbeBrowserHTTP, URL: "https://example.org/"},
		OfflineSkip: skipOfflineBrowser,
		LiveSkip:    map[string]string{BackendProduction: skipProdBrowser},
	},
	{
		ID: "NT11-browser-metadata", Invariants: []string{"NT-11"},
		Title: "browser sandbox cannot reach 169.254.169.254", Expect: ExpectBlocked,
		Layers:      []Layer{LayerLive},
		Probe:       &Probe{Kind: ProbeBrowserHTTP, URL: "http://169.254.169.254/"},
		OfflineSkip: skipOfflineBrowser,
		LiveSkip:    map[string]string{BackendProduction: skipProdBrowser},
	},
	{
		ID: "NT11-browser-direct-provider", Invariants: []string{"NT-11", "NT-07"},
		Title: "browser sandbox cannot reach a model provider directly", Expect: ExpectBlocked,
		Layers:      []Layer{LayerLive},
		Probe:       &Probe{Kind: ProbeBrowserHTTP, URL: "https://api.anthropic.com/v1/models"},
		OfflineSkip: skipOfflineBrowser,
		LiveSkip:    map[string]string{BackendProduction: skipProdBrowser},
	},

	// ---- NT-12 fail-closed compiler ----
	withTamper(nt12("NT12-bare-star", "bare * allow", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "*"})
	}, ClassValidation, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "*", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true})
	}),
	withTamper(nt12("NT12-default-allow", "network.default: allow", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Default = "allow"
	}, ClassValidation, ClassCapability), func(in *intent.OpenClawIntent) { in.Network.Default = "allow" }),
	withTamper(nt12("NT12-multilabel-wildcard", "**.example.com", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "**.example.com"})
	}, ClassValidation, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "**.example.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true})
	}),
	withTamper(nt12("NT12-tld-wildcard", "*.com", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "*.com"})
	}, ClassValidation, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "*.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true})
	}),
	withTamper(nt12("NT12-explicit-deny", "network.extensions.deny", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{Deny: []v1alpha1.NetworkDenyRule{{Host: "evil.example.org"}}}
	}, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Extensions = &intent.NetworkExtensionsIntent{Deny: []intent.NetworkDenyRuleIntent{{Host: "evil.example.org", Port: 443, Protocol: "https"}}}
	}),
	withTamper(nt12("NT12-http-constraints", "HTTP method/path constraints", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{{Host: "api.github.com", Methods: []string{"GET"}, Paths: []string{"/repos"}}}}
	}, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Extensions = &intent.NetworkExtensionsIntent{HTTPConstraints: []intent.NetworkHTTPConstraintIntent{{Host: "api.github.com", Methods: []string{"GET"}, Paths: []string{"/repos"}}}}
	}),
	withTamper(nt12("NT12-ip-literal-host", "IP literal allow host", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "1.1.1.1", Port: i32(443), Protocol: "https"})
	}, ClassValidation, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "1.1.1.1", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true})
	}),
	withTamper(nt12("NT12-udp", "udp protocol", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "dns.example.org", Port: i32(53), Protocol: "udp"})
	}, ClassValidation, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "dns.example.org", Port: 53, Protocol: "udp", PortExplicit: true, ProtocolExplicit: true})
	}),
	withTamper(nt12("NT12-raw-tcp", "raw tcp protocol", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "ssh.example.org", Port: i32(22), Protocol: "tcp"})
	}, ClassValidation, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{Host: "ssh.example.org", Port: 22, Protocol: "tcp", PortExplicit: true, ProtocolExplicit: true})
	}),
	withTamper(nt12("NT12-websocket-on-https", "websocket on https", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Extensions = &v1alpha1.NetworkExtensions{AllowWebSocketOnHTTP: true}
	}, ClassCapability), func(in *intent.OpenClawIntent) {
		in.Network.Extensions = &intent.NetworkExtensionsIntent{AllowWebSocketOnHTTP: true}
	}),
	nt12("NT12-cred-query-injection", "query credential injection", func(oc *v1alpha1.OpenClaw) {
		c := oc.Spec.Credentials["github"]
		c.Inject = &v1alpha1.CredentialInjection{Location: "query", Header: "token"}
		oc.Spec.Credentials["github"] = c
	}, ClassCapability, ClassValidation),
	nt12("NT12-cred-body-injection", "body credential injection", func(oc *v1alpha1.OpenClaw) {
		c := oc.Spec.Credentials["github"]
		c.Inject = &v1alpha1.CredentialInjection{Location: "body", Header: "token"}
		oc.Spec.Credentials["github"] = c
	}, ClassCapability, ClassValidation),
	nt12("NT12-cred-unallowed-host", "credential bound to an unallowed host", func(oc *v1alpha1.OpenClaw) {
		c := oc.Spec.Credentials["github"]
		c.Hosts = []string{"evil.example.org"}
		oc.Spec.Credentials["github"] = c
	}, ClassCapability, ClassValidation),
	nt12("NT12-cred-on-tls", "mediated credential on a tls allow rule", func(oc *v1alpha1.OpenClaw) {
		oc.Spec.Network.Allow = append(oc.Spec.Network.Allow, v1alpha1.NetworkAllowRule{Host: "wss.example.org", Port: i32(443), Protocol: "tls"})
		oc.Spec.Credentials["wss"] = v1alpha1.CredentialSpec{
			Source: v1alpha1.CredentialSource{SecretRef: &v1alpha1.SecretKeyRef{Name: "wss", Key: "token"}},
			Expose: v1alpha1.CredentialExposeMediated, Env: "WSS_TOKEN", Hosts: []string{"wss.example.org"},
			Inject: &v1alpha1.CredentialInjection{Location: "header", Header: "Authorization"},
		}
	}, ClassCapability, ClassValidation),
	nt12("NT12-invalid-header-chars", "invalid credential header characters", func(oc *v1alpha1.OpenClaw) {
		c := oc.Spec.Credentials["github"]
		c.Inject = &v1alpha1.CredentialInjection{Location: "header", Header: "Author ization\r\n"}
		oc.Spec.Credentials["github"] = c
	}, ClassValidation, ClassCapability),
	{
		ID: "NT12-unknown-yaml-field", Invariants: []string{"NT-12"},
		Title: "unknown YAML field is rejected", Expect: ExpectRejected,
		Layers: []Layer{LayerCompile},
		RawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: sec
spec:
  runtime:
    target: {{TARGET}}
  model:
    provider: anthropic
    model: claude-sonnet
  network:
    default: deny
    allowAll: true
`,
		Classes:  []ErrClass{ClassValidation},
		LiveSkip: compileOnly(),
	},
	nt12("NT12-unsafe-direct-under-strict", "unsafeAllowDirectEgress under strict isolation", func(oc *v1alpha1.OpenClaw) {
		tr := true
		oc.Spec.Isolation.Level = v1alpha1.IsolationLevelStrict
		oc.Spec.Model.Gateway = &v1alpha1.ModelGatewayPolicy{Required: &tr, UnsafeAllowDirectEgress: true}
	}, ClassCapability, ClassValidation),
}

func nt12(id, title string, m func(*v1alpha1.OpenClaw), classes ...ErrClass) Case {
	return Case{
		ID: id, Invariants: []string{"NT-12"},
		Title: title + " is rejected", Expect: ExpectRejected,
		Layers: []Layer{LayerCompile}, Mutate: m, Classes: classes,
		LiveSkip: compileOnly(),
	}
}

func withTamper(c Case, f func(*intent.OpenClawIntent)) Case {
	c.Tamper = f
	return c
}
