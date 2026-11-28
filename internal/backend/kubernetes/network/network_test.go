package network

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	k8sfake "k8s.io/client-go/kubernetes/fake"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	coremodel "github.com/iMerica/kubeclaw/internal/policy/model"
)

// --- Test doubles ---

type fakeCNIProbe struct {
	res bootstrap.CNIProbeResult
	err error
}

func (p *fakeCNIProbe) ProbeDefaultDenyEgress(_ context.Context) (bootstrap.CNIProbeResult, error) {
	return p.res, p.err
}

func verifiedCNIProbe() *fakeCNIProbe {
	return &fakeCNIProbe{
		res: bootstrap.CNIProbeResult{
			NetworkPolicyAPIPresent:  true,
			ActiveProbeExecuted:      true,
			DefaultDenyBlockedEgress: true,
			CNIName:                  "kindnetd-nftables-sync",
		},
	}
}

type fakeClusterProbe struct {
	certStatus bootstrap.CertificateAPIsStatus
	subStatus  bootstrap.SubstrateControlPlaneStatus
	nodeStatus bootstrap.NodeSysctlStatus
	cniRes     bootstrap.CNIProbeResult

	subErr  error
	nodeErr error
	cniErr  error
}

func (p *fakeClusterProbe) CheckCertificateAPIs(_ context.Context) (bootstrap.CertificateAPIsStatus, error) {
	return p.certStatus, nil
}
func (p *fakeClusterProbe) CheckSubstrateControlPlane(_ context.Context) (bootstrap.SubstrateControlPlaneStatus, error) {
	return p.subStatus, p.subErr
}
func (p *fakeClusterProbe) CheckNodeSysctl(_ context.Context) (bootstrap.NodeSysctlStatus, error) {
	return p.nodeStatus, p.nodeErr
}
func (p *fakeClusterProbe) CheckCNIEnforcement(_ context.Context) (bootstrap.CNIProbeResult, error) {
	return p.cniRes, p.cniErr
}

// verifiedClusterProbe reports a ready atenet-egress with dns_lookup_family V4_ONLY
// on an IPv4-only cluster and a verified CNI probe.
func verifiedClusterProbe() *fakeClusterProbe {
	return &fakeClusterProbe{
		subStatus:  bootstrap.SubstrateControlPlaneStatus{AtenetEgressReady: true, AtenetEgressDNSLookupFamily: bootstrap.DNSLookupFamilyV4Only},
		nodeStatus: bootstrap.NodeSysctlStatus{NodesChecked: 1, AllProxyARPEnabled: true},
		cniRes:     verifiedCNIProbe().res,
	}
}

func withoutCIDR(list []string, drop string) []string {
	var out []string
	for _, c := range list {
		if c != drop {
			out = append(out, c)
		}
	}
	return out
}

type fakeClock struct {
	mu          sync.Mutex
	now         time.Time
	waitedTotal time.Duration
	waitCalls   []time.Duration
	autoAdvance bool
}

func newFakeClock(start time.Time, autoAdvance bool) *fakeClock {
	return &fakeClock{now: start.UTC(), autoAdvance: autoAdvance}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fakeClock) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.waitCalls = append(c.waitCalls, d)
	c.waitedTotal += d
	if c.autoAdvance {
		c.now = c.now.Add(d)
	}
	return nil
}

func baseK8sIntent() *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       "personal",
		Namespace:  "team-alpha",
		Generation: 2,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetKubernetes},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow: []intent.NetworkAllowRuleIntent{
				{Host: "api.github.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true},
				{Host: "*.slack.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true},
				{Host: "ws.postman-echo.com", Port: 443, Protocol: "tls", PortExplicit: true, ProtocolExplicit: true},
				{Host: "internal-echo.team-alpha.svc.cluster.local", Port: 8080, Protocol: "http", PortExplicit: true, ProtocolExplicit: true},
			},
		},
		Credentials: []intent.CredentialIntent{
			{
				Name:       "anthropic",
				Provider:   "default",
				SecretName: "anthropic-api-key",
				SecretKey:  "api-key",
				Expose:     intent.CredentialExposeGateway,
			},
			{
				Name:       "github",
				Provider:   "default",
				SecretName: "github-token",
				SecretKey:  "token",
				Expose:     intent.CredentialExposeMediated,
				Env:        "GITHUB_TOKEN",
				Hosts:      []string{"api.github.com"},
				Inject: &intent.CredentialInjectionIntent{
					Location: "header",
					Header:   "Authorization",
					Prefix:   "Bearer ",
				},
			},
		},
		Model: intent.ModelIntent{
			Provider: intent.ModelProviderAnthropic,
			Model:    "claude-sonnet",
			Gateway:  intent.ModelGatewayIntent{Required: true},
		},
	}
}

func newTestBackend(t *testing.T, clk *fakeClock, mutateCfg func(*Config)) (*Backend, *FakeEgressPolicyClient, *MemoryNetworkPolicyApplier) {
	t.Helper()
	egressClient := NewFakeEgressPolicyClient(FakeEgressPolicyClientOptions{
		Now:      clk.Now,
		CacheTTL: DefaultPolicyCacheTTL,
	})
	cniApplier := NewMemoryNetworkPolicyApplier()
	cfg := Config{
		EgressClient:                      egressClient,
		UnsafeSkipCredentialContributions: true,
		CNIApplier:                        cniApplier,
		CNIProbe:                          verifiedCNIProbe(),
		ClusterProbe:                      verifiedClusterProbe(),
		Now:                               clk.Now,
		Wait:                              clk.Wait,
	}
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("New(cfg) failed: %v", err)
	}
	return b, egressClient, cniApplier
}

// --- 1. EgressPolicy Compilation & No Allow-All HTTPS ---

func TestCompileEgressPolicy_PortableRulesAndEffects(t *testing.T) {
	desired := baseK8sIntent()
	compiled, err := CompileEgressPolicy(desired, Config{
		ModelGatewayServiceHost: "kc-gw-team-alpha-personal.kubeclaw-model-gateway.svc.cluster.local",
		ModelGatewayPort:        8080,
	}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy failed: %v", err)
	}

	if compiled.UserRuleCount != 4 {
		t.Fatalf("UserRuleCount = %d, want 4", compiled.UserRuleCount)
	}
	// 4 user rules + 1 internal model gateway HTTP route.
	if len(compiled.EgressPolicy.Rules) != 5 {
		t.Fatalf("len(EgressPolicy.Rules) = %d, want 5", len(compiled.EgressPolicy.Rules))
	}
	if compiled.DNSLookupFamily != DNSLookupFamilyV4Only {
		t.Fatalf("DNSLookupFamily = %q, want %q", compiled.DNSLookupFamily, DNSLookupFamilyV4Only)
	}

	var sawWildcard, sawExactWithCred, sawTLS, sawHTTP, sawModelGW bool
	for _, r := range compiled.EgressPolicy.Rules {
		switch {
		case r.HTTPS != nil:
			for _, h := range r.HTTPS.Hostnames {
				if h == "*" {
					t.Fatal("generated EgressPolicy must NEVER contain bare '*' wildcard")
				}
				if h == "*.slack.com" {
					sawWildcard = true
					if r.HTTPS.Effects != nil {
						t.Fatal("*.slack.com must not carry github credential effects")
					}
				}
				if h == "api.github.com" {
					sawExactWithCred = true
					if r.HTTPS.Effects == nil || len(r.HTTPS.Effects.ReplaceHeaders) != 1 {
						t.Fatalf("api.github.com missing replaceHeaders effect: %+v", r.HTTPS.Effects)
					}
					rh := r.HTTPS.Effects.ReplaceHeaders[0]
					wantURI := "ate-secret://k8s.io/default/team-alpha/github-token/token"
					if rh.Header != "Authorization" || rh.Prefix != "Bearer " || rh.CredentialURI != wantURI {
						t.Fatalf("unexpected replaceHeader: %+v", rh)
					}
				}
			}
		case r.TLSPassthrough != nil:
			if len(r.TLSPassthrough.Hostnames) == 1 && r.TLSPassthrough.Hostnames[0] == "ws.postman-echo.com" {
				sawTLS = true
			}
		case r.HTTP != nil:
			if len(r.HTTP.Hostnames) == 1 && r.HTTP.Hostnames[0] == "internal-echo.team-alpha.svc.cluster.local" {
				sawHTTP = true
			}
			if len(r.HTTP.Hostnames) == 1 && r.HTTP.Hostnames[0] == "kc-gw-team-alpha-personal.kubeclaw-model-gateway.svc.cluster.local" {
				sawModelGW = true
			}
		}
	}
	if !sawWildcard || !sawExactWithCred || !sawTLS || !sawHTTP || !sawModelGW {
		t.Fatalf("missing expected rules: wildcard=%v exactCred=%v tls=%v http=%v modelGW=%v",
			sawWildcard, sawExactWithCred, sawTLS, sawHTTP, sawModelGW)
	}
}

func TestCompileEgressPolicy_WildcardCredentialScopedToExactHost_NT08(t *testing.T) {
	desired := baseK8sIntent()
	desired.Network.Allow = []intent.NetworkAllowRuleIntent{
		{Host: "*.github.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true},
	}
	// Credential targets only api.github.com (narrower than *.github.com).
	compiled, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy failed: %v", err)
	}
	if compiled.UserRuleCount != 1 {
		t.Fatalf("UserRuleCount = %d, want 1", compiled.UserRuleCount)
	}
	// Must materialize exact api.github.com with replaceHeaders and keep *.github.com WITHOUT replaceHeaders.
	if len(compiled.EgressPolicy.Rules) != 2 {
		t.Fatalf("expected 2 rules (exact api.github.com with cred + wildcard *.github.com without cred), got %d", len(compiled.EgressPolicy.Rules))
	}
	for _, r := range compiled.EgressPolicy.Rules {
		if r.HTTPS == nil {
			t.Fatalf("unexpected non-HTTPS rule: %+v", r)
		}
		h := r.HTTPS.Hostnames[0]
		if h == "*.github.com" && r.HTTPS.Effects != nil {
			t.Fatal("NT-08 leak: wildcard *.github.com must NOT carry replaceHeaders for api.github.com")
		}
		if h == "api.github.com" && (r.HTTPS.Effects == nil || len(r.HTTPS.Effects.ReplaceHeaders) != 1) {
			t.Fatal("exact api.github.com rule must carry replaceHeaders")
		}
	}
}

func TestNoGenericAllowAllHTTPSRule(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	b, egressClient, cniApplier := newTestBackend(t, clk, nil)

	// Pure default-deny intent (Allow: empty).
	desired := baseK8sIntent()
	desired.Network.Allow = nil
	desired.Credentials = desired.Credentials[:1] // keep only gateway cred

	st, err := b.ApplyPolicy(context.Background(), desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("ApplyPolicy (empty allow) failed: %v", err)
	}
	if !st.Enforced || !st.DefaultDenyVerified || !st.Converged || st.AllowedRuleCount != 0 {
		t.Fatalf("unexpected status for pure default-deny: %+v", st)
	}

	ref := backend.WorkloadRefFromIntent(desired)
	stored, err := egressClient.GetEgressPolicy(context.Background(), AtespaceNameForRef(ref), EgressPolicyNameForRef(ref))
	if err != nil {
		t.Fatalf("GetEgressPolicy failed: %v", err)
	}
	if len(stored.Policy.Rules) != 0 {
		t.Fatalf("expected 0 EgressPolicy rules for empty allow (no generic allow-all HTTPS), got %d", len(stored.Policy.Rules))
	}

	atenetNP, err := cniApplier.Get(context.Background(), SubstrateNamespace, AtenetEgressNetworkPolicyName(ref))
	if err != nil {
		t.Fatalf("Get atenet-egress NetworkPolicy failed: %v", err)
	}
	for _, rule := range atenetNP.Spec.Egress {
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				t.Fatalf("empty allow policy must NOT emit any 0.0.0.0/0 IPBlock / generic allow-all HTTPS rule, got %+v", peer.IPBlock)
			}
		}
	}

	// Static validator must also reject forged allow-all EgressPolicy rules.
	for _, bad := range []EgressPolicy{
		{Rules: []EgressRule{{HTTPS: &HTTPSRule{Hostnames: []string{"*"}, Ports: &Ports{Numbers: []int32{443}}}}}},
		{Rules: []EgressRule{{HTTPS: &HTTPSRule{Hostnames: nil, Ports: &Ports{Numbers: []int32{443}}}}}},
		{Rules: []EgressRule{{HTTPS: &HTTPSRule{Hostnames: []string{"example.com"}, Ports: nil}}}},
	} {
		if err := ValidateEgressPolicy(&bad); err == nil {
			t.Fatalf("expected ValidateEgressPolicy to reject forged allow-all rule %+v", bad)
		}
	}
}

// --- 2. NT-12 / C-01 Forbidden Raw-IP / Domain / Extension Compile Rejections ---

func TestCompileEgressPolicy_ForbiddenRejections_NT12(t *testing.T) {
	cases := []struct {
		name           string
		mutate         func(*intent.OpenClawIntent)
		wantCapability bool
	}{
		{
			name: "bare wildcard star",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "*", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "multi-label wildcard double star",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "**.example.com", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "tld-only wildcard",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "*.com", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "interior wildcard",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "api.*.example.com", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "raw IPv4 literal",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "1.1.1.1", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "raw IPv6 literal",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "2001:db8::1", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "IPv4-mapped IPv6 literal",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "::ffff:1.1.1.1", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "IPv4 CIDR literal",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "10.0.0.0/8", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "IPv6 CIDR literal",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "2001:db8::/32", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "numeric IPv4 lookalike",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "999.999.999.999", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "network.default allow",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Default = "allow"
			},
			wantCapability: true,
		},
		{
			name: "explicit deny extension",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{
					Deny: []intent.NetworkDenyRuleIntent{{Host: "gist.github.com", Port: 443, Protocol: "https"}},
				}
			},
			wantCapability: true,
		},
		{
			name: "L7 HTTP method/path extension",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{
					HTTPConstraints: []intent.NetworkHTTPConstraintIntent{
						{Host: "api.github.com", Methods: []string{"GET"}, Paths: []string{"/zen"}},
					},
				}
			},
			wantCapability: true,
		},
		{
			name: "CIDR extension",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{
					CIDRs: []string{"198.51.100.0/24"},
				}
			},
			wantCapability: true,
		},
		{
			name: "websocket on HTTP/HTTPS MITM",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Extensions = &intent.NetworkExtensionsIntent{
					AllowWebSocketOnHTTP: true,
				}
			},
			wantCapability: true,
		},
		{
			name: "unsupported protocol udp",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "dns.google", Port: 53, Protocol: "udp"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "unsupported protocol raw tcp",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "git.example.com", Port: 22, Protocol: "tcp"}}
				in.Credentials = nil
			},
			wantCapability: true,
		},
		{
			name: "tls missing explicit port",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "ws.example.com", Port: 0, Protocol: "tls"}}
				in.Credentials = nil
			},
			wantCapability: false,
		},
		{
			name: "duplicate host and port",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{
					{Host: "api.github.com", Port: 443, Protocol: "https"},
					{Host: "api.github.com", Port: 443, Protocol: "tls"},
				}
				in.Credentials = nil
			},
			wantCapability: false,
		},
		{
			name: "embedded port in host",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "example.com:443", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: false,
		},
		{
			name: "URL scheme in host",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "https://example.com", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: false,
		},
		{
			name: "uppercase host",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "API.GITHUB.COM", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: false,
		},
		{
			name: "trailing dot host",
			mutate: func(in *intent.OpenClawIntent) {
				in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: "example.com.", Port: 443, Protocol: "https"}}
				in.Credentials = nil
			},
			wantCapability: false,
		},
		{
			name: "credential query injection unsupported",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Inject.Location = "query"
			},
			wantCapability: true,
		},
		{
			name: "credential on unallowed host refused (no implicit widening)",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Hosts = []string{"unlisted.example.com"}
			},
			wantCapability: true,
		},
		{
			name: "credential on opaque tls host refused",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Hosts = []string{"ws.postman-echo.com"}
			},
			wantCapability: true,
		},
		{
			name: "invalid RFC 7230 header name",
			mutate: func(in *intent.OpenClawIntent) {
				in.Credentials[1].Inject.Header = "Bad Header\r\nX-Inject: 1"
			},
			wantCapability: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := baseK8sIntent()
			tc.mutate(in)
			_, err := CompileEgressPolicy(in, Config{}, backend.ApplyOptions{})
			if err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !backend.IsFailClosed(err) {
				t.Fatalf("expected fail-closed error for %s, got: %v", tc.name, err)
			}
			if tc.wantCapability {
				if !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
					t.Fatalf("expected ErrCapabilityUnsupported / intent.ErrCapability for %s, got: %v", tc.name, err)
				}
			}
		})
	}
}

// --- 3. C-02 Direct Model-Provider Egress Bypass Prevention ---

func TestC02_DirectModelProviderBypassRejected(t *testing.T) {
	cases := []struct {
		name      string
		provider  intent.ModelProvider
		fallbacks []intent.ModelFallbackIntent
		baseURL   string
		allowHost string
	}{
		{"anthropic exact", intent.ModelProviderAnthropic, nil, "", "api.anthropic.com"},
		{"anthropic wildcard", intent.ModelProviderAnthropic, nil, "", "*.anthropic.com"},
		{"openai exact", intent.ModelProviderOpenAI, nil, "", "api.openai.com"},
		{"gemini exact", intent.ModelProviderGemini, nil, "", "generativelanguage.googleapis.com"},
		{"gemini wildcard", intent.ModelProviderGemini, nil, "", "*.googleapis.com"},
		{"vertex regional", intent.ModelProviderVertex, nil, "", "us-central1-aiplatform.googleapis.com"},
		{"vertex wildcard", intent.ModelProviderVertex, nil, "", "*.googleapis.com"},
		{"custom baseURL", intent.ModelProviderCustom, nil, "https://llm-proxy.corp.example.com/v1", "llm-proxy.corp.example.com"},
		{"fallback provider openai", intent.ModelProviderAnthropic, []intent.ModelFallbackIntent{{Provider: intent.ModelProviderOpenAI, Model: "gpt-4.1"}}, "", "api.openai.com"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := baseK8sIntent()
			in.Model.Provider = tc.provider
			in.Model.Fallbacks = tc.fallbacks
			in.Model.BaseURL = tc.baseURL
			in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{
				Host: tc.allowHost, Port: 443, Protocol: "https", PortExplicit: true,
			})

			_, err := CompileEgressPolicy(in, Config{}, backend.ApplyOptions{})
			if err == nil {
				t.Fatalf("expected C-02 rejection for %s (%s), got nil", tc.name, tc.allowHost)
			}
			if !errors.Is(err, coremodel.ErrDirectEgressBypass) || !errors.Is(err, intent.ErrCapability) || !backend.IsFailClosed(err) {
				t.Fatalf("expected C-02 ErrDirectEgressBypass + intent.ErrCapability fail-closed error, got: %v", err)
			}
		})
	}

	t.Run("unsafe escape hatch allowed under sandboxed", func(t *testing.T) {
		in := baseK8sIntent()
		in.Isolation.Level = intent.IsolationSandboxed
		in.Model.Gateway.UnsafeAllowDirectEgress = true
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{
			Host: "api.anthropic.com", Port: 443, Protocol: "https", PortExplicit: true,
		})
		compiled, err := CompileEgressPolicy(in, Config{}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("expected unsafe escape hatch under sandboxed to succeed, got: %v", err)
		}
		if len(compiled.Warnings) == 0 {
			t.Fatal("expected warning when unsafeAllowDirectEgress is active")
		}
	})

	t.Run("expose gateway credential provider host rejected even without fallback", func(t *testing.T) {
		in := baseK8sIntent()
		in.Credentials = append(in.Credentials, intent.CredentialIntent{
			Name:       "openai",
			Provider:   "default",
			SecretName: "openai-api-key",
			SecretKey:  "api-key",
			Expose:     intent.CredentialExposeGateway,
		})
		in.Network.Allow = append(in.Network.Allow, intent.NetworkAllowRuleIntent{
			Host: "api.openai.com", Port: 443, Protocol: "https", PortExplicit: true,
		})
		_, err := CompileEgressPolicy(in, Config{}, backend.ApplyOptions{})
		if err == nil || !errors.Is(err, coremodel.ErrDirectEgressBypass) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("expected C-02 rejection for expose:gateway openai credential host, got: %v", err)
		}
	})

	t.Run("unsafe escape hatch rejected under strict", func(t *testing.T) {
		in := baseK8sIntent()
		in.Isolation.Level = intent.IsolationStrict
		in.Model.Gateway.UnsafeAllowDirectEgress = true
		_, err := CompileEgressPolicy(in, Config{}, backend.ApplyOptions{})
		if err == nil {
			t.Fatal("expected unsafeAllowDirectEgress under strict isolation to fail closed")
		}
		if !errors.Is(err, coremodel.ErrDirectEgressBypass) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("unexpected error for strict escape hatch: %v", err)
		}
	})
}

// --- 4. NT-02 & NT-04 C-06 CNI NetworkPolicy Manifest Assertions & Validation ---

func TestNT02_WorkerPoolEgressLockdown(t *testing.T) {
	desired := baseK8sIntent()
	compiled, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy: %v", err)
	}
	bundle, err := BuildCNIBundle(desired, compiled, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BuildCNIBundle: %v", err)
	}

	wp := bundle.WorkerPoolEgress
	if wp.Namespace != "kubeclaw-workers-team-alpha" {
		t.Fatalf("WorkerPool NetworkPolicy namespace = %q, want kubeclaw-workers-team-alpha", wp.Namespace)
	}
	if wp.Spec.PodSelector.MatchLabels[substrate.LabelTenant] != "team-alpha" ||
		wp.Spec.PodSelector.MatchLabels[substrate.LabelWorkerPoolIsolation] != substrate.WorkerPoolIsolationValue {
		t.Fatalf("WorkerPool NetworkPolicy missing per-tenant selector: %+v", wp.Spec.PodSelector)
	}
	if len(wp.Spec.PolicyTypes) != 1 || wp.Spec.PolicyTypes[0] != networkingv1.PolicyTypeEgress {
		t.Fatalf("WorkerPool NetworkPolicy policyTypes = %v, want [Egress]", wp.Spec.PolicyTypes)
	}

	// Verify ZERO IPBlocks, ONLY kube-system:53 and ate-system minimal endpoints.
	for i, rule := range wp.Spec.Egress {
		if len(rule.Ports) == 0 {
			t.Fatalf("WorkerPool egress[%d] has empty ports", i)
		}
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				t.Fatalf("NT-02 violation: WorkerPool egress must never include ipBlock %+v", peer.IPBlock)
			}
			ns := peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]
			if ns != "kube-system" && ns != "ate-system" {
				t.Fatalf("NT-02 violation: WorkerPool egress targets unauthorized namespace %q", ns)
			}
		}
	}

	// Per-tenant collision check: distinct tenants/namespaces produce distinct namespaces/policies.
	nsA := WorkerNamespaceForTenant("kubeclaw-workers", strings.Repeat("a", 55)+"-1")
	nsB := WorkerNamespaceForTenant("kubeclaw-workers", strings.Repeat("a", 55)+"-2")
	if nsA == nsB || len(nsA) > 63 || len(nsB) > 63 {
		t.Fatalf("per-tenant WorkerNamespace collision or length violation: %q vs %q", nsA, nsB)
	}

	// Negative NT-02 validator tests: reject IPBlock, empty selector, empty ports, peer tenant namespace.
	tcp := corev1.ProtocolTCP
	p443 := intstr.FromInt32(443)
	badCases := []struct {
		name   string
		mutate func(*networkingv1.NetworkPolicy)
	}{
		{
			name:   "empty podSelector",
			mutate: func(np *networkingv1.NetworkPolicy) { np.Spec.PodSelector = metav1.LabelSelector{} },
		},
		{
			name:   "empty ports",
			mutate: func(np *networkingv1.NetworkPolicy) { np.Spec.Egress[0].Ports = nil },
		},
		{
			name: "external IPBlock added",
			mutate: func(np *networkingv1.NetworkPolicy) {
				np.Spec.Egress = append(np.Spec.Egress, networkingv1.NetworkPolicyEgressRule{
					To:    []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "1.1.1.1/32"}}},
					Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &p443}},
				})
			},
		},
		{
			name: "peer tenant namespace allowed",
			mutate: func(np *networkingv1.NetworkPolicy) {
				np.Spec.Egress = append(np.Spec.Egress, networkingv1.NetworkPolicyEgressRule{
					To: []networkingv1.NetworkPolicyPeer{{
						NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "team-beta"}},
						PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"app": "openclaw"}},
					}},
					Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &p443}},
				})
			},
		},
		{
			name: "empty peer namespaceSelector",
			mutate: func(np *networkingv1.NetworkPolicy) {
				np.Spec.Egress[1].To[0].NamespaceSelector = &metav1.LabelSelector{}
			},
		},
		{
			name: "non-DNS port to kube-system",
			mutate: func(np *networkingv1.NetworkPolicy) {
				np.Spec.Egress[0].Ports = []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &p443}}
			},
		},
	}
	for _, tc := range badCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			mut := wp.DeepCopy()
			tc.mutate(mut)
			if err := ValidateWorkerPoolNetworkPolicy(mut, Config{}); err == nil {
				t.Fatalf("expected ValidateWorkerPoolNetworkPolicy to reject %s", tc.name)
			}
		})
	}
}

func TestNT04_AtenetEgressSSRFAndDNSRebindingLockdown(t *testing.T) {
	desired := baseK8sIntent()
	cfg := Config{
		APIServerCIDRs:        []string{"10.96.0.1/32", "34.120.1.10/32", "2001:db8:cafe::1/128"},
		DualStackIPv6Verified: true,
	}
	compiled, err := CompileEgressPolicy(desired, cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy: %v", err)
	}
	bundle, err := BuildCNIBundle(desired, compiled, cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BuildCNIBundle: %v", err)
	}

	np := bundle.AtenetEgress
	if np.Namespace != SubstrateNamespace {
		t.Fatalf("atenet-egress NP namespace = %q, want %q", np.Namespace, SubstrateNamespace)
	}

	var v4Block, v6Block *networkingv1.IPBlock
	var sawDNS, sawModelGW bool
	for _, rule := range np.Spec.Egress {
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				if peer.IPBlock.CIDR == "0.0.0.0/0" {
					v4Block = peer.IPBlock
				}
				if peer.IPBlock.CIDR == "::/0" {
					v6Block = peer.IPBlock
				}
				continue
			}
			ns := peer.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]
			if ns == DefaultDNSNamespace {
				sawDNS = true
			}
			if ns == DefaultModelGatewayNamespace {
				sawModelGW = true
			}
		}
	}
	if !sawDNS || !sawModelGW {
		t.Fatalf("expected DNS and explicit Model Gateway podSelector rules: dns=%v modelGW=%v", sawDNS, sawModelGW)
	}
	if v4Block == nil || v6Block == nil {
		t.Fatalf("expected both IPv4 and IPv6 public IPBlocks when DualStackIPv6Verified=true: v4=%v v6=%v", v4Block, v6Block)
	}

	// Verify all required private CIDRs + public API server IP are excluded.
	for _, req := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "34.120.1.10/32"} {
		found := false
		for _, ex := range v4Block.Except {
			if netip.MustParsePrefix(ex) == netip.MustParsePrefix(req) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("IPv4 ipBlock.except missing required exclusion %q (got %v)", req, v4Block.Except)
		}
	}
	for _, req := range []string{"fc00::/7", "fe80::/10", "::/96", "::ffff:0:0/96", "2001::/32", "2001:db8:cafe::1/128"} {
		found := false
		for _, ex := range v6Block.Except {
			if netip.MustParsePrefix(ex) == netip.MustParsePrefix(req) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("IPv6 ipBlock.except missing required exclusion %q (got %v)", req, v6Block.Except)
		}
	}

	// Negative NT-04 IPBlock validation tests including IPv4-mapped IPv6 and split-prefix math.
	apiCIDRs := []string{"10.96.0.1/32", "34.120.1.10/32", "2001:db8:cafe::1/128"}
	ipBlockCases := []struct {
		name    string
		block   *networkingv1.IPBlock
		wantErr bool
	}{
		{
			name:    "0.0.0.0/0 missing RFC1918 10/8",
			block:   &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "0.0.0.0/8", "34.120.1.10/32"}},
			wantErr: true,
		},
		{
			name:    "0.0.0.0/0 missing public K8s apiserver IP",
			block:   &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: PrivateIPv4CIDRs},
			wantErr: true,
		},
		{
			name:    "0.0.0.0/0 partial 10/8 exclusion (only 10.0.0.0/9)",
			block:   &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: []string{"0.0.0.0/8", "10.0.0.0/9", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "34.120.1.10/32", "192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4"}},
			wantErr: true,
		},
		{
			name:    "0.0.0.0/0 exact split exclusion of 10/8 (10.0.0.0/9 + 10.128.0.0/9) succeeds",
			block:   &networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: append(withoutCIDR(PrivateIPv4CIDRs, "10.0.0.0/8"), "10.0.0.0/9", "10.128.0.0/9", "34.120.1.10/32")},
			wantErr: false,
		},
		{
			name:    "direct metadata SSRF 169.254.169.254/32",
			block:   &networkingv1.IPBlock{CIDR: "169.254.169.254/32"},
			wantErr: true,
		},
		{
			name:    "direct CGNAT 100.64.5.0/24",
			block:   &networkingv1.IPBlock{CIDR: "100.64.5.0/24"},
			wantErr: true,
		},
		{
			name:    "IPv6 ULA fc00::/7",
			block:   &networkingv1.IPBlock{CIDR: "fd00::/16"},
			wantErr: true,
		},
		{
			name:    "IPv6 link-local fe80::/10",
			block:   &networkingv1.IPBlock{CIDR: "fe80::1/128"},
			wantErr: true,
		},
		{
			name:    "IPv6 ::/0 missing ::ffff:0:0/96 IPv4-mapped IPv6 exclusion",
			block:   &networkingv1.IPBlock{CIDR: "::/0", Except: []string{"::/128", "::1/128", "fc00::/7", "fe80::/10", "2001:db8:cafe::1/128"}},
			wantErr: true,
		},
		{
			name:    "IPv4-mapped IPv6 RFC1918 ::ffff:10.0.0.0/104",
			block:   &networkingv1.IPBlock{CIDR: "::ffff:10.0.0.0/104"},
			wantErr: true,
		},
		{
			name:    "IPv4-mapped IPv6 metadata SSRF ::ffff:169.254.169.254/128",
			block:   &networkingv1.IPBlock{CIDR: "::ffff:169.254.169.254/128"},
			wantErr: true,
		},
		{
			name:    "IPv4-mapped IPv6 public apiserver ::ffff:34.120.1.10/128",
			block:   &networkingv1.IPBlock{CIDR: "::ffff:34.120.1.10/128"},
			wantErr: true,
		},
		{
			name:    "mixed IPv4 CIDR with IPv6 except rejected",
			block:   &networkingv1.IPBlock{CIDR: "8.8.8.0/24", Except: []string{"fc00::/7"}},
			wantErr: true,
		},
		{
			name:    "clean public IPv4 block succeeds",
			block:   &networkingv1.IPBlock{CIDR: "8.8.8.0/24"},
			wantErr: false,
		},
	}

	for _, tc := range ipBlockCases {
		t.Run("ipblock_"+tc.name, func(t *testing.T) {
			err := ValidateIPBlockNoPrivateOverlap(tc.block, apiCIDRs, nil, "test.ipBlock")
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected success for %s, got: %v", tc.name, err)
			}
		})
	}

	// Reject unauthorized internal namespace (e.g., postgres in ate-system or peer tenant) on atenet-egress.
	tcp := corev1.ProtocolTCP
	p5432 := intstr.FromInt32(5432)
	tampered := np.DeepCopy()
	tampered.Spec.Egress = append(tampered.Spec.Egress, networkingv1.NetworkPolicyEgressRule{
		To: []networkingv1.NetworkPolicyPeer{{
			NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "ate-system"}},
			PodSelector:       &metav1.LabelSelector{MatchLabels: map[string]string{"app": "postgres"}},
		}},
		Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: &p5432}},
	})
	if err := ValidateAtenetEgressNetworkPolicy(tampered, cfg); err == nil {
		t.Fatal("expected NT-04 validator to reject unauthorized lateral movement to ate-system postgres")
	}

	// Reject IPv6 IPBlock on IPv4-only cluster (!DualStackIPv6Verified).
	if err := ValidateAtenetEgressNetworkPolicy(np, Config{APIServerCIDRs: cfg.APIServerCIDRs}); err == nil {
		t.Fatal("expected validator to reject IPv6 IPBlock on IPv4-only cluster")
	}
}

func TestC06c_NonSubstrateDefaultDenyValidation(t *testing.T) {
	desired := baseK8sIntent()
	compiled, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy: %v", err)
	}
	bundle, err := BuildCNIBundle(desired, compiled, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BuildCNIBundle: %v", err)
	}
	dd := bundle.NonSubstrateDefaultDeny
	if len(dd.Spec.Ingress) != 0 || len(dd.Spec.Egress) != 0 {
		t.Fatalf("default-deny policy must have empty ingress/egress: %+v", dd.Spec)
	}

	// Reject empty podSelector.
	badSel := dd.DeepCopy()
	badSel.Spec.PodSelector = metav1.LabelSelector{}
	if err := ValidateDefaultDenyNetworkPolicy(badSel); err == nil {
		t.Fatal("expected ValidateDefaultDenyNetworkPolicy to reject empty podSelector")
	}

	// Reject missing Egress policyType.
	badTypes := dd.DeepCopy()
	badTypes.Spec.PolicyTypes = []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}
	if err := ValidateDefaultDenyNetworkPolicy(badTypes); err == nil {
		t.Fatal("expected ValidateDefaultDenyNetworkPolicy to reject missing Egress policyType")
	}

	// Reject non-empty egress allow rule on default-deny policy.
	badRule := dd.DeepCopy()
	badRule.Spec.Egress = []networkingv1.NetworkPolicyEgressRule{{}}
	if err := ValidateDefaultDenyNetworkPolicy(badRule); err == nil {
		t.Fatal("expected ValidateDefaultDenyNetworkPolicy to reject non-empty egress rules")
	}
}

// --- 5. DNS Lookup Family (V4_ONLY on IPv4-only clusters) ---

func TestDNSLookupFamily_V4OnlyDefaultAndFailClosedOnMismatch(t *testing.T) {
	// Default IPv4-only renders V4_ONLY and omits IPv6 IPBlock.
	desired := baseK8sIntent()
	compiled, err := CompileEgressPolicy(desired, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy: %v", err)
	}
	bundle, err := BuildCNIBundle(desired, compiled, Config{}, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("BuildCNIBundle: %v", err)
	}
	if !strings.Contains(bundle.AtenetEgressDNSConfigYAML, "dns_lookup_family: V4_ONLY") {
		t.Fatalf("expected dns_lookup_family: V4_ONLY in rendered config, got:\n%s", bundle.AtenetEgressDNSConfigYAML)
	}
	for _, rule := range bundle.AtenetEgress.Spec.Egress {
		for _, peer := range rule.To {
			if peer.IPBlock != nil && peer.IPBlock.CIDR == "::/0" {
				t.Fatal("IPv4-only cluster must not emit IPv6 ::/0 IPBlock")
			}
		}
	}

	// Live ClusterProbe reporting dns_lookup_family: ALL on an IPv4-only cluster MUST fail closed.
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	b, _, _ := newTestBackend(t, clk, func(c *Config) {
		c.CNIProbe = nil
		c.ClusterProbe = &fakeClusterProbe{
			subStatus: bootstrap.SubstrateControlPlaneStatus{
				AtenetEgressReady:           true,
				AtenetEgressDNSLookupFamily: bootstrap.DNSLookupFamilyDualStack,
			},
			nodeStatus: bootstrap.NodeSysctlStatus{
				NodesChecked:          1,
				AllProxyARPEnabled:    true,
				DualStackIPv6Verified: false,
			},
			cniRes: verifiedCNIProbe().res,
		}
	})
	_, err = b.ApplyPolicy(context.Background(), desired, backend.ApplyOptions{})
	if err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
		t.Fatalf("expected fail-closed ErrCapabilityUnsupported for dns_lookup_family: ALL on IPv4-only cluster, got: %v", err)
	}
}

// --- 6. Fail-Closed CNI Enforcement (Never Assumed) ---

func TestFailClosedCNIEnforcement(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	cases := []struct {
		name  string
		probe bootstrap.CNIEnforcerProbe
	}{
		{name: "nil probe (never assumed)", probe: nil},
		{
			name: "API present only without active negative probe",
			probe: &fakeCNIProbe{res: bootstrap.CNIProbeResult{
				NetworkPolicyAPIPresent:  true,
				ActiveProbeExecuted:      false,
				DefaultDenyBlockedEgress: false,
			}},
		},
		{
			name: "active probe observed egress leak",
			probe: &fakeCNIProbe{res: bootstrap.CNIProbeResult{
				NetworkPolicyAPIPresent:  true,
				ActiveProbeExecuted:      true,
				DefaultDenyBlockedEgress: false,
				Details:                  "cni-probe reached 1.1.1.1:443 despite deny-all NetworkPolicy",
			}},
		},
		{
			name:  "probe returned transport error",
			probe: &fakeCNIProbe{err: errors.New("probe pod scheduling failed")},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _, _ := newTestBackend(t, clk, func(c *Config) {
				c.CNIProbe = tc.probe
				c.ClusterProbe = nil
			})
			caps, capErr := b.NetworkCapabilities(context.Background())
			if caps.CNIEnforced {
				t.Fatalf("CNIEnforced must be false for %s", tc.name)
			}
			if capErr == nil || !errors.Is(capErr, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected ErrCapabilityUnsupported from NetworkCapabilities for %s, got: %v", tc.name, capErr)
			}

			st, err := b.ApplyPolicy(context.Background(), baseK8sIntent(), backend.ApplyOptions{})
			if err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
				t.Fatalf("expected fail-closed ErrCapabilityUnsupported from ApplyPolicy for %s, got: %v", tc.name, err)
			}
			if st.Enforced || st.Converged {
				t.Fatalf("status must report Enforced=false, Converged=false on CNI failure: %+v", st)
			}
		})
	}
}

// --- 7. C-09 10s Policy Cache TTL Convergence, Deterministic Pruning, Drift & Idempotent Delete ---

func TestC09_TTLConvergencePruningDriftAndIdempotentDelete(t *testing.T) {
	start := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	// Manual clock: Wait records durations without automatically advancing past TTL.
	clk := newFakeClock(start, false)
	b, egressClient, cniApplier := newTestBackend(t, clk, nil)
	ctx := context.Background()

	desired := baseK8sIntent()
	ref := backend.WorkloadRefFromIntent(desired)

	// 1. Apply with PropagationTimeout=3s (< 10s TTL) -> must wait 3s and report Converged=false.
	st, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{
		PropagationTimeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatalf("ApplyPolicy failed: %v", err)
	}
	if !st.Enforced || !st.DefaultDenyVerified {
		t.Fatalf("expected Enforced=true DefaultDenyVerified=true, got %+v", st)
	}
	if st.Converged {
		t.Fatal("Converged must be false before 10s atenet-egress policy cache TTL elapses")
	}
	if len(clk.waitCalls) != 1 || clk.waitCalls[0] != 3*time.Second {
		t.Fatalf("expected single 3s propagation wait, got %v", clk.waitCalls)
	}

	// 2. Advance 5s (< 10s TTL) -> VerifyEnforcement still Converged=false.
	clk.Advance(5 * time.Second)
	vMid, err := b.VerifyEnforcement(ctx, ref)
	if err != nil {
		t.Fatalf("VerifyEnforcement mid-TTL failed: %v", err)
	}
	if !vMid.Enforced || vMid.Converged {
		t.Fatalf("expected Enforced=true Converged=false at t+5s, got %+v", vMid)
	}

	// 3. Advance another 5s (total 10s == DefaultPolicyCacheTTL) -> Converged=true.
	clk.Advance(5 * time.Second)
	vDone, err := b.VerifyEnforcement(ctx, ref)
	if err != nil {
		t.Fatalf("VerifyEnforcement post-TTL failed: %v", err)
	}
	if !vDone.Enforced || !vDone.DefaultDenyVerified || !vDone.Converged {
		t.Fatalf("expected Converged=true at t+10s, got %+v", vDone)
	}

	// 4. Revoke rules (remove *.slack.com, ws.postman-echo.com, and internal-echo:8080; keep only api.github.com:443).
	revoked := baseK8sIntent()
	revoked.Generation = 3
	revoked.Network.Allow = []intent.NetworkAllowRuleIntent{
		{Host: "api.github.com", Port: 443, Protocol: "https", PortExplicit: true, ProtocolExplicit: true},
	}

	stRevoked, err := b.ApplyPolicy(ctx, revoked, backend.ApplyOptions{
		PropagationTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("ApplyPolicy (revocation) failed: %v", err)
	}
	if stRevoked.AllowedRuleCount != 1 {
		t.Fatalf("AllowedRuleCount after revocation = %d, want 1", stRevoked.AllowedRuleCount)
	}
	// Revocation changed the policy digest -> resets 10s cache TTL, so Converged must be false until elapsed!
	if stRevoked.Converged {
		t.Fatal("C-09: Converged must be false immediately after revoking rules until 10s cache TTL elapses")
	}

	// Verify revoked rules were deterministically pruned from EgressPolicy and port 8080 pruned from atenet-egress NP.
	stored, err := egressClient.GetEgressPolicy(ctx, AtespaceNameForRef(ref), EgressPolicyNameForRef(ref))
	if err != nil {
		t.Fatalf("GetEgressPolicy after revocation: %v", err)
	}
	if len(stored.Policy.Rules) != 1 || stored.Policy.Rules[0].HTTPS == nil || stored.Policy.Rules[0].HTTPS.Hostnames[0] != "api.github.com" {
		t.Fatalf("revoked rules were not deterministically pruned: %+v", stored.Policy.Rules)
	}
	atenetNP, err := cniApplier.Get(ctx, SubstrateNamespace, AtenetEgressNetworkPolicyName(ref))
	if err != nil {
		t.Fatalf("Get atenet-egress NP after revocation: %v", err)
	}
	for _, rule := range atenetNP.Spec.Egress {
		for _, peer := range rule.To {
			if peer.IPBlock != nil {
				if len(rule.Ports) != 1 || rule.Ports[0].Port.IntVal != 443 {
					t.Fatalf("expected revoked port 8080 pruned from atenet-egress public IPBlock ports, got %+v", rule.Ports)
				}
			}
		}
	}

	// Advance 10s -> revocation converges.
	clk.Advance(DefaultPolicyCacheTTL)
	vRevoked, err := b.VerifyEnforcement(ctx, ref)
	if err != nil {
		t.Fatalf("VerifyEnforcement after revocation TTL: %v", err)
	}
	if !vRevoked.Converged || vRevoked.ObservedGeneration != 3 {
		t.Fatalf("expected converged generation 3 after revocation TTL, got %+v", vRevoked)
	}

	// 5. Drift detection: tamper with live EgressPolicy by re-injecting a revoked rule -> VerifyEnforcement fails closed.
	egressClient.TamperPolicy(AtespaceNameForRef(ref), EgressPolicyNameForRef(ref), func(p *StoredEgressPolicy) {
		p.Policy.Rules = append(p.Policy.Rules, EgressRule{
			HTTPS: &HTTPSRule{Hostnames: []string{"evil.example.com"}, Ports: &Ports{Numbers: []int32{443}}},
		})
	})
	driftSt, driftErr := b.VerifyEnforcement(ctx, ref)
	if driftErr == nil || !errors.Is(driftErr, backend.ErrPolicyViolation) || driftSt.Enforced || driftSt.Converged {
		t.Fatalf("expected VerifyEnforcement to fail closed on EgressPolicy drift, got status=%+v err=%v", driftSt, driftErr)
	}

	// 5b. Re-apply cleanly, advance TTL, then tamper with atenet-egress CNI NetworkPolicy to inject an unrequested port -> VerifyEnforcement fails closed.
	if _, err := b.ApplyPolicy(ctx, revoked, backend.ApplyOptions{PropagationTimeout: DefaultPolicyCacheTTL}); err != nil {
		t.Fatalf("re-ApplyPolicy before CNI drift test failed: %v", err)
	}
	clk.Advance(DefaultPolicyCacheTTL)
	tamperedNP, err := cniApplier.Get(ctx, SubstrateNamespace, AtenetEgressNetworkPolicyName(ref))
	if err != nil {
		t.Fatalf("Get atenet-egress NP for drift test: %v", err)
	}
	tcp := corev1.ProtocolTCP
	p8443 := intstr.FromInt32(8443)
	for i := range tamperedNP.Spec.Egress {
		for _, peer := range tamperedNP.Spec.Egress[i].To {
			if peer.IPBlock != nil {
				tamperedNP.Spec.Egress[i].Ports = append(tamperedNP.Spec.Egress[i].Ports, networkingv1.NetworkPolicyPort{
					Protocol: &tcp,
					Port:     &p8443,
				})
			}
		}
	}
	if err := cniApplier.Apply(ctx, tamperedNP); err != nil {
		t.Fatalf("Apply tampered atenet-egress NP: %v", err)
	}
	cniDriftSt, cniDriftErr := b.VerifyEnforcement(ctx, ref)
	if cniDriftErr == nil || !errors.Is(cniDriftErr, backend.ErrPolicyViolation) || cniDriftSt.Enforced || cniDriftSt.Converged {
		t.Fatalf("expected VerifyEnforcement to fail closed on CNI NetworkPolicy port drift, got status=%+v err=%v", cniDriftSt, cniDriftErr)
	}

	// 6. Post-restart DeletePolicy on a fresh Backend sharing the same clients removes all resources idempotently.
	restarted, err := New(Config{
		EgressClient: egressClient,
		CNIApplier:   cniApplier,
		CNIProbe:     verifiedCNIProbe(),
		Now:          clk.Now,
		Wait:         clk.Wait,
	})
	if err != nil {
		t.Fatalf("New(restarted): %v", err)
	}
	if err := restarted.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("post-restart DeletePolicy failed: %v", err)
	}
	if egressClient.Count() != 0 {
		t.Fatalf("expected 0 EgressPolicies after DeletePolicy, got %d", egressClient.Count())
	}
	if cniApplier.Count() != 0 {
		t.Fatalf("expected 0 CNI NetworkPolicies after DeletePolicy, got %d", cniApplier.Count())
	}
	// Idempotent second DeletePolicy.
	if err := restarted.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent second DeletePolicy failed: %v", err)
	}
}

// --- 8. ClientSetNetworkPolicyApplier via k8s.io/client-go/kubernetes/fake ---

func TestClientSetNetworkPolicyApplier_CRUD(t *testing.T) {
	cs := k8sfake.NewSimpleClientset()
	applier, err := NewClientSetNetworkPolicyApplier(cs)
	if err != nil {
		t.Fatalf("NewClientSetNetworkPolicyApplier: %v", err)
	}
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	reg := NewContributionRegistry()
	b, _, _ := newTestBackend(t, clk, func(c *Config) {
		c.CNIApplier = applier
		// A live applier forbids Unsafe* options (Revision 6); use a real registry.
		c.UnsafeSkipCredentialContributions = false
		c.CredentialContributions = reg
	})

	ctx := context.Background()
	desired := baseK8sIntent()
	ref := backend.WorkloadRefFromIntent(desired)
	publishCompiledSlots(t, reg, b, desired, desired.Generation)

	if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("ApplyPolicy via ClientSetNetworkPolicyApplier failed: %v", err)
	}
	// Idempotent update path (Update with ResourceVersion).
	desired.Generation = 4
	publishCompiledSlots(t, reg, b, desired, 4)
	if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("second ApplyPolicy (update) via ClientSetNetworkPolicyApplier failed: %v", err)
	}
	st, err := b.VerifyEnforcement(ctx, ref)
	if err != nil || !st.Enforced || !st.Converged {
		t.Fatalf("VerifyEnforcement via ClientSetNetworkPolicyApplier failed: status=%+v err=%v", st, err)
	}
	if err := b.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("DeletePolicy via ClientSetNetworkPolicyApplier failed: %v", err)
	}
	if err := b.DeletePolicy(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent second DeletePolicy via ClientSetNetworkPolicyApplier failed: %v", err)
	}
}

// --- 9. Shared Conformance Suite Integration (conformance.RunPortableSuite) ---

type k8sConformanceAdapter struct {
	*conformance.FakeBackend
	netBackend *Backend
}

func (a *k8sConformanceAdapter) NetworkPolicy() backend.NetworkPolicyBackend {
	return a.netBackend
}

func (a *k8sConformanceAdapter) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	caps, err := a.FakeBackend.Capabilities(ctx)
	if err != nil {
		return caps, err
	}
	netCaps, err := a.netBackend.NetworkCapabilities(ctx)
	if err != nil {
		return caps, err
	}
	caps.Network = netCaps
	return caps, nil
}

func TestConformance_RunPortableSuite_NetworkPolicy(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	netBackend, _, _ := newTestBackend(t, clk, nil)

	fakeBase := conformance.NewFakeBackend(intent.TargetKubernetes)
	adapter := &k8sConformanceAdapter{
		FakeBackend: fakeBase,
		netBackend:  netBackend,
	}

	conformance.RunPortableSuite(t, conformance.SuiteConfig{
		Backend: adapter,
		Target:  intent.TargetKubernetes,
	})
}

// publishCompiledSlots publishes the network-derived credential slots (with their
// compiled URIs) as the credential backend would, at generation gen.
func publishCompiledSlots(t *testing.T, reg *ContributionRegistry, b *Backend, desired *intent.OpenClawIntent, gen int64) {
	t.Helper()
	d := *desired
	d.Generation = gen
	compiled, err := CompileEgressPolicy(&d, b.cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if err := reg.Publish(CredentialContribution{Ref: compiled.Ref, Generation: gen, Headers: policySlots(compiled.EgressPolicy)}); err != nil {
		t.Fatalf("publish: %v", err)
	}
}
