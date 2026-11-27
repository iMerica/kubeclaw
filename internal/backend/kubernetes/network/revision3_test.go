package network

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// Revision 3 negative tests for the W4-P06 non-blocking items and the W4-P07
// cross-backend parity addendum.

func allowHTTPS(host string, port int32) intent.NetworkAllowRuleIntent {
	return intent.NetworkAllowRuleIntent{Host: host, Port: port, Protocol: "https", PortExplicit: true, ProtocolExplicit: true}
}

func allowTLS(host string, port int32) intent.NetworkAllowRuleIntent {
	return intent.NetworkAllowRuleIntent{Host: host, Port: port, Protocol: "tls", PortExplicit: true, ProtocolExplicit: true}
}

func mediatedCred(name, secret string, hosts ...string) intent.CredentialIntent {
	return intent.CredentialIntent{
		Name:       name,
		Provider:   "default",
		SecretName: secret,
		SecretKey:  "token",
		Expose:     intent.CredentialExposeMediated,
		Hosts:      hosts,
		Inject:     &intent.CredentialInjectionIntent{Location: "header", Header: "Authorization", Prefix: "Bearer "},
	}
}

// intentWith returns baseK8sIntent with the given allow rules and mediated credentials
// (the gateway credential is kept).
func intentWith(allow []intent.NetworkAllowRuleIntent, creds ...intent.CredentialIntent) *intent.OpenClawIntent {
	d := baseK8sIntent()
	d.Network.Allow = allow
	d.Credentials = append(d.Credentials[:1:1], creds...)
	return d
}

// --- Item 1: fail closed on production wiring ---

func TestRev3_1_NewRequiresLiveClients(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	egress := NewFakeEgressPolicyClient(FakeEgressPolicyClientOptions{Now: clk.Now})
	applier := NewMemoryNetworkPolicyApplier()
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"nil EgressClient", Config{CNIApplier: applier, CNIProbe: verifiedCNIProbe(), ClusterProbe: verifiedClusterProbe()}},
		{"nil CNIApplier", Config{EgressClient: egress, CNIProbe: verifiedCNIProbe(), ClusterProbe: verifiedClusterProbe()}},
		{"both nil", Config{CNIProbe: verifiedCNIProbe(), ClusterProbe: verifiedClusterProbe()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected fail-closed New for %s, got %v", tc.name, err)
			}
		})
	}
	if _, err := New(Config{UnsafeAllowInMemoryClients: true, CNIProbe: verifiedCNIProbe()}); err != nil {
		t.Fatalf("explicit UnsafeAllowInMemoryClients opt-in must succeed: %v", err)
	}
}

// --- Item 2: dns_lookup_family must be verified ---

func TestRev3_2_DNSLookupFamilyProbeRequired(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), true)
	ctx := context.Background()
	desired := baseK8sIntent()
	ref := backend.WorkloadRefFromIntent(desired)

	b, _, _ := newTestBackend(t, clk, func(c *Config) { c.ClusterProbe = nil })
	if _, err := b.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("ApplyPolicy without ClusterProbe must fail closed, got %v", err)
	}

	// Apply with the test-only opt-out, then remove it: VerifyEnforcement must fail closed.
	b2, _, _ := newTestBackend(t, clk, func(c *Config) {
		c.ClusterProbe = nil
		c.UnsafeSkipDNSLookupFamilyProbe = true
	})
	if _, err := b2.ApplyPolicy(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("ApplyPolicy with explicit opt-out: %v", err)
	}
	if _, err := b2.VerifyEnforcement(ctx, ref); err != nil {
		t.Fatalf("VerifyEnforcement with explicit opt-out: %v", err)
	}
	b2.cfg.UnsafeSkipDNSLookupFamilyProbe = false
	st, err := b2.VerifyEnforcement(ctx, ref)
	if err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) || st.Enforced {
		t.Fatalf("VerifyEnforcement without ClusterProbe must fail closed, got status=%+v err=%v", st, err)
	}
}

// --- Item 3: extra deny prefixes and ClusterCIDRs ---

func TestRev3_3_ExtraDenyPrefixesAndClusterCIDRs(t *testing.T) {
	api := []string{DefaultKubeAPIServerServiceCIDR}
	for _, cidr := range []string{
		"224.0.0.1/32", "239.255.255.250/32", "240.0.0.0/8", "255.255.255.255/32",
		"192.0.0.170/32", "198.18.0.1/32", "198.19.255.0/24",
		"64:ff9b::a00:1/128", "64:ff9b:1::/64", "2002:a00:1::/48",
	} {
		t.Run("deny_"+cidr, func(t *testing.T) {
			if err := ValidateIPBlockNoPrivateOverlap(&networkingv1.IPBlock{CIDR: cidr}, api, nil, "test"); err == nil {
				t.Fatalf("expected %s to be denied", cidr)
			}
		})
	}

	cluster := []string{"44.0.0.0/16", "2001:db8:42::/56"}
	for _, cidr := range []string{"44.0.0.5/32", "2001:db8:42::10/128"} {
		if err := ValidateIPBlockNoPrivateOverlap(&networkingv1.IPBlock{CIDR: cidr}, api, cluster, "test"); err == nil {
			t.Fatalf("expected cluster CIDR %s to be denied", cidr)
		}
	}
	// 0.0.0.0/0 with the built-in exceptions but without the cluster CIDR is rejected.
	v4Except := buildUniqueSortedCIDRs(PrivateIPv4CIDRs, nil)
	if err := ValidateIPBlockNoPrivateOverlap(&networkingv1.IPBlock{CIDR: "0.0.0.0/0", Except: v4Except}, nil, cluster, "test"); err == nil {
		t.Fatal("expected 0.0.0.0/0 missing cluster CIDR exclusion to be rejected")
	}

	cfg := Config{ClusterCIDRs: cluster, DualStackIPv6Verified: true}
	bundle, _ := buildTestBundle(t, cfg)
	var excepts []string
	for _, r := range bundle.AtenetEgress.Spec.Egress {
		for _, p := range r.To {
			if p.IPBlock != nil {
				excepts = append(excepts, p.IPBlock.Except...)
			}
		}
	}
	for _, want := range append(slices.Clone(cluster), "224.0.0.0/4", "240.0.0.0/4", "192.0.0.0/24", "198.18.0.0/15", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16") {
		if !slices.Contains(excepts, want) {
			t.Fatalf("atenet-egress ipBlock except missing %q (got %v)", want, excepts)
		}
	}
	// API server IP inside 10/8 is redundant and compacted away; output must stay valid.
	if slices.Contains(excepts, DefaultKubeAPIServerServiceCIDR) {
		t.Fatalf("redundant %s should be compacted out of except list", DefaultKubeAPIServerServiceCIDR)
	}

	for _, bad := range [][]string{{""}, {"not-a-cidr"}} {
		if _, err := New(Config{ClusterCIDRs: bad, UnsafeAllowInMemoryClients: true, CNIProbe: verifiedCNIProbe()}); err == nil {
			t.Fatalf("expected New to reject ClusterCIDRs %q", bad)
		}
	}
	// A match-all ClusterCIDR cannot be a strict-subset exception and must fail closed.
	desired := baseK8sIntent()
	allCfg := Config{ClusterCIDRs: []string{"0.0.0.0/0"}}
	compiled, err := CompileEgressPolicy(desired, allCfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("CompileEgressPolicy: %v", err)
	}
	if _, err := BuildCNIBundle(desired, compiled, allCfg, backend.ApplyOptions{}); err == nil {
		t.Fatal("expected BuildCNIBundle to fail closed on ClusterCIDRs 0.0.0.0/0")
	}
}

// --- Item 4: partial credential binding ---

func TestRev3_4_PartialCredentialBindingRejected(t *testing.T) {
	for _, tc := range []struct {
		name  string
		allow []intent.NetworkAllowRuleIntent
	}{
		{"wildcard 443 + exact 8443", []intent.NetworkAllowRuleIntent{allowHTTPS("*.github.com", 443), allowHTTPS("api.github.com", 8443)}},
		{"exact https 443 + exact tls 8443", []intent.NetworkAllowRuleIntent{allowHTTPS("api.github.com", 443), allowTLS("api.github.com", 8443)}},
		{"exact https 443 + wildcard tls 8443", []intent.NetworkAllowRuleIntent{allowHTTPS("api.github.com", 443), allowTLS("*.github.com", 8443)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := intentWith(tc.allow, mediatedCred("github", "github-token", "api.github.com"))
			if _, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{}); err == nil {
				t.Fatalf("expected partial credential binding rejection for %s", tc.name)
			}
		})
	}
	// Exact rule on the same port as the wildcard binds fully and is accepted.
	d := intentWith([]intent.NetworkAllowRuleIntent{allowHTTPS("*.github.com", 443), allowHTTPS("api.github.com", 443)}, mediatedCred("github", "github-token", "api.github.com"))
	if _, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{}); err != nil {
		t.Fatalf("full binding must compile: %v", err)
	}
}

// --- Item 5: cross-backend rule conflict parity ---

func TestRev3_5_EgressRuleConflictParity(t *testing.T) {
	uri := CredentialProviderURIScheme + "team-alpha/github-token/token"
	uri2 := CredentialProviderURIScheme + "team-alpha/other/token"
	eff := func(u string) *HTTPRuleEffects {
		return &HTTPRuleEffects{ReplaceHeaders: []ReplaceHeader{{Header: "Authorization", Prefix: "Bearer ", CredentialURI: u}}}
	}
	ports := func(p ...int32) *Ports { return &Ports{Numbers: p} }
	for _, tc := range []struct {
		name   string
		policy EgressPolicy
		code   error
	}{
		{"same host different protocol overlapping ports (no credential)", EgressPolicy{Rules: []EgressRule{
			{HTTPS: &HTTPSRule{Hostnames: []string{"api.example.com"}, Ports: ports(443)}},
			{TLSPassthrough: &TLSPassthroughRule{Hostnames: []string{"api.example.com"}, Ports: ports(443, 8443)}},
		}}, backend.ErrPolicyViolation},
		{"same host same protocol different effects", EgressPolicy{Rules: []EgressRule{
			{HTTPS: &HTTPSRule{Hostnames: []string{"api.example.com"}, Ports: ports(443), Effects: eff(uri)}},
			{HTTPS: &HTTPSRule{Hostnames: []string{"api.example.com"}, Ports: ports(443, 8443), Effects: eff(uri2)}},
		}}, backend.ErrPolicyViolation},
		{"mediated wildcard shadowed by exact without effects", EgressPolicy{Rules: []EgressRule{
			{HTTPS: &HTTPSRule{Hostnames: []string{"*.example.com"}, Ports: ports(443), Effects: eff(uri)}},
			{HTTPS: &HTTPSRule{Hostnames: []string{"api.example.com"}, Ports: ports(443)}},
		}}, backend.ErrPolicyViolation},
		{"mediated wildcard shadowed by exact tls", EgressPolicy{Rules: []EgressRule{
			{HTTPS: &HTTPSRule{Hostnames: []string{"*.example.com"}, Ports: ports(443), Effects: eff(uri)}},
			{TLSPassthrough: &TLSPassthroughRule{Hostnames: []string{"api.example.com"}, Ports: ports(443)}},
		}}, backend.ErrPolicyViolation},
		{"same header bound twice on one rule", EgressPolicy{Rules: []EgressRule{
			{HTTPS: &HTTPSRule{Hostnames: []string{"api.example.com"}, Ports: ports(443), Effects: &HTTPRuleEffects{ReplaceHeaders: []ReplaceHeader{
				{Header: "Authorization", CredentialURI: uri}, {Header: "authorization", CredentialURI: uri2},
			}}}},
		}}, backend.ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.policy
			err := ValidateEgressPolicy(&p)
			if err == nil || !errors.Is(err, tc.code) {
				t.Fatalf("expected %v, got %v", tc.code, err)
			}
		})
	}
	// Compile-time: same host, different protocol, no credential.
	d := intentWith([]intent.NetworkAllowRuleIntent{allowHTTPS("api.example.com", 443), allowTLS("api.example.com", 443)})
	if _, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{}); err == nil {
		t.Fatal("expected compile rejection of same host:port with different protocols")
	}
}

// --- Addendum: wildcard mediated credential parity with W4-P07 ---

func TestRev3_Addendum_WildcardCredentialParity(t *testing.T) {
	t.Run("wildcard credential copied onto covered exact https rule", func(t *testing.T) {
		d := intentWith([]intent.NetworkAllowRuleIntent{allowHTTPS("*.slack.com", 443), allowHTTPS("hooks.slack.com", 443)},
			mediatedCred("slack", "slack-token", "*.slack.com"))
		compiled, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("CompileEgressPolicy: %v", err)
		}
		got := map[string]int{}
		for _, r := range compiled.EgressPolicy.Rules {
			if r.HTTPS != nil && r.HTTPS.Effects != nil {
				got[r.HTTPS.Hostnames[0]] = len(r.HTTPS.Effects.ReplaceHeaders)
			}
		}
		if got["*.slack.com"] != 1 || got["hooks.slack.com"] != 1 {
			t.Fatalf("expected replaceHeaders on both *.slack.com and hooks.slack.com, got %v", got)
		}
	})
	t.Run("conflicting header between wildcard and exact credential is ErrConflict", func(t *testing.T) {
		d := intentWith([]intent.NetworkAllowRuleIntent{allowHTTPS("*.slack.com", 443), allowHTTPS("hooks.slack.com", 443)},
			mediatedCred("slack", "slack-token", "*.slack.com"),
			mediatedCred("slack-hooks", "hooks-token", "hooks.slack.com"))
		_, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{})
		if err == nil || !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("expected ErrConflict, got %v", err)
		}
	})
	t.Run("exact tls rule shadowing mediated wildcard credential is rejected", func(t *testing.T) {
		d := intentWith([]intent.NetworkAllowRuleIntent{allowHTTPS("*.slack.com", 443), allowTLS("hooks.slack.com", 443)},
			mediatedCred("slack", "slack-token", "*.slack.com"))
		if _, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{}); err == nil {
			t.Fatal("expected rejection of exact tls rule shadowing mediated wildcard credential")
		}
	})
	t.Run("materialized exact rule also receives wildcard credential", func(t *testing.T) {
		d := intentWith([]intent.NetworkAllowRuleIntent{allowHTTPS("*.slack.com", 443)},
			mediatedCred("a-slack", "slack-token", "*.slack.com"),
			func() intent.CredentialIntent {
				c := mediatedCred("b-hooks", "hooks-token", "hooks.slack.com")
				c.Inject.Header = "X-Hooks-Token"
				return c
			}())
		compiled, err := CompileEgressPolicy(d, Config{}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("CompileEgressPolicy: %v", err)
		}
		for _, r := range compiled.EgressPolicy.Rules {
			if r.HTTPS != nil && r.HTTPS.Hostnames[0] == "hooks.slack.com" {
				if r.HTTPS.Effects == nil || len(r.HTTPS.Effects.ReplaceHeaders) != 2 {
					t.Fatalf("hooks.slack.com must carry both its own and the wildcard credential, got %+v", r.HTTPS.Effects)
				}
				return
			}
		}
		t.Fatal("materialized hooks.slack.com rule missing")
	})
}
