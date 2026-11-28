package network

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type mapResolver struct {
	answers map[string][]string
	errs    map[string]error
	asked   []string
}

func (m *mapResolver) LookupNetIP(_ context.Context, _ string, host string) ([]netip.Addr, error) {
	m.asked = append(m.asked, host)
	if err := m.errs[host]; err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range m.answers[host] {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

func rebindIntent(host string) *intent.OpenClawIntent {
	in := brokerIntent(false)
	in.Network.Allow = []intent.NetworkAllowRuleIntent{{Host: host, Port: 443, Protocol: "https"}}
	return in
}

// TestADR015_DNSRebindingRefused: each forbidden answer fails closed before any rule is added.
func TestADR015_DNSRebindingRefused(t *testing.T) {
	cases := []struct {
		name, host string
		answers    []string
		err        error
	}{
		{"nip_io_loopback", "127.0.0.1.nip.io", []string{"127.0.0.1"}, nil},
		{"localtest_me", "localtest.me", []string{"127.0.0.1", "::1"}, nil},
		{"attacker_name_to_loopback", "rebind.attacker.example", []string{"127.0.0.1"}, nil},
		{"rfc1918_10", "internal.example.com", []string{"10.0.0.5"}, nil},
		{"ipv4_mapped_loopback", "mapped.example.com", []string{"::ffff:127.0.0.1"}, nil},
		{"docker_desktop_host_gateway", "hg.example.com", []string{"192.168.65.254"}, nil},
		{"mixed_public_private", "mixed.example.com", []string{"203.0.113.7", "172.16.4.4"}, nil},
		{"cgnat", "cg.example.com", []string{"100.64.1.1"}, nil},
		{"ula", "ula.example.com", []string{"fd00::1"}, nil},
		{"link_local_metadata", "md.example.com", []string{"169.254.169.254"}, nil},
		{"unspecified", "zero.example.com", []string{"0.0.0.0"}, nil},
		{"multicast", "mc.example.com", []string{"239.1.1.1"}, nil},
		{"benchmark_198_18", "bm.example.com", []string{"198.19.0.1"}, nil},
		{"ipv4_compatible_loopback", "compat.example.com", []string{"::127.0.0.1"}, nil},
		{"nat64_loopback", "n64.example.com", []string{"64:ff9b::7f00:1"}, nil},
		{"nat64_metadata", "n64md.example.com", []string{"64:ff9b::a9fe:a9fe"}, nil},
		{"nat64_local_use", "n64l.example.com", []string{"64:ff9b:1::7f00:1"}, nil},
		{"6to4_loopback", "6to4.example.com", []string{"2002:7f00:1::1"}, nil},
		{"teredo", "teredo.example.com", []string{"2001:0:4136:e378:8000:63bf:3fff:fdd2"}, nil},
		{"ietf_192_0_0", "ietf.example.com", []string{"192.0.0.8"}, nil},
		{"reserved_240", "res.example.com", []string{"240.0.0.1"}, nil},
		{"resolver_error", "err.example.com", nil, errors.New("SERVFAIL")},
		{"empty_answer", "empty.example.com", nil, nil},
		{"wildcard_apex_private", "*.wild.example.com", nil, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := &mapResolver{answers: map[string][]string{}, errs: map[string]error{}}
			res.answers[rebindingCheckName(tc.host)] = tc.answers
			if tc.name == "wildcard_apex_private" {
				res.answers["wild.example.com"] = []string{"127.0.0.1"}
			}
			if tc.err != nil {
				res.errs[tc.host] = tc.err
			}
			runner := newHealthyPolicyRunner()
			b := New(Config{Runner: runner, Resolver: res})
			st, err := b.ApplyPolicy(context.Background(), rebindIntent(tc.host), backend.ApplyOptions{})
			if err == nil || !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("want ErrPolicyViolation, got %v", err)
			}
			// nip.io / localtest.me are also caught by the static denylist (defence in depth).
			static := tc.host == "127.0.0.1.nip.io" || tc.host == "localtest.me"
			if st.Enforced || (!static && !strings.Contains(err.Error(), "ADR-015")) {
				t.Fatalf("status %+v err %v", st, err)
			}
			if got := appliedResources(runner); len(got) != 0 {
				t.Fatalf("rules applied despite refusal: %v", got)
			}
			if tc.name == "wildcard_apex_private" && !slices.Equal(res.asked, []string{"wild.example.com"}) {
				t.Fatalf("wildcard must resolve apex, asked %v", res.asked)
			}
		})
	}
}

// TestADR015_PublicControlAndBrokerExempt: public answers pass; broker localhost rule is never resolved.
func TestADR015_PublicControlAndBrokerExempt(t *testing.T) {
	res := &mapResolver{answers: map[string][]string{"api.github.com": {"140.82.112.5", "2606:50c0::1"}}}
	runner := newHealthyPolicyRunner()
	b := New(Config{Runner: runner, Resolver: res, BrowserBrokerEndpointFunc: func(backend.WorkloadRef) (string, error) {
		return "http://host.docker.internal:41234", nil
	}})
	st, err := b.ApplyPolicy(context.Background(), brokerIntent(true), backend.ApplyOptions{})
	if err != nil || !st.Enforced {
		t.Fatalf("public control failed: %+v %v", st, err)
	}
	if !slices.Equal(res.asked, []string{"api.github.com"}) {
		t.Fatalf("resolver asked %v; broker rule must not be resolved", res.asked)
	}
	if !slices.Contains(st.Warnings, DNSRebindingLimitation) {
		t.Fatalf("limitation missing from warnings: %v", st.Warnings)
	}
	if !slices.Contains(b.Limitations(), DNSRebindingLimitation) || !slices.Contains(b.ParityBoundary().Notes, DNSRebindingLimitation) {
		t.Fatal("limitation missing from capability output")
	}
}

// TestADR015_DryRunDoesNotResolve: dry-run reports names it would check and never calls the resolver.
func TestADR015_DryRunDoesNotResolve(t *testing.T) {
	res := &mapResolver{errs: map[string]error{"rebind.attacker.example": errors.New("must not be called")}}
	b := New(Config{Runner: newHealthyPolicyRunner(), Resolver: res})
	st, err := b.ApplyPolicy(context.Background(), rebindIntent("rebind.attacker.example"), backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.asked) != 0 {
		t.Fatalf("dry-run resolved %v", res.asked)
	}
	joined := strings.Join(st.Warnings, "\n")
	if !strings.Contains(joined, "would resolve on the host: rebind.attacker.example") || !strings.Contains(joined, DNSRebindingLimitation) {
		t.Fatalf("dry-run warnings: %v", st.Warnings)
	}
}

// TestADR015_EnableCIDRsBlocksPrivateAndHostGateway (carry-item).
func TestADR015_EnableCIDRsBlocksPrivateAndHostGateway(t *testing.T) {
	for _, c := range []string{"192.168.65.0/24", "192.168.65.254/32", "10.0.0.0/8", "10.1.2.3/32", "172.16.0.0/12", "172.31.0.0/16", "192.168.0.0/16", "::ffff:10.0.0.1/128", "::ffff:192.168.65.1/128", "8.0.0.0/5"} {
		if _, err := ValidateCIDR("cidr", c); err == nil || !errors.Is(err, backend.ErrPolicyViolation) {
			t.Errorf("%s: want ErrPolicyViolation, got %v", c, err)
		}
	}
	if _, err := ValidateCIDR("cidr", "203.0.113.0/24"); err != nil {
		t.Errorf("public control: %v", err)
	}
}
