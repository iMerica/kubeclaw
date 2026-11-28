package network

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func brokerIntent(browser bool, allow ...intent.NetworkAllowRuleIntent) *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       "broker-app",
		Namespace:  "dev",
		Generation: 2,
		Runtime:    intent.RuntimeIntent{Target: intent.TargetLocal},
		Isolation:  intent.IsolationIntent{Level: intent.IsolationSandboxed},
		Model:      intent.ModelIntent{Provider: intent.ModelProviderAnthropic, Model: "claude-sonnet"},
		Network: intent.NetworkIntent{
			Default: "deny",
			Allow:   append([]intent.NetworkAllowRuleIntent{{Host: "api.github.com", Port: 443, Protocol: "https"}}, allow...),
		},
		Tools: intent.ToolsIntent{Browser: browser},
	}
}

func appliedResources(r *fakePolicyRunner) []string {
	var out []string
	for _, rules := range r.sandboxRules {
		for _, rule := range rules {
			if rule.Decision == "allow" {
				out = append(out, rule.Resource)
			}
		}
	}
	slices.Sort(out)
	return out
}

// TestW3P07BrokerAllowRuleExactHostPort: exactly one host-side allow, for the tools endpoint port.
func TestW3P07BrokerAllowRuleExactHostPort(t *testing.T) {
	for _, mode := range []HTTPSInspectionMode{HTTPSInspectionForwardBypass, HTTPSInspectionL7MITM} {
		t.Run(string(mode), func(t *testing.T) {
			runner := newHealthyPolicyRunner()
			var gotRef backend.WorkloadRef
			b := New(Config{Runner: runner, HTTPSInspection: mode, BrowserBrokerEndpointFunc: func(ref backend.WorkloadRef) (string, error) {
				gotRef = ref
				return "http://host.docker.internal:49731", nil
			}})
			st, err := b.ApplyPolicy(context.Background(), brokerIntent(true), backend.ApplyOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if gotRef.Name != "broker-app" || gotRef.Namespace != "dev" {
				t.Fatalf("endpoint func got ref %+v", gotRef)
			}
			got := appliedResources(runner)
			if !slices.Equal(got, []string{"api.github.com:443", "localhost:49731"}) {
				t.Fatalf("allow rules = %v", got)
			}
			for _, rules := range runner.sandboxRules {
				for _, r := range rules {
					if r.Resource == "localhost:49731" && (r.Method != "" || r.Path != "") {
						t.Fatalf("broker rule carries L7 flags: %+v", r)
					}
				}
			}
			if st.AllowedRuleCount != 2 {
				t.Fatalf("AllowedRuleCount = %d", st.AllowedRuleCount)
			}
			if _, err := b.VerifyEnforcement(context.Background(), st.Ref); err != nil {
				t.Fatalf("VerifyEnforcement: %v", err)
			}
		})
	}
}

// TestW3P07BrokerRuleOnlyWhenBrowserEnabled: browser off emits no host rule and never calls the source;
// toggling browser off prunes it; nil source emits no rule (denied) plus a warning.
func TestW3P07BrokerRuleOnlyWhenBrowserEnabled(t *testing.T) {
	ctx := context.Background()
	runner := newHealthyPolicyRunner()
	calls := 0
	b := New(Config{Runner: runner, BrowserBrokerEndpointFunc: func(backend.WorkloadRef) (string, error) {
		calls++
		return "http://host.docker.internal:9443", nil
	}})
	if _, err := b.ApplyPolicy(ctx, brokerIntent(true), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ApplyPolicy(ctx, brokerIntent(false), backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("source called %d times, want 1", calls)
	}
	if got := appliedResources(runner); !slices.Equal(got, []string{"api.github.com:443"}) {
		t.Fatalf("broker rule not pruned when browser disabled: %v", got)
	}

	runner2 := newHealthyPolicyRunner()
	st, err := New(Config{Runner: runner2}).ApplyPolicy(ctx, brokerIntent(true), backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := appliedResources(runner2); !slices.Equal(got, []string{"api.github.com:443"}) {
		t.Fatalf("nil source emitted rules: %v", got)
	}
	if !slices.ContainsFunc(st.Warnings, func(w string) bool { return strings.Contains(w, "host broker egress stays denied") }) {
		t.Fatalf("missing warning: %v", st.Warnings)
	}
}

// TestW3P07BrokerEndpointFailsClosed: empty, erroring, or invalid endpoints apply nothing.
func TestW3P07BrokerEndpointFailsClosed(t *testing.T) {
	cases := map[string]string{
		"empty":          "",
		"other host":     "http://evil.example.com:9443",
		"loopback":       "http://127.0.0.1:9443",
		"gateway alias":  "http://gateway.docker.internal:9443",
		"upper host":     "http://HOST.docker.internal:9443",
		"https":          "https://host.docker.internal:9443",
		"no port":        "http://host.docker.internal",
		"empty port":     "http://host.docker.internal:",
		"port 0":         "http://host.docker.internal:0",
		"port 65536":     "http://host.docker.internal:65536",
		"leading zero":   "http://host.docker.internal:09443",
		"raw cdp 9222":   "http://host.docker.internal:9222",
		"path":           "http://host.docker.internal:9443/x",
		"trailing slash": "http://host.docker.internal:9443/",
		"query":          "http://host.docker.internal:9443?a=1",
		"userinfo":       "http://u@host.docker.internal:9443",
		"wildcard":       "http://*.docker.internal:9443",
		"port range":     "http://host.docker.internal:1-65535",
		"port wildcard":  "http://host.docker.internal:*",
		"two ports":      "http://host.docker.internal:9443,22",
		"whitespace":     "http://host.docker.internal:9443 ",
		"newline":        "http://host.docker.internal:9443\n",
		"signed":         "http://host.docker.internal:+9443",
	}
	for name, ep := range cases {
		t.Run(name, func(t *testing.T) {
			runner := newHealthyPolicyRunner()
			b := New(Config{Runner: runner, BrowserBrokerEndpointFunc: func(backend.WorkloadRef) (string, error) { return ep, nil }})
			if _, err := b.ApplyPolicy(context.Background(), brokerIntent(true), backend.ApplyOptions{}); err == nil {
				t.Fatalf("endpoint %q accepted", ep)
			}
			if got := appliedResources(runner); len(got) != 0 {
				t.Fatalf("rules applied despite invalid endpoint: %v", got)
			}
		})
	}
	t.Run("source error", func(t *testing.T) {
		runner := newHealthyPolicyRunner()
		b := New(Config{Runner: runner, BrowserBrokerEndpointFunc: func(backend.WorkloadRef) (string, error) {
			return "", errors.New("browser not ready")
		}})
		if _, err := b.ApplyPolicy(context.Background(), brokerIntent(true), backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("source error = %v", err)
		}
		if got := appliedResources(runner); len(got) != 0 {
			t.Fatalf("rules applied: %v", got)
		}
	})
}

// TestW3P07UserRulesCannotReachHostPorts: user allow rules for docker host aliases are rejected,
// so no other host port or host alias is ever allowed.
func TestW3P07UserRulesCannotReachHostPorts(t *testing.T) {
	for _, r := range []intent.NetworkAllowRuleIntent{
		{Host: "host.docker.internal", Port: 22, Protocol: "tls"},
		{Host: "host.docker.internal", Port: 9443, Protocol: "http"},
		{Host: "host.docker.internal", Port: 18789, Protocol: "https"},
		{Host: "gateway.docker.internal", Port: 80, Protocol: "http"},
		{Host: "*.docker.internal", Port: 443, Protocol: "https"},
		{Host: "HOST.DOCKER.INTERNAL", Port: 22, Protocol: "tls"},
		// Revision 2 (review): loopback and other host aliases.
		{Host: "localhost", Port: 9222, Protocol: "tls"},
		{Host: "localhost", Port: 9443, Protocol: "http"},
		{Host: "api.localhost", Port: 443, Protocol: "https"},
		{Host: "localhost.localdomain", Port: 9222, Protocol: "tls"},
		{Host: "ip6-localhost", Port: 9222, Protocol: "tls"},
		{Host: "ip6-loopback", Port: 9222, Protocol: "tls"},
		{Host: "host.containers.internal", Port: 9222, Protocol: "tls"},
		{Host: "metadata.google.internal", Port: 80, Protocol: "http"},
		{Host: "127.0.0.1.nip.io", Port: 9222, Protocol: "tls"},
		{Host: "127.0.0.1.sslip.io", Port: 9222, Protocol: "tls"},
		{Host: "localtest.me", Port: 9222, Protocol: "tls"},
		{Host: "x.lvh.me", Port: 9222, Protocol: "tls"},
		// Revision 3 (review): inet_aton numeric forms that libc resolves to 127.0.0.1.
		{Host: "0x7f000001", Port: 9222, Protocol: "http"},
		{Host: "127.0.0.0x1", Port: 9222, Protocol: "http"},
		{Host: "0x7f.0x1", Port: 9222, Protocol: "http"},
		{Host: "0x7f.0.0.0x1", Port: 9222, Protocol: "http"},
		{Host: "0300.0250.0.0x1", Port: 9222, Protocol: "http"},
		{Host: "0X7F000001", Port: 9222, Protocol: "http"},
	} {
		t.Run(r.Host, func(t *testing.T) {
			runner := newHealthyPolicyRunner()
			b := New(Config{Runner: runner, BrowserBrokerEndpointFunc: func(backend.WorkloadRef) (string, error) {
				return "http://host.docker.internal:9443", nil
			}})
			if _, err := b.ApplyPolicy(context.Background(), brokerIntent(true, r), backend.ApplyOptions{}); err == nil {
				t.Fatalf("user rule %+v accepted", r)
			}
			if got := appliedResources(runner); len(got) != 0 {
				t.Fatalf("rules applied: %v", got)
			}
		})
	}
}
