package schema

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
)

func int32Ptr(v int32) *int32 { return &v }

func TestValidateAndNormalize_PortableCases(t *testing.T) {
	spec := v1alpha1.NetworkSpec{
		// Default omitted -> normalized to "deny"
		Allow: []v1alpha1.NetworkAllowRule{
			{Host: "api.github.com"},                                               // defaults: https, 443
			{Host: "*.github.com", Protocol: "https"},                              // defaults: 443
			{Host: "example.com", Protocol: "http"},                                // defaults: 80
			{Host: "custom.example.com", Protocol: "https", Port: int32Ptr(8443)},  // explicit https port
			{Host: "plain.example.com", Protocol: "http", Port: int32Ptr(8080)},    // explicit http port
			{Host: "ws.slack.com", Protocol: "tls", Port: int32Ptr(443)},           // opaque tls with port
			{Host: "s3.us-east-1.amazonaws.com", Port: int32Ptr(65535)},            // max port + hyphens/digits
			{Host: "localhost", Protocol: "http", Port: int32Ptr(1)},               // min port + single label
		},
		// Empty extensions struct is a no-op and stays portable.
		Extensions: &v1alpha1.NetworkExtensions{},
	}

	targets := []v1alpha1.RuntimeTarget{
		v1alpha1.RuntimeTargetLocal,
		v1alpha1.RuntimeTargetKubernetes,
		TargetPortable,
		"", // empty target defaults to TargetPortable
	}

	for _, target := range targets {
		t.Run("target="+string(target), func(t *testing.T) {
			norm, err := ValidateAndNormalize(spec, target)
			if err != nil {
				t.Fatalf("unexpected error for target %q: %v", target, err)
			}
			if norm.Default != DefaultActionDeny {
				t.Fatalf("expected default %q, got %q", DefaultActionDeny, norm.Default)
			}
			if norm.Extensions != nil {
				t.Fatalf("expected nil normalized extensions, got %+v", norm.Extensions)
			}
			if len(norm.Allow) != len(spec.Allow) {
				t.Fatalf("expected %d allow rules, got %d", len(spec.Allow), len(norm.Allow))
			}

			want := []NormalizedAllowRule{
				{Host: "api.github.com", Port: 443, Protocol: "https"},
				{Host: "*.github.com", Port: 443, Protocol: "https"},
				{Host: "example.com", Port: 80, Protocol: "http"},
				{Host: "custom.example.com", Port: 8443, Protocol: "https"},
				{Host: "plain.example.com", Port: 8080, Protocol: "http"},
				{Host: "ws.slack.com", Port: 443, Protocol: "tls"},
				{Host: "s3.us-east-1.amazonaws.com", Port: 65535, Protocol: "https"},
				{Host: "localhost", Port: 1, Protocol: "http"},
			}
			for i := range want {
				if norm.Allow[i] != want[i] {
					t.Errorf("allow[%d] = %+v, want %+v", i, norm.Allow[i], want[i])
				}
			}
		})
	}
}

func TestValidateAndNormalize_EmptyDefaultDeny(t *testing.T) {
	norm, err := ValidateAndNormalize(v1alpha1.NetworkSpec{}, v1alpha1.RuntimeTargetKubernetes)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if norm.Default != DefaultActionDeny {
		t.Fatalf("expected default deny, got %q", norm.Default)
	}
	if len(norm.Allow) != 0 {
		t.Fatalf("expected 0 allow rules, got %d", len(norm.Allow))
	}
}

func TestValidateAndNormalize_NegativeValidation_NT12_C01(t *testing.T) {
	longLabel := strings.Repeat("a", 64) + ".example.com"
	longHost := strings.Repeat("a.", 127) + "com" // > 253 chars

	cases := []struct {
		name string
		spec v1alpha1.NetworkSpec
	}{
		// Default-deny invariant
		{name: "default allow", spec: v1alpha1.NetworkSpec{Default: "allow"}},
		{name: "default uppercase DENY", spec: v1alpha1.NetworkSpec{Default: "DENY"}},
		{name: "default permit", spec: v1alpha1.NetworkSpec{Default: "permit"}},

		// C-01 bare & malformed wildcards
		{name: "bare star", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*"}}}},
		{name: "tld-only wildcard *.com", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.com"}}}},
		{name: "tld-only wildcard *.io", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.io"}}}},
		{name: "tld-only wildcard *.localhost", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.localhost"}}}},
		{name: "multi-label wildcard **.example.com", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "**.example.com"}}}},
		{name: "double star wildcard *.*.example.com", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.*.example.com"}}}},
		{name: "mid wildcard a.*.example.com", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "a.*.example.com"}}}},
		{name: "partial label wildcard foo*.example.com", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "foo*.example.com"}}}},
		{name: "glob question mark", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api?.example.com"}}}},
		{name: "glob brackets", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "[a-z].example.com"}}}},

		// IP and CIDR literals in allow[].host
		{name: "ipv4 literal", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "1.1.1.1"}}}},
		{name: "metadata ipv4 literal", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "169.254.169.254"}}}},
		{name: "ipv6 loopback", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "::1"}}}},
		{name: "ipv6 literal", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "2001:db8::1"}}}},
		{name: "ipv4 cidr", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "10.0.0.0/8"}}}},
		{name: "ipv6 cidr", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "2001:db8::/32"}}}},
		{name: "numeric ipv4 lookalike", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "999.999.999.999"}}}},

		// Embedded port, URLs, dots, whitespace
		{name: "embedded port", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api.github.com:443"}}}},
		{name: "wildcard embedded port", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.github.com:443"}}}},
		{name: "url scheme https", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "https://api.github.com"}}}},
		{name: "url with path", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api.github.com/v1"}}}},
		{name: "url with query", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api.github.com?a=1"}}}},
		{name: "url with fragment", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api.github.com#frag"}}}},
		{name: "url with userinfo", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "user@api.github.com"}}}},
		{name: "trailing dot", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api.github.com."}}}},
		{name: "wildcard trailing dot", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.github.com."}}}},
		{name: "leading dot", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: ".api.github.com"}}}},
		{name: "empty label double dot", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api..github.com"}}}},
		{name: "empty host", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: ""}}}},
		{name: "leading whitespace", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: " api.github.com"}}}},
		{name: "trailing whitespace", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api.github.com "}}}},

		// Uppercase & invalid RFC 1123 labels
		{name: "uppercase host", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "API.github.com"}}}},
		{name: "uppercase wildcard", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "*.GitHub.com"}}}},
		{name: "leading hyphen label", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "-api.example.com"}}}},
		{name: "trailing hyphen label", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api-.example.com"}}}},
		{name: "underscore in label", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "api_v1.example.com"}}}},
		{name: "label over 63 chars", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: longLabel}}}},
		{name: "host over 253 chars", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: longHost}}}},

		// Protocols & ports
		{name: "udp protocol", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "dns.google", Protocol: "udp", Port: int32Ptr(53)}}}},
		{name: "raw tcp protocol", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "git.example.com", Protocol: "tcp", Port: int32Ptr(22)}}}},
		{name: "uppercase protocol", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "example.com", Protocol: "HTTPS"}}}},
		{name: "unknown protocol wss", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "ws.example.com", Protocol: "wss", Port: int32Ptr(443)}}}},
		{name: "tls without port", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "ws.example.com", Protocol: "tls"}}}},
		{name: "port zero", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "example.com", Port: int32Ptr(0)}}}},
		{name: "port negative", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "example.com", Port: int32Ptr(-1)}}}},
		{name: "port above 65535", spec: v1alpha1.NetworkSpec{Allow: []v1alpha1.NetworkAllowRule{{Host: "example.com", Port: int32Ptr(65536)}}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateAndNormalize(tc.spec, v1alpha1.RuntimeTargetKubernetes)
			if err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation for %s, got %T: %v", tc.name, err, err)
			}
			var valErr *ValidationError
			if !errors.As(err, &valErr) {
				t.Fatalf("expected *ValidationError for %s, got %T", tc.name, err)
			}
		})
	}
}

func TestValidateAndNormalize_InvalidTarget(t *testing.T) {
	_, err := ValidateAndNormalize(v1alpha1.NetworkSpec{}, v1alpha1.RuntimeTarget("docker"))
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation for unknown target, got %v", err)
	}
}

func TestValidateAndNormalize_ExtensionsFailClosedOnKubernetesAndPortable(t *testing.T) {
	extCases := []struct {
		name      string
		ext       *v1alpha1.NetworkExtensions
		wantField string
	}{
		{
			name: "deny rule",
			ext: &v1alpha1.NetworkExtensions{
				Deny: []v1alpha1.NetworkDenyRule{{Host: "evil.example.com"}},
			},
			wantField: "spec.network.extensions.deny",
		},
		{
			name: "httpConstraints",
			ext: &v1alpha1.NetworkExtensions{
				HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{
					{Host: "api.github.com", Methods: []string{"GET"}, Paths: []string{"/repos/"}},
				},
			},
			wantField: "spec.network.extensions.httpConstraints",
		},
		{
			name: "cidrs",
			ext: &v1alpha1.NetworkExtensions{
				CIDRs: []string{"198.51.100.0/24"},
			},
			wantField: "spec.network.extensions.cidrs",
		},
		{
			name: "allowWebSocketOnHTTP",
			ext: &v1alpha1.NetworkExtensions{
				AllowWebSocketOnHTTP: true,
			},
			wantField: "spec.network.extensions.allowWebSocketOnHTTP",
		},
	}

	failTargets := []v1alpha1.RuntimeTarget{
		v1alpha1.RuntimeTargetKubernetes,
		TargetPortable,
		"",
	}

	for _, target := range failTargets {
		for _, tc := range extCases {
			t.Run(string(target)+"/"+tc.name, func(t *testing.T) {
				spec := v1alpha1.NetworkSpec{
					Default:    "deny",
					Allow:      []v1alpha1.NetworkAllowRule{{Host: "api.github.com"}},
					Extensions: tc.ext,
				}
				_, err := ValidateAndNormalize(spec, target)
				if err == nil {
					t.Fatalf("expected ErrCapability, got nil")
				}
				if !errors.Is(err, ErrCapability) {
					t.Fatalf("expected ErrCapability, got %T: %v", err, err)
				}
				var capErr *CapabilityError
				if !errors.As(err, &capErr) {
					t.Fatalf("expected *CapabilityError, got %T", err)
				}
				if capErr.Field != tc.wantField {
					t.Errorf("capErr.Field = %q, want %q", capErr.Field, tc.wantField)
				}
			})
		}
	}
}

func TestValidateAndNormalize_ExtensionsAllowedOnLocal(t *testing.T) {
	spec := v1alpha1.NetworkSpec{
		Allow: []v1alpha1.NetworkAllowRule{{Host: "api.github.com"}},
		Extensions: &v1alpha1.NetworkExtensions{
			Deny: []v1alpha1.NetworkDenyRule{
				{Host: "blocked.example.com"},
				{Host: "blocked-tls.example.com", Protocol: "tls", Port: int32Ptr(8443)},
			},
			HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{
				{Host: "api.github.com", Methods: []string{"GET", "POST"}, Paths: []string{"/repos/"}},
			},
			CIDRs:                []string{"198.51.100.0/24", "2001:db8::/32"},
			AllowWebSocketOnHTTP: true,
		},
	}

	norm, err := ValidateAndNormalize(spec, v1alpha1.RuntimeTargetLocal)
	if err != nil {
		t.Fatalf("unexpected error on local target: %v", err)
	}
	if norm.Extensions == nil {
		t.Fatal("expected non-nil normalized extensions on local target")
	}
	if len(norm.Extensions.Deny) != 2 || norm.Extensions.Deny[0].Port != 443 || norm.Extensions.Deny[1].Port != 8443 {
		t.Errorf("unexpected normalized deny rules: %+v", norm.Extensions.Deny)
	}
	if len(norm.Extensions.HTTPConstraints) != 1 || norm.Extensions.HTTPConstraints[0].Host != "api.github.com" {
		t.Errorf("unexpected normalized httpConstraints: %+v", norm.Extensions.HTTPConstraints)
	}
	if len(norm.Extensions.CIDRs) != 2 {
		t.Errorf("unexpected normalized cidrs: %+v", norm.Extensions.CIDRs)
	}
	if !norm.Extensions.AllowWebSocketOnHTTP {
		t.Errorf("expected AllowWebSocketOnHTTP true")
	}
}

func TestValidateAndNormalize_InvalidExtensionsOnLocal(t *testing.T) {
	cases := []struct {
		name string
		ext  *v1alpha1.NetworkExtensions
	}{
		{
			name: "deny bare star",
			ext:  &v1alpha1.NetworkExtensions{Deny: []v1alpha1.NetworkDenyRule{{Host: "*"}}},
		},
		{
			name: "deny tls missing port",
			ext:  &v1alpha1.NetworkExtensions{Deny: []v1alpha1.NetworkDenyRule{{Host: "evil.example.com", Protocol: "tls"}}},
		},
		{
			name: "httpConstraint empty methods and paths",
			ext:  &v1alpha1.NetworkExtensions{HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{{Host: "api.github.com"}}},
		},
		{
			name: "httpConstraint lowercase method",
			ext:  &v1alpha1.NetworkExtensions{HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{{Host: "api.github.com", Methods: []string{"get"}}}},
		},
		{
			name: "httpConstraint path missing leading slash",
			ext:  &v1alpha1.NetworkExtensions{HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{{Host: "api.github.com", Paths: []string{"repos/"}}}},
		},
		{
			name: "httpConstraint path with whitespace",
			ext:  &v1alpha1.NetworkExtensions{HTTPConstraints: []v1alpha1.NetworkHTTPConstraint{{Host: "api.github.com", Paths: []string{"/repos /a"}}}},
		},
		{
			name: "invalid cidr",
			ext:  &v1alpha1.NetworkExtensions{CIDRs: []string{"10.0.0.1"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateAndNormalize(v1alpha1.NetworkSpec{Extensions: tc.ext}, v1alpha1.RuntimeTargetLocal)
			if !errors.Is(err, ErrValidation) {
				t.Fatalf("expected ErrValidation for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestHostCoveredByHTTPAllow(t *testing.T) {
	rules := []NormalizedAllowRule{
		{Host: "api.anthropic.com", Port: 443, Protocol: ProtocolHTTPS},
		{Host: "plain.example.com", Port: 80, Protocol: ProtocolHTTP},
		{Host: "*.github.com", Port: 443, Protocol: ProtocolHTTPS},
		{Host: "ws.slack.com", Port: 443, Protocol: ProtocolTLS},
		{Host: "*.tls-only.example.com", Port: 8443, Protocol: ProtocolTLS},
	}

	cases := []struct {
		host string
		want bool
	}{
		{host: "api.anthropic.com", want: true},
		{host: "API.ANTHROPIC.COM", want: true},
		{host: "plain.example.com", want: true},
		{host: "api.github.com", want: true},
		{host: "uploads.github.com", want: true},
		{host: "*.github.com", want: true},
		{host: "github.com", want: false},               // apex excluded from *.github.com
		{host: "a.b.github.com", want: false},           // nested subdomain excluded
		{host: "evilgithub.com", want: false},           // suffix collision excluded
		{host: "ws.slack.com", want: false},             // tls is NOT http/https
		{host: "app.tls-only.example.com", want: false}, // tls wildcard is NOT http/https
		{host: "unlisted.example.com", want: false},
		{host: "", want: false},
	}

	for _, tc := range cases {
		if got := HostCoveredByHTTPAllow(tc.host, rules); got != tc.want {
			t.Errorf("HostCoveredByHTTPAllow(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestNetworkTypesNoBackendTermLeaks(t *testing.T) {
	path := filepath.Join("..", "..", "..", "api", "v1alpha1", "network_types.go")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	lower := strings.ToLower(string(data))
	forbidden := []string{
		"egresspolicy",
		"networkpolicy",
		"tlspassthrough",
		"forward-bypass",
		"sbx",
		"ateapi",
		"cilium",
		"workerpool",
		"actortemplate",
		"sandboxconfig",
		"csidriverconfig",
		"runtimeclass",
		"agentgateway",
		"kagent",
		"durabledir",
		"gvisor",
		"runsc",
		"litellm",
		"blocky",
	}
	for _, term := range forbidden {
		if strings.Contains(lower, term) {
			t.Errorf("api/v1alpha1/network_types.go leaks forbidden backend term %q", term)
		}
	}
}
