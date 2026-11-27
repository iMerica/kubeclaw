package telemetry_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/intent"
)

func TestValidateEndpointRejectsUnsafeEndpoints(t *testing.T) {
	cases := map[string]string{
		"empty":                          "",
		"leading space":                  " http://otel.otel-system.svc:4317",
		"trailing newline":               "http://otel.otel-system.svc:4317\n",
		"ftp scheme":                     "ftp://otel:4317",
		"no scheme":                      "otel:4317",
		"grpc scheme":                    "grpc://otel:4317",
		"userinfo cluster":               "http://user:pass@otel:4317",
		"userinfo https":                 "https://token@ingest.example.com",
		"query":                          "http://otel.otel-system.svc:4317?x=1",
		"empty query":                    "http://otel.otel-system.svc:4317?",
		"fragment":                       "http://otel.otel-system.svc:4317#frag",
		"backslash host confusion":       "http://otel.otel-system.svc:4317\\@evil.com",
		"plaintext external":             "http://ingest.example.com:4318",
		"plaintext two-label unknown ns": "http://evil.attacker:4317",
		"plaintext new gTLD":             "http://collector.xyz:4317",
		"plaintext private IP literal":   "http://10.0.0.5:4317",
		"metadata IPv4 http":             "http://169.254.169.254:4317",
		"metadata IPv4 https":            "https://169.254.169.254",
		"metadata IPv4-mapped IPv6":      "https://[::ffff:169.254.169.254]:4317",
		"loopback IPv4":                  "https://127.0.0.1:4317",
		"loopback IPv6":                  "https://[::1]:4317",
		"unspecified":                    "https://0.0.0.0:4317",
		"multicast":                      "https://224.0.0.1:4317",
		"localhost":                      "http://localhost:4317",
		"localhost subdomain":            "https://otel.localhost:4317",
		"port out of range":              "http://otel:99999",
		"port zero":                      "http://otel:0",
		"port leading zero":              "http://otel:04317",
		"percent-encoded host":           "http://otel%2Eevil.com:4317",
		"invalid dns label":              "https://in_valid.example.com",
		"secret in path":                 "https://ingest.example.com/sk-ant-api03-abcdefghijklmnop",
		"placeholder in host":            "https://kc-ph-abcdef123.example.com",
		"bearer token in path":           "https://ingest.example.com/Bearer%20abcdefghijkl",
		"opaque url":                     "http:otel:4317",
	}
	for name, ep := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := telemetry.ValidateEndpoint(ep, telemetry.ValidationOptions{}); !errors.Is(err, intent.ErrValidation) {
				t.Fatalf("ValidateEndpoint(%q) err = %v, want ErrValidation", ep, err)
			}
		})
	}

	// The opt-in permits plaintext to external hosts but never to metadata/loopback.
	allow := telemetry.ValidationOptions{AllowPlaintextNonClusterHTTP: true}
	if _, err := telemetry.ValidateEndpoint("http://ingest.example.com:4318", allow); err != nil {
		t.Fatalf("explicit plaintext opt-in rejected: %v", err)
	}
	for _, ep := range []string{"http://169.254.169.254", "http://127.0.0.1:4317", "http://user:pw@ingest.example.com"} {
		if _, err := telemetry.ValidateEndpoint(ep, allow); err == nil {
			t.Fatalf("opt-in accepted %q", ep)
		}
	}
}

func TestValidateEndpointAcceptsClusterAndTLSEndpoints(t *testing.T) {
	cases := map[string]struct {
		cluster bool
		port    int32
	}{
		"http://otel.otel-system.svc:4317":                          {true, 4317},
		"http://otel-collector.any-ns.svc:4317":                     {true, 4317},
		"http://otel-collector.any-ns.svc.cluster.local:4318":       {true, 4318},
		"https://ingest.example.com":                                {false, 443},
		"https://ingest.example.com:4317/v1":                        {false, 4317},
		"https://10.0.0.5:4317":                                     {false, 4317},
		"HTTP://OTEL-COLLECTOR.OTEL-SYSTEM.SVC.CLUSTER.LOCAL.:4317": {true, 4317},
	}
	for ep, want := range cases {
		p, err := telemetry.ValidateEndpoint(ep, telemetry.ValidationOptions{})
		if err != nil {
			t.Fatalf("ValidateEndpoint(%q): %v", ep, err)
		}
		if p.ClusterLocal != want.cluster || p.Port != want.port {
			t.Fatalf("ValidateEndpoint(%q) = %+v, want cluster=%v port=%d", ep, p, want.cluster, want.port)
		}
	}
	aliases := telemetry.ValidationOptions{ClusterServiceAliases: []string{"otel", "otel-collector.observability"}}
	for _, ep := range []string{"http://otel:4317", "http://otel-collector.observability:4317"} {
		if p, err := telemetry.ValidateEndpoint(ep, aliases); err != nil || !p.ClusterLocal {
			t.Fatalf("explicit alias %q rejected: %+v %v", ep, p, err)
		}
		if _, err := telemetry.ValidateEndpoint(ep, telemetry.ValidationOptions{}); err == nil {
			t.Fatalf("short name %q is cluster-local without an alias", ep)
		}
	}
}

// TestRevision2ClusterLocalBypasses replays every Revision 2 finding-1 payload.
func TestRevision2ClusterLocalBypasses(t *testing.T) {
	plaintext := []string{
		"http://ai.:4318", "http://collector.:4318", "http://ai:4318",
		"http://2130706433:4318", "http://0x7f000001:4318", "http://2852039166/",
		"http://evil.com:4318", "http://otel.:4317", "http://1otel.ns.svc:4317",
		"http://otel.ns.svc.:4317",
	}
	for _, ep := range plaintext {
		t.Run(ep, func(t *testing.T) {
			if p, err := telemetry.ValidateEndpoint(ep, telemetry.ValidationOptions{}); err == nil {
				t.Fatalf("accepted %q as %+v", ep, p)
			}
		})
	}
	https := []string{
		"https://127.1:4318", "https://0x7f.1:4318", "https://0177.0.0.1:4318",
		"https://[64:ff9b::a9fe:a9fe]:4318", "https://[2002:a9fe:a9fe::]:4318", "https://[::7f00:1]:4318",
		"https://2130706433", "https://[::ffff:127.0.0.1]", "https://[fe80::1]", "https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]",
		"https://ingest.example.com.:4318", "https://foo.123",
	}
	for _, ep := range https {
		t.Run(ep, func(t *testing.T) {
			if p, err := telemetry.ValidateEndpoint(ep, telemetry.ValidationOptions{}); err == nil {
				t.Fatalf("accepted %q as %+v", ep, p)
			}
		})
	}
	// "com" as an alias must never be accepted, so http://evil.com stays non-cluster.
	if err := telemetry.ValidateClusterServiceAliases([]string{"com"}); err == nil {
		t.Fatal("alias com accepted")
	}
	for _, ok := range []string{"otel", "otel-collector.observability", "tempo.tenant-obs"} {
		if err := telemetry.ValidateClusterServiceAliases([]string{ok}); err != nil {
			t.Fatalf("alias %q rejected: %v", ok, err)
		}
	}
}

func TestValidateProtocol(t *testing.T) {
	for in, want := range map[string]string{"": "grpc", "GRPC": "grpc", "http": "http/protobuf", "http/protobuf": "http/protobuf"} {
		got, err := telemetry.ValidateProtocol(in)
		if err != nil || got != want {
			t.Fatalf("ValidateProtocol(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"thrift", "http/json", "zipkin"} {
		if _, err := telemetry.ValidateProtocol(bad); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("ValidateProtocol(%q) err = %v", bad, err)
		}
	}
}

func TestValidateConfigRejectsSecretsInAttributesAndServiceName(t *testing.T) {
	base := enabledCfg("http://otel.otel-system.svc:4317")
	cases := map[string]func(c *backend.TelemetryConfig){
		"authorization key": func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"Authorization": "x"} },
		"api_key key":       func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"api_key": "x"} },
		"x-auth-token key":  func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"x-auth-token": "x"} },
		"placeholder key":   func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"openai.placeholder": "x"} },
		"anthropic key value": func(c *backend.TelemetryConfig) {
			c.ResourceAttrs = map[string]string{"team": "sk-ant-api03-abcdefghijkl"}
		},
		"placeholder value": func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"team": "kc-ph-0123456789"} },
		"jwt value": func(c *backend.TelemetryConfig) {
			c.ResourceAttrs = map[string]string{"team": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig"}
		},
		"canary value":            func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"team": "x" + testCanary} },
		"control char value":      func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"team": "a\nb"} },
		"key with equals":         func(c *backend.TelemetryConfig) { c.ResourceAttrs = map[string]string{"a=b": "x"} },
		"service name secret":     func(c *backend.TelemetryConfig) { c.ServiceName = "ghp_abcdefghijklmnop" },
		"service name with comma": func(c *backend.TelemetryConfig) { c.ServiceName = "svc,team=x" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := base
			mutate(&c)
			if _, _, err := telemetry.ValidateConfig(c, telemetry.ValidationOptions{ExtraSecretCanaries: []string{testCanary}}); err == nil {
				t.Fatal("ValidateConfig accepted unsafe input")
			} else if strings.Contains(err.Error(), "sk-ant") || strings.Contains(err.Error(), testCanary) {
				t.Fatalf("error echoes secret: %v", err)
			}
		})
	}
}

func TestValidateHeaderSecretRefsRejectsLiteralTokens(t *testing.T) {
	ok := telemetry.HeaderSecretRef{HeaderName: "Authorization", SecretName: "otlp-auth", SecretKey: "token", Prefix: "Bearer "}
	if err := telemetry.ValidateHeaderSecretRefs([]telemetry.HeaderSecretRef{ok}); err != nil {
		t.Fatalf("valid ref rejected: %v", err)
	}
	cases := map[string]telemetry.HeaderSecretRef{
		"literal token as prefix":   {HeaderName: "Authorization", SecretName: "s", SecretKey: "k", Prefix: "Bearer sk-ant-api03-abcdefghijkl"},
		"short opaque prefix":       {HeaderName: "Authorization", SecretName: "s", SecretKey: "k", Prefix: "abc123secret "},
		"prefix newline injection":  {HeaderName: "Authorization", SecretName: "s", SecretKey: "k", Prefix: "Bearer \r\nX-Evil: 1"},
		"invalid header name":       {HeaderName: "Bad Header", SecretName: "s", SecretKey: "k"},
		"header name with colon":    {HeaderName: "X-Key:", SecretName: "s", SecretKey: "k"},
		"secret name with slash":    {HeaderName: "X-Key", SecretName: "ns/s", SecretKey: "k"},
		"secret name literal token": {HeaderName: "X-Key", SecretName: "sk-abcdefghijklmnopqrstuvwxyz", SecretKey: "k"},
		"empty secret key":          {HeaderName: "X-Key", SecretName: "s", SecretKey: ""},
		"secret key with space":     {HeaderName: "X-Key", SecretName: "s", SecretKey: "a b"},
	}
	for name, ref := range cases {
		t.Run(name, func(t *testing.T) {
			if err := telemetry.ValidateHeaderSecretRefs([]telemetry.HeaderSecretRef{ref}); err == nil {
				t.Fatalf("accepted %+v", ref)
			}
		})
	}
	dup := []telemetry.HeaderSecretRef{ok, {HeaderName: "authorization", SecretName: "s2", SecretKey: "k"}}
	if err := telemetry.ValidateHeaderSecretRefs(dup); err == nil {
		t.Fatal("case-insensitive duplicate header accepted")
	}
	fwd := telemetry.ForwardConfig{Enabled: true, Endpoint: "https://otlp.vendor.example.com", BackendCIDRs: []string{"203.0.113.0/24"},
		Headers: []telemetry.HeaderSecretRef{cases["literal token as prefix"]}}
	if _, err := telemetry.BuildCollectorManifests(telemetry.CollectorManifestOptions{Forward: fwd}); err == nil {
		t.Fatal("collector forward accepted literal token header prefix")
	}
}

func TestValidatePinnedImage(t *testing.T) {
	if err := telemetry.ValidatePinnedImage(telemetry.OTelCollectorImage); err != nil {
		t.Fatalf("pinned default rejected: %v", err)
	}
	if err := telemetry.ValidatePinnedImage("docker.io/" + telemetry.OTelCollectorImage); err != nil {
		t.Fatalf("docker.io-qualified rejected: %v", err)
	}
	digest := "@" + telemetry.OTelCollectorDigest
	for name, img := range map[string]string{
		"empty":            "",
		"tag only":         "otel/opentelemetry-collector-contrib:0.165.0",
		"latest":           "otel/opentelemetry-collector-contrib:latest",
		"latest + digest":  "otel/opentelemetry-collector-contrib:latest" + digest,
		"LATEST + digest":  "otel/opentelemetry-collector-contrib:LATEST" + digest,
		"digest no tag":    "otel/opentelemetry-collector-contrib" + digest,
		"short digest":     "otel/opentelemetry-collector-contrib:0.165.0@sha256:abc",
		"sha512":           "otel/opentelemetry-collector-contrib:0.165.0@sha512:" + strings.Repeat("a", 64),
		"other repository": "evil/opentelemetry-collector-contrib:0.165.0" + digest,
		"registry spoof":   "ghcr.io/otel/opentelemetry-collector-contrib:0.165.0" + digest,
		"core distro":      "otel/opentelemetry-collector:0.165.0" + digest,
	} {
		t.Run(name, func(t *testing.T) {
			if err := telemetry.ValidatePinnedImage(img); err == nil {
				t.Fatalf("accepted %q", img)
			}
		})
	}
	if !strings.HasPrefix(telemetry.OTelCollectorDigest, "sha256:") || len(telemetry.OTelCollectorDigest) != 71 {
		t.Fatalf("OTelCollectorDigest malformed: %q", telemetry.OTelCollectorDigest)
	}
}

func TestIsSensitiveKey(t *testing.T) {
	for _, k := range []string{"authorization", "Proxy-Authorization", "x-api-key", "api_key", "OPENAI_API_KEY", "session_key",
		"private-key", "auth.token", "db.password", "client_secret", "cookie", "x-auth-token", "aws.access_key_id"} {
		if !telemetry.IsSensitiveKey(k) {
			t.Fatalf("IsSensitiveKey(%q) = false", k)
		}
	}
	for _, k := range []string{telemetry.AttrCredentialName, telemetry.AttrCredentialOutcome, telemetry.AttrGenAIUsageInputTokens,
		telemetry.AttrGenAIUsageOutputTokens, telemetry.AttrPolicyHost, telemetry.AttrHTTPStatusCode, "service.name", "author"} {
		if telemetry.IsSensitiveKey(k) {
			t.Fatalf("IsSensitiveKey(%q) = true", k)
		}
	}
}
