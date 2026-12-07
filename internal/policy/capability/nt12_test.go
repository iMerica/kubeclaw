package capability

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/configfile"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// stubBackend is a test implementation of backend.Backend returning customizable capabilities.
type stubBackend struct {
	target  intent.RuntimeTarget
	name    string
	caps    backend.Capabilities
	capsErr error
}

func newStubBackend(target intent.RuntimeTarget, mutate func(*backend.Capabilities)) *stubBackend {
	caps := backend.PortableBaselineCapabilities(target)
	if mutate != nil {
		mutate(&caps)
	}
	return &stubBackend{
		target: target,
		name:   string(target) + "-stub",
		caps:   caps,
	}
}

func (s *stubBackend) Target() intent.RuntimeTarget { return s.target }
func (s *stubBackend) Name() string                 { return s.name }
func (s *stubBackend) Capabilities(_ context.Context) (backend.Capabilities, error) {
	if s.capsErr != nil {
		return backend.Capabilities{}, s.capsErr
	}
	return s.caps.Clone(), nil
}
func (s *stubBackend) Runtime() backend.RuntimeBackend             { return nil }
func (s *stubBackend) NetworkPolicy() backend.NetworkPolicyBackend { return nil }
func (s *stubBackend) Credentials() backend.CredentialBackend      { return nil }
func (s *stubBackend) ModelGateway() backend.ModelGatewayBackend   { return nil }
func (s *stubBackend) Storage() backend.StorageBackend             { return nil }
func (s *stubBackend) Telemetry() backend.TelemetryBackend         { return nil }

// runFullPipeline executes raw YAML through configfile.LoadBytes (or strict YAML decode
// when configfile.Validate rejects early so intent.Normalize error wrapping is also
// exercised) -> intent.Normalize -> compiler.Compile -> capability.Negotiate.
func runFullPipeline(ctx context.Context, rawYAML string, b backend.Backend, opts ...compiler.Option) (*compiler.CompiledPlan, error) {
	oc, loadErr := configfile.LoadBytes([]byte(rawYAML))
	if loadErr != nil {
		// If strict YAML decoding itself failed (e.g. unknown fields), return that error directly.
		var rawDoc struct {
			APIVersion string                `yaml:"apiVersion"`
			Kind       string                `yaml:"kind"`
			Metadata   struct{ Name string } `yaml:"metadata"`
			Spec       v1alpha1.OpenClawSpec `yaml:"spec"`
		}
		dec := yaml.NewDecoder(strings.NewReader(rawYAML))
		dec.KnownFields(true)
		if decErr := dec.Decode(&rawDoc); decErr != nil {
			return nil, loadErr
		}
		oc = &v1alpha1.OpenClaw{
			Spec: rawDoc.Spec,
		}
		oc.APIVersion = rawDoc.APIVersion
		oc.Kind = rawDoc.Kind
		oc.Name = rawDoc.Metadata.Name
	}

	norm, err := intent.Normalize(oc)
	if err != nil {
		return nil, err
	}
	plan, err := compiler.NewCompiler(opts...).Compile(norm)
	if err != nil {
		return nil, err
	}
	if err := Negotiate(ctx, b, plan); err != nil {
		return plan, err
	}
	if loadErr != nil {
		return plan, loadErr
	}
	return plan, nil
}

func TestNT12_PositivePortableSpecsPassEndToEnd(t *testing.T) {
	ctx := context.Background()

	t.Run("canonical examples/kubeclaw.local.yaml passes local baseline", func(t *testing.T) {
		path := filepath.Join("..", "..", "..", "examples", "kubeclaw.local.yaml")
		oc, err := configfile.LoadFile(path)
		if err != nil {
			t.Fatalf("LoadFile(%s) failed: %v", path, err)
		}
		norm, err := intent.Normalize(oc)
		if err != nil {
			t.Fatalf("Normalize failed: %v", err)
		}
		plan, err := compiler.NewCompiler().Compile(norm)
		if err != nil {
			t.Fatalf("Compile failed: %v", err)
		}
		b := newStubBackend(intent.TargetLocal, nil)
		if err := NewNegotiator().Negotiate(ctx, b, plan); err != nil {
			t.Fatalf("expected canonical local example to pass capability negotiation, got: %v", err)
		}
	})

	t.Run("canonical examples/kubeclaw.production.yaml passes kubernetes baseline", func(t *testing.T) {
		path := filepath.Join("..", "..", "..", "examples", "kubeclaw.production.yaml")
		oc, err := configfile.LoadFile(path)
		if err != nil {
			t.Fatalf("LoadFile(%s) failed: %v", path, err)
		}
		norm, err := intent.Normalize(oc)
		if err != nil {
			t.Fatalf("Normalize failed: %v", err)
		}
		plan, err := compiler.NewCompiler(compiler.WithTelemetry(backend.TelemetryConfig{
			Enabled:  true,
			Endpoint: "http://otel-collector:4318",
			Protocol: "http/protobuf",
		})).Compile(norm)
		if err != nil {
			t.Fatalf("Compile failed: %v", err)
		}
		b := newStubBackend(intent.TargetKubernetes, nil)
		if err := NewNegotiator().Negotiate(ctx, b, plan); err != nil {
			t.Fatalf("expected canonical production example to pass capability negotiation, got: %v", err)
		}
	})

	t.Run("strict isolation portable spec passes both local and kubernetes", func(t *testing.T) {
		for _, target := range []intent.RuntimeTarget{intent.TargetLocal, intent.TargetKubernetes} {
			rawYAML := `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: strict-portable
spec:
  runtime:
    target: ` + string(target) + `
  isolation:
    level: strict
  model:
    provider: anthropic
    model: claude-sonnet-4
    allowedModels:
      - claude-sonnet-4
    fallbacks:
      - provider: openai
        model: gpt-4o
    limits:
      requestsPerMinute: 60
      tokensPerMinute: 100000
  persistence:
    enabled: true
    size: 20Gi
    retention: retain
  network:
    default: deny
    allow:
      - host: api.github.com
        port: 443
        protocol: https
      - host: "*.slack.com"
        port: 443
        protocol: https
      - host: wss.slack.com
        port: 443
        protocol: tls
  credentials:
    anthropic:
      source:
        secretRef:
          name: anthropic-key
          key: token
      expose: gateway
    github:
      source:
        secretRef:
          name: github-key
          key: token
      expose: mediated
      env: GITHUB_TOKEN
      hosts:
        - api.github.com
      inject:
        location: header
        header: Authorization
        prefix: "Bearer "
  tools:
    shell: true
    browser: true
    git: true
  scale:
    minReady: 1
    maxSessions: 50
    idleSuspend: false
`
			b := newStubBackend(target, nil)
			if _, err := runFullPipeline(ctx, rawYAML, b); err != nil {
				t.Fatalf("expected strict portable spec on target %s to pass, got: %v", target, err)
			}
		}
	})
}

func TestNT12_EndToEndNegativeVectors(t *testing.T) {
	ctx := context.Background()

	type negativeCase struct {
		name             string
		rawYAML          string
		backend          backend.Backend
		compilerOpts     []compiler.Option
		wantCapErr       bool
		wantSubstring    string
		wantMismatchCap  string
		wantRequestedSub string
		wantAvailableSub string
	}

	cases := []negativeCase{
		{
			name: "C-01 bare wildcard * in network.allow",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-star
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: "*"
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: `bare wildcard "*" is forbidden`,
		},
		{
			name: "C-01 TLD-only wildcard *.com in network.allow",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-tld-wildcard
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: "*.com"
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: "TLD-only wildcard",
		},
		{
			name: "C-01 multi-label wildcard **.domain.com in network.allow",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-multi-wildcard
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: "**.github.com"
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: "multi-label wildcard",
		},
		{
			name: "network.default allow rejected fail-closed",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-default-allow
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: allow
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: "default-deny invariant",
		},
		{
			name: "explicit deny on kubernetes target rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-k8s-deny
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    extensions:
      deny:
        - host: evil.example.com
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantCapErr:    true,
			wantSubstring: "explicit deny rules are non-portable",
		},
		{
			name: "explicit deny on local baseline without ExplicitDeny capability rejected in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-local-deny-unsupported
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    extensions:
      deny:
        - host: evil.example.com
`,
			backend:          newStubBackend(intent.TargetLocal, nil),
			wantCapErr:       true,
			wantMismatchCap:  "network.explicitDeny",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
		{
			name: "HTTP method and path constraints on kubernetes rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-k8s-http-constraints
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
    extensions:
      httpConstraints:
        - host: api.github.com
          methods: ["GET"]
          paths: ["/repos"]
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantCapErr:    true,
			wantSubstring: "HTTP method/path constraints are non-portable",
		},
		{
			name: "HTTP method and path constraints on local baseline without HTTPConstraints capability rejected in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-local-http-constraints-unsupported
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
    extensions:
      httpConstraints:
        - host: api.github.com
          methods: ["GET"]
          paths: ["/repos"]
`,
			backend:          newStubBackend(intent.TargetLocal, nil),
			wantCapErr:       true,
			wantMismatchCap:  "network.httpConstraints",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
		{
			name: "IP literal in network.allow on kubernetes rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-ip-literal
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: 1.1.1.1
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantSubstring: "IP literal",
		},
		{
			name: "CIDR literal in network.allow on kubernetes rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-cidr-literal
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: 10.0.0.0/8
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantSubstring: "CIDR literal",
		},
		{
			name: "CIDRs extension on kubernetes rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-k8s-cidrs-ext
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    extensions:
      cidrs:
        - 10.20.0.0/16
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantCapErr:    true,
			wantSubstring: "CIDR egress rules are non-portable",
		},
		{
			name: "CIDRs extension on local baseline without CIDRs capability rejected in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-local-cidrs-unsupported
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    extensions:
      cidrs:
        - 10.20.0.0/16
`,
			backend:          newStubBackend(intent.TargetLocal, nil),
			wantCapErr:       true,
			wantMismatchCap:  "network.cidrs",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
		{
			name: "UDP protocol in network.allow rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-udp
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: dns.example.com
        port: 53
        protocol: udp
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: `unsupported protocol "udp"`,
		},
		{
			name: "raw TCP protocol in network.allow rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-tcp
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: db.example.com
        port: 5432
        protocol: tcp
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: `unsupported protocol "tcp"`,
		},
		{
			name: "websocket protocol in network.allow rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-ws-proto
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: ws.example.com
        port: 443
        protocol: wss
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: `unsupported protocol "wss"`,
		},
		{
			name: "allowWebSocketOnHTTP on kubernetes rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-k8s-ws-on-http
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
        protocol: https
    extensions:
      allowWebSocketOnHTTP: true
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantCapErr:    true,
			wantSubstring: "WebSocket upgrades over http/https are non-portable",
		},
		{
			name: "allowWebSocketOnHTTP on local baseline without WebSocketOnHTTP capability rejected in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-local-ws-on-http-unsupported
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
        protocol: https
    extensions:
      allowWebSocketOnHTTP: true
`,
			backend:          newStubBackend(intent.TargetLocal, nil),
			wantCapErr:       true,
			wantMismatchCap:  "network.webSocketOnHTTP",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
		{
			name: "query credential injection rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-cred-query
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
  credentials:
    github:
      source:
        secretRef:
          name: gh-sec
          key: token
      expose: mediated
      env: GITHUB_TOKEN
      hosts:
        - api.github.com
      inject:
        location: query
        header: api_key
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantCapErr:    true,
			wantSubstring: `supports only location "header", not "query"`,
		},
		{
			name: "body credential injection rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-cred-body
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
  credentials:
    github:
      source:
        secretRef:
          name: gh-sec
          key: token
      expose: mediated
      env: GITHUB_TOKEN
      hosts:
        - api.github.com
      inject:
        location: body
        header: api_key
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantCapErr:    true,
			wantSubstring: `supports only location "header", not "body"`,
		},
		{
			name: "unallowed credential host rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-cred-host
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
  credentials:
    gitlab:
      source:
        secretRef:
          name: gl-sec
          key: token
      expose: mediated
      env: GITLAB_TOKEN
      hosts:
        - api.gitlab.com
      inject:
        location: header
        header: Authorization
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantCapErr:    true,
			wantSubstring: "not covered by any http or https rule in spec.network.allow",
		},
		{
			name: "credential on protocol tls rule rejected with ErrCapability",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-cred-on-tls
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: stream.example.com
        port: 443
        protocol: tls
  credentials:
    stream:
      source:
        secretRef:
          name: stream-sec
          key: token
      expose: mediated
      env: STREAM_TOKEN
      hosts:
        - stream.example.com
      inject:
        location: header
        header: Authorization
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantCapErr:    true,
			wantSubstring: `only covered by a protocol "tls" rule`,
		},
		{
			name: "unknown YAML field rejected by strict KnownFields decoder",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-unknown-field
spec:
  runtime:
    target: kubernetes
    runtimeClassName: gvisor
  model:
    provider: anthropic
    model: claude-sonnet-4
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantSubstring: "field runtimeClassName not found",
		},
		{
			name: "C-01 invalid RFC 7230 HTTP header characters rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-header-chars
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.github.com
  credentials:
    github:
      source:
        secretRef:
          name: gh-sec
          key: token
      expose: mediated
      env: GITHUB_TOKEN
      hosts:
        - api.github.com
      inject:
        location: header
        header: "Bad Header: Injected"
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: "invalid RFC 7230 HTTP header name",
		},
		{
			name: "C-03 expose env without unsafeAllowEnv rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-env-no-optin
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  credentials:
    legacy:
      source:
        secretRef:
          name: leg-sec
          key: token
      expose: env
      env: LEGACY_SECRET
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: `expose "env" is disabled by default and requires explicit unsafeAllowEnv: true`,
		},
		{
			name: "C-03 expose env under strict isolation rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-env-strict
spec:
  runtime:
    target: local
  isolation:
    level: strict
  model:
    provider: anthropic
    model: claude-sonnet-4
  credentials:
    legacy:
      source:
        secretRef:
          name: leg-sec
          key: token
      expose: env
      env: LEGACY_SECRET
      unsafeAllowEnv: true
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: `expose "env" is forbidden when isolation.level is "strict"`,
		},
		{
			name: "C-03 expose env with SupportsSnapshots=true rejected fail-closed in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-env-with-snapshots
spec:
  runtime:
    target: kubernetes
  isolation:
    level: sandboxed
  model:
    provider: anthropic
    model: claude-sonnet-4
  credentials:
    legacy:
      source:
        secretRef:
          name: leg-sec
          key: token
      expose: env
      env: LEGACY_SECRET
      unsafeAllowEnv: true
`,
			backend: newStubBackend(intent.TargetKubernetes, func(c *backend.Capabilities) {
				c.Credentials.SupportedExposeModes = append(c.Credentials.SupportedExposeModes, intent.CredentialExposeEnv)
				c.Storage.SupportsSnapshots = true
				c.Storage.ZeroSecretsInSnapshots = true
			}),
			wantCapErr:       true,
			wantMismatchCap:  "credentials.memorySnapshotSafety",
			wantRequestedSub: "expose=env",
			wantAvailableSub: "storage.supportsSnapshots=true",
		},
		{
			name: "W1-P10 C-02 unsafeAllowDirectEgress under strict isolation rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-direct-egress-strict
spec:
  runtime:
    target: kubernetes
  isolation:
    level: strict
  model:
    provider: anthropic
    model: claude-sonnet-4
    gateway:
      required: true
      unsafeAllowDirectEgress: true
`,
			backend:       newStubBackend(intent.TargetKubernetes, nil),
			wantSubstring: `unsafeAllowDirectEgress is forbidden when isolation.level is "strict"`,
		},
		{
			name: "C-02 direct provider host in network.allow rejected",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-c02-direct-provider
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  network:
    default: deny
    allow:
      - host: api.anthropic.com
`,
			backend:       newStubBackend(intent.TargetLocal, nil),
			wantSubstring: "direct provider egress bypass prohibited",
		},
		{
			name: "missing sandbox verification rejected fail-closed in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-unverified-sandbox
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
`,
			backend: newStubBackend(intent.TargetKubernetes, func(c *backend.Capabilities) {
				c.Isolation.VerifiedSandboxRuntime = false
			}),
			wantCapErr:       true,
			wantMismatchCap:  "isolation.verifiedSandboxRuntime",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
		{
			name: "missing BrowserWithoutNoSandbox rejected fail-closed in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-browser-nosandbox
spec:
  runtime:
    target: local
  model:
    provider: anthropic
    model: claude-sonnet-4
  tools:
    browser: true
`,
			backend: newStubBackend(intent.TargetLocal, func(c *backend.Capabilities) {
				c.Tools.BrowserWithoutNoSandbox = false
			}),
			wantCapErr:       true,
			wantMismatchCap:  "tools.browserWithoutNoSandbox",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
		{
			name: "missing SupportsStrictAPIKeyAuth rejected fail-closed in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-gateway-strict-auth
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
`,
			backend: newStubBackend(intent.TargetKubernetes, func(c *backend.Capabilities) {
				c.ModelGateway.SupportsStrictAPIKeyAuth = false
			}),
			wantCapErr:       true,
			wantMismatchCap:  "modelGateway.strictAPIKeyAuth",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
		{
			name: "missing CNIEnforced on kubernetes rejected fail-closed in Negotiate",
			rawYAML: `apiVersion: kubeclaw.ai/v1alpha1
kind: OpenClaw
metadata:
  name: bad-k8s-no-cni
spec:
  runtime:
    target: kubernetes
  model:
    provider: anthropic
    model: claude-sonnet-4
`,
			backend: newStubBackend(intent.TargetKubernetes, func(c *backend.Capabilities) {
				c.Network.CNIEnforced = false
			}),
			wantCapErr:       true,
			wantMismatchCap:  "network.cniEnforced",
			wantRequestedSub: "true",
			wantAvailableSub: "false",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runFullPipeline(ctx, tc.rawYAML, tc.backend, tc.compilerOpts...)
			if err == nil {
				t.Fatalf("expected fail-closed error for %q, got nil", tc.name)
			}
			if tc.wantSubstring != "" && !strings.Contains(err.Error(), tc.wantSubstring) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSubstring, err)
			}
			if tc.wantCapErr {
				if !errors.Is(err, intent.ErrCapability) {
					t.Fatalf("expected errors.Is(err, intent.ErrCapability)=true, got false for %v", err)
				}
				if !backend.IsFailClosed(err) {
					t.Fatalf("expected backend.IsFailClosed(err)=true, got false for %v", err)
				}
			}
			if tc.wantMismatchCap != "" {
				if !errors.Is(err, backend.ErrCapabilityUnsupported) {
					t.Fatalf("expected errors.Is(err, backend.ErrCapabilityUnsupported)=true, got false for %v", err)
				}
				var negErr *NegotiationError
				if !errors.As(err, &negErr) {
					t.Fatalf("expected *NegotiationError via errors.As, got %T (%v)", err, err)
				}
				found := false
				for _, m := range negErr.Mismatches {
					if m.Capability == tc.wantMismatchCap {
						found = true
						if tc.wantRequestedSub != "" && !strings.Contains(m.Requested, tc.wantRequestedSub) {
							t.Fatalf("mismatch %s: expected Requested containing %q, got %q", m.Capability, tc.wantRequestedSub, m.Requested)
						}
						if tc.wantAvailableSub != "" && !strings.Contains(m.Available, tc.wantAvailableSub) {
							t.Fatalf("mismatch %s: expected Available containing %q, got %q", m.Capability, tc.wantAvailableSub, m.Available)
						}
						if strings.TrimSpace(m.Remediation) == "" {
							t.Fatalf("mismatch %s: expected non-empty Remediation", m.Capability)
						}
					}
				}
				if !found {
					t.Fatalf("expected mismatch capability %q in %+v", tc.wantMismatchCap, negErr.Mismatches)
				}
			}
		})
	}
}

func TestValidatePlanCapabilities_AllDimensionsFailClosed(t *testing.T) {
	basePlan := func(target intent.RuntimeTarget) *compiler.CompiledPlan {
		return &compiler.CompiledPlan{
			Mode:           compiler.PlanModeApply,
			Ref:            backend.WorkloadRef{Name: "agent", Namespace: "default", Target: target},
			Target:         target,
			IsolationLevel: intent.IsolationSandboxed,
			SnapshotSafe:   true,
			Requirements: compiler.PlanRequirements{
				IsolationLevel:               intent.IsolationSandboxed,
				RequiresDefaultDeny:          true,
				UsesSingleLabelWildcard:      true,
				Protocols:                    []string{"https"},
				CredentialExposeModes:        []intent.CredentialExposeMode{intent.CredentialExposeMediated, intent.CredentialExposeGateway},
				CredentialInjectionLocations: []string{"header"},
				CredentialProviders:          []string{"default"},
				ModelProviders:               []intent.ModelProvider{intent.ModelProviderAnthropic},
				RequiresModelGateway:         true,
				RequiresPersistence:          true,
				RetentionPolicy:              intent.RetentionRetain,
				RequiresShell:                true,
				RequiresGit:                  true,
				RequiresBrowser:              true,
				MaxSessions:                  20,
			},
		}
	}

	tests := []struct {
		name          string
		plan          func() *compiler.CompiledPlan
		caps          func() backend.Capabilities
		wantCap       string
		wantField     string
		wantComponent backend.Component
		wantRequested string
		wantAvailable string
	}{
		{
			name:          "target mismatch between plan and capabilities",
			plan:          func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetKubernetes) },
			wantCap:       "runtime.target",
			wantField:     "spec.runtime.target",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "local",
			wantAvailable: "kubernetes",
		},
		{
			name: "invalid plan target",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.RuntimeTarget("serverless"))
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "runtime.target",
			wantField:     "spec.runtime.target",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "serverless",
			wantAvailable: "local, kubernetes",
		},
		{
			name: "invalid capabilities target",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Target = intent.RuntimeTarget("invalid")
				return c
			},
			wantCap:       "runtime.target",
			wantField:     "capabilities.target",
			wantComponent: backend.ComponentPreflight,
			wantRequested: "local",
			wantAvailable: "invalid",
		},
		{
			name: "capabilities matrix violating C-03 SupportsMemorySnapshotWithEnv",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Credentials.SupportsMemorySnapshotWithEnv = true
				return c
			},
			wantCap:       "credentials.supportsMemorySnapshotWithEnv",
			wantField:     "capabilities.credentials.supportsMemorySnapshotWithEnv",
			wantComponent: backend.ComponentCredentials,
			wantRequested: "false",
			wantAvailable: "true",
		},
		{
			name: "isolation VerifiedSandboxRuntime false",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Isolation.VerifiedSandboxRuntime = false
				return c
			},
			wantCap:       "isolation.verifiedSandboxRuntime",
			wantField:     "spec.isolation.level",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "isolation level strict unsupported by backend",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.IsolationLevel = intent.IsolationStrict
				p.Requirements.IsolationLevel = intent.IsolationStrict
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Isolation.SupportsStrict = false
				c.Isolation.IsolationLevels = []intent.IsolationLevel{intent.IsolationSandboxed}
				return c
			},
			wantCap:       "isolation.level",
			wantField:     "spec.isolation.level",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "strict",
			wantAvailable: "sandboxed",
		},
		{
			name: "defense-in-depth strict isolation with HasUnsafeEnvCredentials",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.IsolationLevel = intent.IsolationStrict
				p.Requirements.IsolationLevel = intent.IsolationStrict
				p.Requirements.HasUnsafeEnvCredentials = true
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "isolation.strict.noUnsafeEnvCredentials",
			wantField:     "spec.credentials",
			wantComponent: backend.ComponentCredentials,
			wantRequested: "expose=env",
			wantAvailable: "mediated, gateway",
		},
		{
			name: "defense-in-depth strict isolation with AllowsDirectModelEgress",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.IsolationLevel = intent.IsolationStrict
				p.Requirements.IsolationLevel = intent.IsolationStrict
				p.Requirements.AllowsDirectModelEgress = true
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "isolation.strict.noUnsafeDirectModelEgress",
			wantField:     "spec.model.gateway.unsafeAllowDirectEgress",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "unsafeAllowDirectEgress=true",
			wantAvailable: "unsafeAllowDirectEgress=false",
		},
		{
			name: "network DefaultDeny false in backend capabilities",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Network.DefaultDeny = false
				return c
			},
			wantCap:       "network.defaultDeny",
			wantField:     "spec.network.default",
			wantComponent: backend.ComponentNetworkPolicy,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "network non-deny default in compiled network operation",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Operations = []compiler.Operation{
					{
						ID:        "apply-network-policy",
						Kind:      compiler.OperationApplyNetworkPolicy,
						Component: backend.ComponentNetworkPolicy,
						Spec: compiler.OperationSpec{
							NetworkPolicy: &compiler.NetworkPolicyOperationSpec{
								Default: "allow",
							},
						},
					},
				}
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "network.defaultDeny",
			wantField:     "spec.network.default",
			wantComponent: backend.ComponentNetworkPolicy,
			wantRequested: "allow",
			wantAvailable: "deny",
		},
		{
			name: "network ExactFQDN false when plan uses exact FQDN",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Operations = []compiler.Operation{
					{
						ID:        "apply-network-policy",
						Kind:      compiler.OperationApplyNetworkPolicy,
						Component: backend.ComponentNetworkPolicy,
						Spec: compiler.OperationSpec{
							NetworkPolicy: &compiler.NetworkPolicyOperationSpec{
								Default: "deny",
								Allow: []intent.NetworkAllowRuleIntent{
									{Host: "api.github.com", Port: 443, Protocol: "https"},
								},
							},
						},
					},
				}
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Network.ExactFQDN = false
				return c
			},
			wantCap:       "network.exactFQDN",
			wantField:     "spec.network.allow",
			wantComponent: backend.ComponentNetworkPolicy,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "network SingleLabelWildcard unsupported",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Network.SingleLabelWildcard = false
				return c
			},
			wantCap:       "network.singleLabelWildcard",
			wantField:     "spec.network.allow",
			wantComponent: backend.ComponentNetworkPolicy,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "network MultiLabelWildcard unsupported",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.UsesMultiLabelWildcard = true
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "network.multiLabelWildcard",
			wantField:     "spec.network.allow",
			wantComponent: backend.ComponentNetworkPolicy,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "network protocol unsupported",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.Protocols = []string{"https", "quic"}
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "network.protocol",
			wantField:     "spec.network.allow.protocol",
			wantComponent: backend.ComponentNetworkPolicy,
			wantRequested: "quic",
			wantAvailable: "https, http, tls",
		},
		{
			name: "network CNIEnforced false on kubernetes target",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetKubernetes) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
				c.Network.CNIEnforced = false
				return c
			},
			wantCap:       "network.cniEnforced",
			wantField:     "spec.runtime.target",
			wantComponent: backend.ComponentNetworkPolicy,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "credentials expose mode unsupported",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.CredentialExposeModes = []intent.CredentialExposeMode{intent.CredentialExposeEnv}
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "credentials.exposeMode",
			wantField:     "spec.credentials.expose",
			wantComponent: backend.ComponentCredentials,
			wantRequested: "env",
			wantAvailable: "mediated, gateway",
		},
		{
			name: "credentials injection location unsupported",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.CredentialInjectionLocations = []string{"query"}
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "credentials.injectionLocation",
			wantField:     "spec.credentials.inject.location",
			wantComponent: backend.ComponentCredentials,
			wantRequested: "query",
			wantAvailable: "header",
		},
		{
			name: "credentials secret provider unsupported",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.CredentialProviders = []string{"custom-hsm"}
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "credentials.provider",
			wantField:     "spec.credentials.source.provider",
			wantComponent: backend.ComponentCredentials,
			wantRequested: "custom-hsm",
			wantAvailable: "default, env, vault, aws, gcp, 1password",
		},
		{
			name: "credentials C-03 IncompatibleWithMemorySnapshot with SupportsSnapshots=true",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetKubernetes)
				p.Requirements.IncompatibleWithMemorySnapshot = true
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
				c.Storage.SupportsSnapshots = true
				c.Storage.ZeroSecretsInSnapshots = true
				return c
			},
			wantCap:       "credentials.memorySnapshotSafety",
			wantField:     "spec.credentials",
			wantComponent: backend.ComponentCredentials,
			wantRequested: "expose=env",
			wantAvailable: "storage.supportsSnapshots=true",
		},
		{
			name: "modelGateway provider unsupported",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.ModelProviders = []intent.ModelProvider{intent.ModelProviderVertex}
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.ModelGateway.SupportedProviders = []intent.ModelProvider{intent.ModelProviderAnthropic}
				return c
			},
			wantCap:       "modelGateway.provider",
			wantField:     "spec.model.provider",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "vertex",
			wantAvailable: "anthropic",
		},
		{
			name: "modelGateway SupportsStrictAPIKeyAuth false when gateway required",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.ModelGateway.SupportsStrictAPIKeyAuth = false
				return c
			},
			wantCap:       "modelGateway.strictAPIKeyAuth",
			wantField:     "spec.model.gateway.required",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "modelGateway BlocksDirectProviderEgress false when gateway required and direct egress not allowed",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.ModelGateway.BlocksDirectProviderEgress = false
				return c
			},
			wantCap:       "modelGateway.blocksDirectProviderEgress",
			wantField:     "spec.model.gateway",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "modelGateway defense-in-depth C-02 direct provider host in compiled network operation",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Operations = []compiler.Operation{
					{
						ID:        "apply-network-policy",
						Kind:      compiler.OperationApplyNetworkPolicy,
						Component: backend.ComponentNetworkPolicy,
						Spec: compiler.OperationSpec{
							NetworkPolicy: &compiler.NetworkPolicyOperationSpec{
								Default: "deny",
								Allow: []intent.NetworkAllowRuleIntent{
									{Host: "api.anthropic.com", Port: 443, Protocol: "https"},
								},
							},
						},
					},
				}
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "modelGateway.directProviderEgressBlocked",
			wantField:     "spec.network.allow",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "api.anthropic.com",
			wantAvailable: "blocked while model gateway mediation is active",
		},
		{
			name: "modelGateway SupportsRateLimitsRPM false when RPM required",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.RequiresRPM = true
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.ModelGateway.SupportsRateLimitsRPM = false
				return c
			},
			wantCap:       "modelGateway.rateLimitsRPM",
			wantField:     "spec.model.limits.requestsPerMinute",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "modelGateway SupportsRateLimitsTPM false when TPM required",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.RequiresTPM = true
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.ModelGateway.SupportsRateLimitsTPM = false
				return c
			},
			wantCap:       "modelGateway.rateLimitsTPM",
			wantField:     "spec.model.limits.tokensPerMinute",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "modelGateway SupportsFallbacks false when fallbacks required",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.RequiresFallbacks = true
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.ModelGateway.SupportsFallbacks = false
				return c
			},
			wantCap:       "modelGateway.fallbacks",
			wantField:     "spec.model.fallbacks",
			wantComponent: backend.ComponentModelGateway,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "storage SupportsPersistence false when persistence required",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Storage.SupportsPersistence = false
				return c
			},
			wantCap:       "storage.persistence",
			wantField:     "spec.persistence.enabled",
			wantComponent: backend.ComponentStorage,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "storage retention policy unsupported",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.RetentionPolicy = intent.RetentionDelete
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Storage.SupportedRetentionPolicies = []intent.RetentionPolicy{intent.RetentionRetain}
				return c
			},
			wantCap:       "storage.retentionPolicy",
			wantField:     "spec.persistence.retention",
			wantComponent: backend.ComponentStorage,
			wantRequested: "delete",
			wantAvailable: "retain",
		},
		{
			name: "storage ZeroSecretsInSnapshots false when snapshots enabled",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetKubernetes) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetKubernetes)
				c.Storage.SupportsSnapshots = true
				c.Storage.ZeroSecretsInSnapshots = false
				return c
			},
			wantCap:       "storage.zeroSecretsInSnapshots",
			wantField:     "spec.persistence",
			wantComponent: backend.ComponentStorage,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "tools SupportsShell false when shell required",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Tools.SupportsShell = false
				return c
			},
			wantCap:       "tools.shell",
			wantField:     "spec.tools.shell",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "tools SupportsGit false when git required",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Tools.SupportsGit = false
				return c
			},
			wantCap:       "tools.git",
			wantField:     "spec.tools.git",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "tools SupportsBrowser false when browser required",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Tools.SupportsBrowser = false
				return c
			},
			wantCap:       "tools.browser",
			wantField:     "spec.tools.browser",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "tools BrowserSeparateSandbox false when browser required (ADR-012/C-08)",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Tools.BrowserSeparateSandbox = false
				return c
			},
			wantCap:       "tools.browserSeparateSandbox",
			wantField:     "spec.tools.browser",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "tools BrowserWithoutNoSandbox false when browser required (ADR-012/C-08)",
			plan: func() *compiler.CompiledPlan { return basePlan(intent.TargetLocal) },
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Tools.BrowserWithoutNoSandbox = false
				return c
			},
			wantCap:       "tools.browserWithoutNoSandbox",
			wantField:     "spec.tools.browser",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "scale SupportsIdleSuspend false when idleSuspend required",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.RequiresIdleSuspend = true
				return p
			},
			caps:          func() backend.Capabilities { return backend.PortableBaselineCapabilities(intent.TargetLocal) },
			wantCap:       "scale.idleSuspend",
			wantField:     "spec.scale.idleSuspend",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "true",
			wantAvailable: "false",
		},
		{
			name: "scale MaxSessions exceeds MaxSessionsLimit",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.MaxSessions = 250
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Scale.MaxSessionsLimit = 100
				return c
			},
			wantCap:       "scale.maxSessionsLimit",
			wantField:     "spec.scale.maxSessions",
			wantComponent: backend.ComponentRuntime,
			wantRequested: "250",
			wantAvailable: "<= 100",
		},
		{
			name: "telemetry SupportsOTLP false when telemetry required",
			plan: func() *compiler.CompiledPlan {
				p := basePlan(intent.TargetLocal)
				p.Requirements.RequiresTelemetry = true
				return p
			},
			caps: func() backend.Capabilities {
				c := backend.PortableBaselineCapabilities(intent.TargetLocal)
				c.Telemetry.SupportsOTLP = false
				return c
			},
			wantCap:       "telemetry.otlp",
			wantField:     "telemetry.enabled",
			wantComponent: backend.ComponentTelemetry,
			wantRequested: "true",
			wantAvailable: "false",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePlanCapabilities(tc.plan(), tc.caps())
			if err == nil {
				t.Fatalf("expected capability validation failure for %s, got nil", tc.name)
			}
			if !errors.Is(err, intent.ErrCapability) {
				t.Fatalf("expected errors.Is(err, intent.ErrCapability)=true, got false: %v", err)
			}
			if !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("expected errors.Is(err, backend.ErrCapabilityUnsupported)=true, got false: %v", err)
			}
			if !backend.IsFailClosed(err) {
				t.Fatalf("expected backend.IsFailClosed(err)=true, got false: %v", err)
			}

			var negErr *NegotiationError
			if !errors.As(err, &negErr) {
				t.Fatalf("expected *NegotiationError, got %T", err)
			}
			var matched *Mismatch
			for i := range negErr.Mismatches {
				if negErr.Mismatches[i].Capability == tc.wantCap {
					matched = &negErr.Mismatches[i]
					break
				}
			}
			if matched == nil {
				t.Fatalf("expected mismatch capability %q in %+v", tc.wantCap, negErr.Mismatches)
			}
			if matched.Field != tc.wantField {
				t.Fatalf("expected field %q, got %q", tc.wantField, matched.Field)
			}
			if matched.Component != tc.wantComponent {
				t.Fatalf("expected component %q, got %q", tc.wantComponent, matched.Component)
			}
			if !strings.Contains(matched.Requested, tc.wantRequested) {
				t.Fatalf("expected Requested containing %q, got %q", tc.wantRequested, matched.Requested)
			}
			if !strings.Contains(matched.Available, tc.wantAvailable) {
				t.Fatalf("expected Available containing %q, got %q", tc.wantAvailable, matched.Available)
			}
			if strings.TrimSpace(matched.Remediation) == "" {
				t.Fatal("expected non-empty Remediation message")
			}
			msg := negErr.Error()
			if !strings.Contains(msg, "requested=") || !strings.Contains(msg, "available=") || !strings.Contains(msg, "remediation:") {
				t.Fatalf("NegotiationError.Error() missing requested/available/remediation formatting: %s", msg)
			}
		})
	}
}

func TestNegotiate_EdgeCasesAndMultiMismatchAccumulation(t *testing.T) {
	ctx := context.Background()

	t.Run("nil plan fails closed", func(t *testing.T) {
		b := newStubBackend(intent.TargetLocal, nil)
		err := Negotiate(ctx, b, nil)
		if !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("expected ErrCapabilityUnsupported & intent.ErrCapability for nil plan, got %v", err)
		}
		if err2 := ValidatePlanCapabilities(nil, backend.PortableBaselineCapabilities(intent.TargetLocal)); !errors.Is(err2, backend.ErrCapabilityUnsupported) {
			t.Fatalf("expected ErrCapabilityUnsupported for nil plan in ValidatePlanCapabilities, got %v", err2)
		}
	})

	t.Run("nil backend fails closed", func(t *testing.T) {
		plan := &compiler.CompiledPlan{Target: intent.TargetLocal}
		err := Negotiate(ctx, nil, plan)
		if !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("expected ErrCapabilityUnsupported & intent.ErrCapability for nil backend, got %v", err)
		}
	})

	t.Run("backend Capabilities error fails closed", func(t *testing.T) {
		b := newStubBackend(intent.TargetLocal, nil)
		b.capsErr = errors.New("daemon unreachable")
		plan := &compiler.CompiledPlan{Target: intent.TargetLocal}
		err := Negotiate(ctx, b, plan)
		if !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("expected ErrCapabilityUnsupported & intent.ErrCapability, got %v", err)
		}
		if !strings.Contains(err.Error(), "daemon unreachable") {
			t.Fatalf("expected underlying error message in NegotiationError, got %v", err)
		}
	})

	t.Run("multi-mismatch accumulation reports all unsupported capabilities", func(t *testing.T) {
		plan := &compiler.CompiledPlan{
			Target:         intent.TargetKubernetes,
			IsolationLevel: intent.IsolationStrict,
			Requirements: compiler.PlanRequirements{
				IsolationLevel:       intent.IsolationStrict,
				RequiresDefaultDeny:  true,
				RequiresModelGateway: true,
				RequiresBrowser:      true,
				RequiresIdleSuspend:  true,
				RequiresTelemetry:    true,
			},
		}
		b := newStubBackend(intent.TargetKubernetes, func(c *backend.Capabilities) {
			c.Isolation.VerifiedSandboxRuntime = false
			c.Network.CNIEnforced = false
			c.ModelGateway.SupportsStrictAPIKeyAuth = false
			c.Tools.BrowserWithoutNoSandbox = false
			c.Scale.SupportsIdleSuspend = false
			c.Telemetry.SupportsOTLP = false
		})

		err := Negotiate(ctx, b, plan)
		if err == nil {
			t.Fatal("expected multi-mismatch error, got nil")
		}
		var negErr *NegotiationError
		if !errors.As(err, &negErr) {
			t.Fatalf("expected *NegotiationError, got %T", err)
		}
		if len(negErr.Mismatches) != 6 {
			t.Fatalf("expected 6 accumulated mismatches, got %d: %+v", len(negErr.Mismatches), negErr.Mismatches)
		}
	})
}

func TestCapabilityPackageZeroBackendAbstractionLeaks(t *testing.T) {
	raw, err := os.ReadFile("negotiator.go")
	if err != nil {
		t.Fatalf("read negotiator.go: %v", err)
	}
	lower := strings.ToLower(string(raw))
	forbidden := []string{
		"actor",
		"actortemplate",
		"workerpool",
		"sandboxconfig",
		"csidriverconfig",
		"runtimeclass",
		"egresspolicy",
		"agentgateway",
		"agentrouter",
		"kagent",
		"sbx",
		"durabledir",
		"gvisor",
		"runsc",
		"litellm",
		"blocky",
		"cilium",
		"cdp",
		"no-sandbox",
		"virtiofs",
		"pvc",
		"storageclass",
		"snapshotfidelity",
		"replaceheaders",
		"ate-secret",
		"k8s-credential-provider",
		"docker",
		"substrate",
		"atenet",
		"ateworker",
		"statefulset",
		"tailscale",
		"clickstack",
		"skillstack",
		"envoy",
		"helm",
		"rustfs",
	}
	for _, term := range forbidden {
		if strings.Contains(lower, term) {
			t.Errorf("internal/capability/negotiator.go contains forbidden backend term %q", term)
		}
	}
}
