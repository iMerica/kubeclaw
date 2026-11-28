package substrate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/api/v1alpha1"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/compiler"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
	"github.com/iMerica/kubeclaw/internal/openclaw"
	"github.com/iMerica/kubeclaw/internal/ownership"
	"github.com/iMerica/kubeclaw/internal/policy/capability"
	"github.com/iMerica/kubeclaw/internal/status"
)

type stubClusterProbe struct {
	cert    bootstrap.CertificateAPIsStatus
	certErr error
	sub     bootstrap.SubstrateControlPlaneStatus
	subErr  error
	node    bootstrap.NodeSysctlStatus
	nodeErr error
	cni     bootstrap.CNIProbeResult
	cniErr  error
}

func (s *stubClusterProbe) CheckCertificateAPIs(context.Context) (bootstrap.CertificateAPIsStatus, error) {
	return s.cert, s.certErr
}

func (s *stubClusterProbe) CheckSubstrateControlPlane(context.Context) (bootstrap.SubstrateControlPlaneStatus, error) {
	return s.sub, s.subErr
}

func (s *stubClusterProbe) CheckNodeSysctl(context.Context) (bootstrap.NodeSysctlStatus, error) {
	return s.node, s.nodeErr
}

func (s *stubClusterProbe) CheckCNIEnforcement(context.Context) (bootstrap.CNIProbeResult, error) {
	return s.cni, s.cniErr
}

func healthyClusterProbe() *stubClusterProbe {
	return &stubClusterProbe{
		cert: bootstrap.CertificateAPIsStatus{
			HasPodCertificateRequest:        true,
			HasClusterTrustBundle:           true,
			HasClusterTrustBundleProjection: true,
			TrustBundles: []string{
				bootstrap.TrustBundleEgressMITM,
				bootstrap.TrustBundleSystemRoots,
			},
		},
		sub: bootstrap.SubstrateControlPlaneStatus{
			AteAPIServerReady:              true,
			AteControllerReady:             true,
			AteletDaemonSetReady:           true,
			AtenetEgressReady:              true,
			AtenetEgressDNSLookupFamily:    bootstrap.DNSLookupFamilyV4Only,
			GVisorSandboxConfigPresent:     true,
			GVisorSandboxConfigName:        bootstrap.GVisorSandboxConfigName,
			WorkerPoolSandboxClassResolved: true,
		},
		node: bootstrap.NodeSysctlStatus{
			NodesChecked:          2,
			AllProxyARPEnabled:    true,
			DualStackIPv6Verified: false,
		},
		cni: bootstrap.CNIProbeResult{
			NetworkPolicyAPIPresent:  true,
			ActiveProbeExecuted:      true,
			DefaultDenyBlockedEgress: true,
			CNIName:                  "kindnetd-nftables",
		},
	}
}

func boolPtr(v bool) *bool { return &v }

func newTestBackend(t *testing.T, probe bootstrap.ClusterProbe, mutate func(*Config)) (*Backend, *FakeSubstrateClient) {
	t.Helper()
	client := NewFakeSubstrateClient()
	cfg := Config{
		Client:       client,
		ClusterProbe: probe,
		Now:          func() time.Time { return time.Unix(1700000000, 0).UTC() },
		// internal/openclaw.Render requires a model gateway endpoint.
		ModelGatewayEndpoint: testModelGatewayEndpoint,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	b, err := New(cfg)
	if err != nil {
		t.Fatalf("New(cfg) unexpected error: %v", err)
	}
	return b, client
}

func canonicalK8sIntent(t *testing.T, name, namespace string, gen int64) (*v1alpha1.OpenClaw, *intent.OpenClawIntent) {
	t.Helper()
	oc := conformance.CanonicalPortableOpenClaw(name, intent.TargetKubernetes)
	if namespace != "" {
		oc.Namespace = namespace
	}
	oc.Generation = gen
	in, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("intent.Normalize failed: %v", err)
	}
	return oc, in
}

// compositeConformanceBackend plugs our real substrate.Backend into conformance.RunPortableSuite
// alongside FakeBackend for the remaining 5 non-runtime sub-backends.
type compositeConformanceBackend struct {
	runtime *Backend
	fake    *conformance.FakeBackend
}

func (c *compositeConformanceBackend) Target() intent.RuntimeTarget { return intent.TargetKubernetes }
func (c *compositeConformanceBackend) Name() string                 { return "kubernetes-agent-substrate-v1.0.1" }
func (c *compositeConformanceBackend) Capabilities(ctx context.Context) (backend.Capabilities, error) {
	return c.runtime.Capabilities(ctx)
}
func (c *compositeConformanceBackend) Runtime() backend.RuntimeBackend             { return c.runtime }
func (c *compositeConformanceBackend) NetworkPolicy() backend.NetworkPolicyBackend { return c.fake }
func (c *compositeConformanceBackend) Credentials() backend.CredentialBackend      { return c.fake }
func (c *compositeConformanceBackend) ModelGateway() backend.ModelGatewayBackend   { return c.fake }
func (c *compositeConformanceBackend) Storage() backend.StorageBackend             { return c.fake }
func (c *compositeConformanceBackend) Telemetry() backend.TelemetryBackend         { return c.fake }

func TestPreflightFailClosedNT01AndDynamicCapabilities(t *testing.T) {
	cases := []struct {
		name               string
		mutateProbe        func(*stubClusterProbe)
		wantSandboxVerif   bool
		wantCNIEnforced    bool
		wantFailClosedErr  bool
		wantMessageSubstrs []string
	}{
		{
			name: "missing certificates.k8s.io/v1beta1 PodCertificateRequest and ClusterTrustBundle",
			mutateProbe: func(p *stubClusterProbe) {
				p.cert.HasPodCertificateRequest = false
				p.cert.HasClusterTrustBundle = false
			},
			wantSandboxVerif:   false,
			wantCNIEnforced:    true,
			wantFailClosedErr:  true,
			wantMessageSubstrs: []string{"certificates.k8s.io/v1beta1", "PodCertificateRequest"},
		},
		{
			name: "missing gvisor SandboxConfig never falls back to runc",
			mutateProbe: func(p *stubClusterProbe) {
				p.sub.GVisorSandboxConfigPresent = false
				p.sub.WorkerPoolSandboxClassResolved = false
			},
			wantSandboxVerif:   false,
			wantCNIEnforced:    true,
			wantFailClosedErr:  true,
			wantMessageSubstrs: []string{"gvisor-default", "no runc fallback"},
		},
		{
			name: "missing node proxy_arp=1",
			mutateProbe: func(p *stubClusterProbe) {
				p.node.AllProxyARPEnabled = false
				p.node.FailingNodes = []string{"worker-0"}
			},
			wantSandboxVerif:   false,
			wantCNIEnforced:    true,
			wantFailClosedErr:  true,
			wantMessageSubstrs: []string{"proxy_arp"},
		},
		{
			name: "missing live CNI NetworkPolicy enforcement (API present, probe not executed)",
			mutateProbe: func(p *stubClusterProbe) {
				p.cni.NetworkPolicyAPIPresent = true
				p.cni.ActiveProbeExecuted = false
				p.cni.DefaultDenyBlockedEgress = false
			},
			wantSandboxVerif:   true,
			wantCNIEnforced:    false,
			wantFailClosedErr:  true,
			wantMessageSubstrs: []string{"CNI NetworkPolicy"},
		},
		{
			name: "live CNI NetworkPolicy probe detected egress leak",
			mutateProbe: func(p *stubClusterProbe) {
				p.cni.NetworkPolicyAPIPresent = true
				p.cni.ActiveProbeExecuted = true
				p.cni.DefaultDenyBlockedEgress = false
			},
			wantSandboxVerif:   true,
			wantCNIEnforced:    false,
			wantFailClosedErr:  true,
			wantMessageSubstrs: []string{"egress leak"},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			probe := healthyClusterProbe()
			tc.mutateProbe(probe)

			b, client := newTestBackend(t, probe, nil)

			res, err := b.Preflight(ctx)
			if err == nil {
				t.Fatalf("Preflight() succeeded, want fail-closed error")
			}
			if res.Ready {
				t.Fatalf("PreflightResult.Ready = true, want false")
			}
			if tc.wantFailClosedErr && !backend.IsFailClosed(err) {
				t.Fatalf("backend.IsFailClosed(%v) = false, want true", err)
			}
			for _, sub := range tc.wantMessageSubstrs {
				if !strings.Contains(err.Error(), sub) {
					t.Fatalf("Preflight error %q missing expected substring %q", err.Error(), sub)
				}
			}

			// Capabilities(ctx) must dynamically reflect preflight state (never hardcoded true).
			caps, capErr := b.Capabilities(ctx)
			if capErr != nil {
				t.Fatalf("Capabilities(ctx) unexpected error: %v", capErr)
			}
			if caps.Isolation.VerifiedSandboxRuntime != tc.wantSandboxVerif {
				t.Fatalf("Capabilities.Isolation.VerifiedSandboxRuntime = %v, want %v",
					caps.Isolation.VerifiedSandboxRuntime, tc.wantSandboxVerif)
			}
			if caps.Network.CNIEnforced != tc.wantCNIEnforced {
				t.Fatalf("Capabilities.Network.CNIEnforced = %v, want %v",
					caps.Network.CNIEnforced, tc.wantCNIEnforced)
			}

			// Ensure must fail closed and make ZERO mutations against SubstrateClient.
			_, desired := canonicalK8sIntent(t, "nt01-workload", "tenant-a", 1)
			if _, ensureErr := b.Ensure(ctx, desired, backend.ApplyOptions{}); ensureErr == nil {
				t.Fatal("Ensure succeeded despite failed Preflight, want fail-closed error")
			}
			if len(client.Calls()) != 0 {
				t.Fatalf("Ensure mutated SubstrateClient despite failed Preflight: %+v", client.Calls())
			}

			// capability.Negotiate must also fail closed against dynamically reported Capabilities.
			comp := compiler.NewCompiler()
			plan, err := comp.Compile(desired)
			if err != nil {
				t.Fatalf("Compile failed: %v", err)
			}
			composite := &compositeConformanceBackend{
				runtime: b,
				fake:    conformance.NewFakeBackend(intent.TargetKubernetes),
			}
			negErr := capability.Negotiate(ctx, composite, plan)
			if negErr == nil || !errors.Is(negErr, backend.ErrCapabilityUnsupported) {
				t.Fatalf("capability.Negotiate returned %v, want ErrCapabilityUnsupported", negErr)
			}
		})
	}

	t.Run("nil cluster probe fails closed", func(t *testing.T) {
		b, err := New(Config{Client: NewFakeSubstrateClient()})
		if err != nil {
			t.Fatalf("New failed: %v", err)
		}
		res, pfErr := b.Preflight(context.Background())
		if pfErr == nil || res.Ready {
			t.Fatalf("expected fail-closed preflight with nil probe, got ready=%v err=%v", res.Ready, pfErr)
		}
		caps, _ := b.Capabilities(context.Background())
		if caps.Isolation.VerifiedSandboxRuntime || caps.Network.CNIEnforced || caps.Network.DefaultDeny {
			t.Fatalf("expected all runtime security capabilities false on nil probe, got %+v", caps)
		}
	})

	t.Run("runc sandbox class rejected fail-closed", func(t *testing.T) {
		if _, err := New(Config{
			Client:       NewFakeSubstrateClient(),
			ClusterProbe: healthyClusterProbe(),
			SandboxClass: "runc",
		}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("New with SandboxClass=runc returned %v, want ErrCapabilityUnsupported", err)
		}
	})
}

func TestC06WorkerPoolMemoryPaddingNonRootAndTenantIsolation(t *testing.T) {
	ctx := context.Background()
	b, client := newTestBackend(t, healthyClusterProbe(), nil)

	ocA, inA := canonicalK8sIntent(t, "agent-alpha", "tenant-alpha", 1)
	ocB, inB := canonicalK8sIntent(t, "agent-beta", "tenant-beta", 1)

	if _, err := b.Ensure(ctx, inA, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(ocA), backend.ComponentRuntime),
	}); err != nil {
		t.Fatalf("Ensure tenant-alpha failed: %v", err)
	}
	if _, err := b.Ensure(ctx, inB, backend.ApplyOptions{
		OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(ocB), backend.ComponentRuntime),
	}); err != nil {
		t.Fatalf("Ensure tenant-beta failed: %v", err)
	}

	// Verify per-tenant isolated WorkerPool namespaces & labels.
	wpA, ok := client.GetWorkerPool("kubeclaw-workers-tenant-alpha", "agent-alpha-pool")
	if !ok {
		t.Fatal("expected WorkerPool in dedicated namespace kubeclaw-workers-tenant-alpha")
	}
	wpB, ok := client.GetWorkerPool("kubeclaw-workers-tenant-beta", "agent-beta-pool")
	if !ok {
		t.Fatal("expected WorkerPool in dedicated namespace kubeclaw-workers-tenant-beta")
	}
	if wpA.Namespace == wpB.Namespace {
		t.Fatalf("multi-tenant WorkerPools must not share namespace: %q", wpA.Namespace)
	}
	if wpA.Labels[LabelWorkerPoolIsolation] != WorkerPoolIsolationValue || wpA.Labels[LabelTenant] != "tenant-alpha" {
		t.Fatalf("WorkerPool missing per-tenant isolation metadata: %+v", wpA.Labels)
	}
	if len(wpA.SandboxClasses) != 1 || wpA.SandboxClasses[0].Name != GVisorSandboxClass {
		t.Fatalf("WorkerPool SandboxClasses = %+v, want [gvisor]", wpA.SandboxClasses)
	}

	// Verify +256 MiB WorkerPool memory padding above Actor memory limits (C-06 / W0-P04).
	templatesA, err := client.ListActorTemplates(ctx, atespaceNameForRef(backend.WorkloadRefFromIntent(inA)))
	if err != nil {
		t.Fatalf("ListActorTemplates failed: %v", err)
	}
	if len(templatesA) != 1 {
		t.Fatalf("expected 1 ActorTemplate for agent-alpha, got %d", len(templatesA))
	}
	tmpl := templatesA[0]
	wantMinMem := tmpl.Resources.MemoryBytes + MinWorkerPoolMemoryPaddingBytes
	if wpA.MemoryLimitBytes < wantMinMem {
		t.Fatalf("WorkerPool.MemoryLimitBytes = %d, want >= %d (Actor %d + 256 MiB)",
			wpA.MemoryLimitBytes, wantMinMem, tmpl.Resources.MemoryBytes)
	}
	if wpA.AvailableMemoryBytes() < tmpl.Resources.MemoryBytes {
		t.Fatalf("WorkerPool.AvailableMemoryBytes (%d) < Actor memory (%d): would deadlock AssignWorker",
			wpA.AvailableMemoryBytes(), tmpl.Resources.MemoryBytes)
	}

	// Verify non-root hardened Actor container SecurityContext (C-06).
	if len(tmpl.Containers) != 1 {
		t.Fatalf("expected 1 container in ActorTemplate, got %d", len(tmpl.Containers))
	}
	sc := tmpl.Containers[0].SecurityContext
	if !sc.RunAsNonRoot || sc.RunAsUser != 1000 || sc.AllowPrivilegeEscalation || !sc.ReadOnlyRootFilesystem || !slices.Contains(sc.CapabilitiesDrop, "ALL") {
		t.Fatalf("Actor container SecurityContext not hardened per C-06: %+v", sc)
	}

	// Negative test: under-padded WorkerPoolMemoryBytes (equal to Actor memory — W0-P04 trap) rejected fail-closed.
	if _, err := New(Config{
		Client:                NewFakeSubstrateClient(),
		ClusterProbe:          healthyClusterProbe(),
		ActorMemoryBytes:      2 * 1024 * 1024 * 1024,
		WorkerPoolMemoryBytes: 2 * 1024 * 1024 * 1024, // missing +256 MiB padding
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("under-padded WorkerPoolMemoryBytes returned %v, want ErrPolicyViolation", err)
	}

	// Negative test: under-padded WorkerPoolMemoryPaddingBytes (< 256 MiB) rejected fail-closed.
	if _, err := New(Config{
		Client:                       NewFakeSubstrateClient(),
		ClusterProbe:                 healthyClusterProbe(),
		WorkerPoolMemoryPaddingBytes: 64 * 1024 * 1024, // exactly 64 MiB — insufficient margin
	}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("under-padded WorkerPoolMemoryPaddingBytes returned %v, want ErrPolicyViolation", err)
	}

	// Negative test: FakeSubstrateClient directly enforces W0-P04 64 MiB AssignWorker reservation trap.
	rawClient := NewFakeSubstrateClient()
	_, _ = rawClient.EnsureAtespace(ctx, Atespace{Name: "unpadded-ate"})
	_, _ = rawClient.EnsureWorkerPool(ctx, WorkerPool{
		Namespace:          "kubeclaw-workers-unpadded",
		Name:               "tight-pool",
		WorkerImage:        PinnedWorkerImage,
		SandboxClasses:     []SandboxClassRef{{Name: GVisorSandboxClass}},
		CPULimitMillicores: 2000,
		MemoryLimitBytes:   2 * 1024 * 1024 * 1024, // 2 GiB -> 1984 MiB available after 64 MiB overhead
	})
	_, _ = rawClient.EnsureActorTemplate(ctx, ActorTemplate{
		Atespace:     "unpadded-ate",
		Name:         "tight-tmpl",
		SandboxClass: GVisorSandboxClass,
		Containers:   []ActorContainerSpec{{Name: "openclaw", Image: PinnedOpenClawImage}},
		Resources:    ActorResourceRequirements{CPUMillicores: 2000, MemoryBytes: 2 * 1024 * 1024 * 1024},
	})
	if _, err := rawClient.EnsureActor(ctx, Actor{
		Atespace:        "unpadded-ate",
		Name:            "tight-actor",
		TemplateName:    "tight-tmpl",
		WorkerNamespace: "kubeclaw-workers-unpadded",
		WorkerPoolName:  "tight-pool",
	}); !errors.Is(err, backend.ErrConflict) || !strings.Contains(err.Error(), "AssignWorker") {
		t.Fatalf("expected FakeSubstrateClient AssignWorker memory deadlock error, got: %v", err)
	}

	// Negative test: ValidateActorTemplateSecurity rejects root/privileged/missing-cap-drop/--no-sandbox.
	badSpecs := []struct {
		name   string
		mutate func(*ActorTemplate)
	}{
		{"runAsNonRoot=false", func(at *ActorTemplate) { at.Containers[0].SecurityContext.RunAsNonRoot = false }},
		{"runAsUser=0", func(at *ActorTemplate) { at.Containers[0].SecurityContext.RunAsUser = 0 }},
		{"allowPrivilegeEscalation=true", func(at *ActorTemplate) { at.Containers[0].SecurityContext.AllowPrivilegeEscalation = true }},
		{"missing capabilities drop ALL", func(at *ActorTemplate) { at.Containers[0].SecurityContext.CapabilitiesDrop = []string{"NET_RAW"} }},
		{"--no-sandbox arg", func(at *ActorTemplate) { at.Containers[0].Args = append(at.Containers[0].Args, "--no-sandbox") }},
		{"sandbox class runc", func(at *ActorTemplate) { at.SandboxClass = "runc" }},
	}
	for _, bs := range badSpecs {
		t.Run("reject_"+bs.name, func(t *testing.T) {
			mut := tmpl.Clone()
			bs.mutate(&mut)
			if err := ValidateActorTemplateSecurity(mut, false); err == nil || !backend.IsFailClosed(err) {
				t.Fatalf("ValidateActorTemplateSecurity(%s) = %v, want fail-closed error", bs.name, err)
			}
		})
	}
}

func TestC04ZeroSharedSecretsInGoldenTemplatesNT09AndHardenedOpenClawConfig(t *testing.T) {
	ctx := context.Background()
	b, client := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
		cfg.ModelGatewayEndpoint = "https://model-gateway.kubeclaw-model-gateway.svc.cluster.local:8080"
		cfg.BrowserBrokerEndpoint = "https://browser-broker.kubeclaw-system.svc.cluster.local:9443"
		cfg.AllowedOrigins = []string{"https://console.kubeclaw.example"}
	})

	_, in1 := canonicalK8sIntent(t, "openclaw-one", "prod", 1)
	_, in2 := canonicalK8sIntent(t, "openclaw-two", "prod", 1)

	if _, err := b.Ensure(ctx, in1, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Ensure openclaw-one failed: %v", err)
	}
	if _, err := b.Ensure(ctx, in2, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Ensure openclaw-two failed: %v", err)
	}

	ate1 := atespaceNameForRef(backend.WorkloadRefFromIntent(in1))
	ate2 := atespaceNameForRef(backend.WorkloadRefFromIntent(in2))
	act1, err := client.GetActor(ctx, ate1, actorNameForRef(backend.WorkloadRefFromIntent(in1)))
	if err != nil {
		t.Fatalf("GetActor one failed: %v", err)
	}
	act2, err := client.GetActor(ctx, ate2, actorNameForRef(backend.WorkloadRefFromIntent(in2)))
	if err != nil {
		t.Fatalf("GetActor two failed: %v", err)
	}

	// C-04: Unique per-actor gateway auth IDs + SPIFFE mTLS allowlist.
	if act1.PerActorAuthID == "" || act2.PerActorAuthID == "" || act1.PerActorAuthID == act2.PerActorAuthID {
		t.Fatalf("expected unique non-empty PerActorAuthID per actor, got %q and %q", act1.PerActorAuthID, act2.PerActorAuthID)
	}
	if !slices.Contains(act1.IngressAllowedSPIFFEIDs, DefaultRouterAllowedSPIFFEID) {
		t.Fatalf("actor missing atenet-router SPIFFE ID: %+v", act1.IngressAllowedSPIFFEIDs)
	}

	// NT-09: Assert ZERO OPENCLAW_GATEWAY_TOKEN or device keys in golden ActorTemplate env/annotations.
	tmpl1, ok := client.GetActorTemplate(ate1, act1.TemplateName)
	if !ok {
		t.Fatal("expected ActorTemplate to exist")
	}
	for _, c := range tmpl1.Containers {
		for _, env := range c.Env {
			upper := strings.ToUpper(env.Name)
			if strings.Contains(upper, "OPENCLAW_GATEWAY_TOKEN") ||
				strings.Contains(upper, "DEVICE_KEY") ||
				strings.Contains(upper, "PRIVATE_KEY") ||
				strings.Contains(upper, "ED25519") ||
				strings.Contains(upper, "SECRET") {
				t.Fatalf("C-04/NT-09 violation: forbidden env var %q baked into golden ActorTemplate", env.Name)
			}
		}
	}

	// Verify hardened OpenClaw config rendered via internal/openclaw.Render.
	if err := openclaw.ValidateRenderedJSON(act1.OpenClawConfigJSON); err != nil {
		t.Fatalf("rendered OpenClaw config failed security audit: %v", err)
	}
	var cfgDoc openclaw.Config
	if err := json.Unmarshal(act1.OpenClawConfigJSON, &cfgDoc); err != nil {
		t.Fatalf("unmarshal OpenClaw config failed: %v", err)
	}
	// W2-P06 Revision 2 (ADR-015 / B3): pinned OpenClaw 2026.6.10 schema has no gateway.protocol and
	// no device-ed25519 mode; auth is token mode with an env SecretRef (validated by ValidateRenderedJSON).
	if cfgDoc.Gateway.Mode != "local" || cfgDoc.Gateway.Bind != "lan" {
		t.Fatalf("unexpected gateway config: %+v", cfgDoc.Gateway)
	}
	if cfgDoc.Gateway.Auth.Mode != "token" {
		t.Fatalf("expected gateway.auth.mode token, got %+v", cfgDoc.Gateway.Auth)
	}
	for _, bad := range []string{"allowInsecureAuth", "kc-gw-", "kc-cdp-"} {
		if strings.Contains(string(act1.OpenClawConfigJSON), bad) {
			t.Fatalf("rendered openclaw.json contains %q", bad)
		}
	}
	if strings.Contains(string(act1.OpenClawConfigJSON), "dangerouslyDisableDeviceAuth") {
		t.Fatal("dangerouslyDisableDeviceAuth must never appear in rendered openclaw.json")
	}

	// Negative NT-09 tests: baking OPENCLAW_GATEWAY_TOKEN, device keys, or secret literals into ActorTemplate fails closed.
	nt09Vectors := []struct {
		name   string
		mutate func(*ActorTemplate)
	}{
		{
			name: "OPENCLAW_GATEWAY_TOKEN in golden env",
			mutate: func(at *ActorTemplate) {
				at.Containers[0].Env = append(at.Containers[0].Env, EnvVar{
					Name:  "OPENCLAW_GATEWAY_TOKEN",
					Value: "shared-golden-token",
				})
			},
		},
		{
			name: "shared device ed25519 key in golden env",
			mutate: func(at *ActorTemplate) {
				at.Containers[0].Env = append(at.Containers[0].Env, EnvVar{
					Name:  "OPENCLAW_DEVICE_KEY_ED25519",
					Value: "shared-device-private-key",
				})
			},
		},
		{
			name: "provider secret literal disguised in non-secret env var",
			mutate: func(at *ActorTemplate) {
				at.Containers[0].Env = append(at.Containers[0].Env, EnvVar{
					Name:  "OPENCLAW_RUNTIME_NOTE",
					Value: "sk-ant-api03-canary-leaked-value",
				})
			},
		},
		{
			name: "wildcard SPIFFE ID in ingress-allowed-spiffe-ids",
			mutate: func(at *ActorTemplate) {
				at.IngressAuth.AllowedSPIFFEIDs = []string{"spiffe://cluster.local/*"}
			},
		},
		{
			name: "PerActorAuth disabled",
			mutate: func(at *ActorTemplate) {
				at.IngressAuth.PerActorAuth = false
			},
		},
	}

	for _, vec := range nt09Vectors {
		t.Run("NT09_"+vec.name, func(t *testing.T) {
			mut := tmpl1.Clone()
			vec.mutate(&mut)
			if err := ValidateActorTemplateSecurity(mut, false); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("ValidateActorTemplateSecurity(%s) = %v, want ErrPolicyViolation", vec.name, err)
			}
		})
	}

	// Negative test: wildcard AllowedOrigins rejected fail-closed.
	bWild, _ := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
		cfg.AllowedOrigins = []string{"*"}
	})
	if _, err := bWild.Ensure(ctx, in1, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("wildcard AllowedOrigins returned %v, want ErrPolicyViolation", err)
	}
}

func TestC03MemoryAndGoldenSnapshotRejectionWithExposeEnv(t *testing.T) {
	ctx := context.Background()

	oc := conformance.CanonicalPortableOpenClaw("env-cred-agent", intent.TargetKubernetes)
	oc.Spec.Credentials["legacy"] = v1alpha1.CredentialSpec{
		Source: v1alpha1.CredentialSource{
			SecretRef: &v1alpha1.SecretKeyRef{
				Name: "legacy-secret",
				Key:  "token",
			},
		},
		Expose:         v1alpha1.CredentialExposeEnv,
		Env:            "LEGACY_TOKEN",
		UnsafeAllowEnv: true,
	}
	unsafeIntent, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("normalize unsafe env intent failed: %v", err)
	}

	// Default config uses SNAPSHOT_FIDELITY_MEMORY + GoldenSnapshots=true -> MUST fail closed (C-03).
	bDefault, clientDefault := newTestBackend(t, healthyClusterProbe(), nil)
	if _, err := bDefault.Ensure(ctx, unsafeIntent, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
		t.Fatalf("Ensure with expose:env under default SNAPSHOT_FIDELITY_MEMORY returned %v, want ErrCapabilityUnsupported/intent.ErrCapability", err)
	}
	if len(clientDefault.Calls()) != 0 {
		t.Fatalf("C-03 failure must not mutate SubstrateClient, got calls: %+v", clientDefault.Calls())
	}

	// ADR-016.1 / F7: SNAPSHOT_FIDELITY_NONE is refused at construction, so env
	// credentials have no "snapshots disabled" escape hatch on Kubernetes.
	for _, golden := range []*bool{nil, boolPtr(true), boolPtr(false)} {
		if _, err := New(Config{Client: NewFakeSubstrateClient(), ClusterProbe: healthyClusterProbe(),
			PreferredSnapshotFidelity: SnapshotFidelityNone, GoldenSnapshots: golden}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("New(SNAPSHOT_FIDELITY_NONE, golden=%v) returned %v, want ErrCapabilityUnsupported", golden, err)
		}
	}
	// Golden snapshots off, every wire-valid fidelity: expose:env is still a capability error.
	for _, fid := range []SnapshotFidelity{"", SnapshotFidelityVolumes, SnapshotFidelityRootFS, SnapshotFidelityMemory} {
		bNoGolden, cl := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
			cfg.PreferredSnapshotFidelity = fid
			cfg.GoldenSnapshots = boolPtr(false)
		})
		if _, err := bNoGolden.Ensure(ctx, unsafeIntent, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("Ensure expose:env fidelity=%q golden=false returned %v, want ErrCapabilityUnsupported", fid, err)
		}
		if len(cl.Calls()) != 0 {
			t.Fatalf("ADR-016.1 refusal must not reach the SubstrateClient, got %+v", cl.Calls())
		}
	}
	caps, err := bDefault.Capabilities(ctx)
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	if slices.Contains(caps.Credentials.SupportedExposeModes, intent.CredentialExposeEnv) || !caps.Storage.SupportsSnapshots {
		t.Fatalf("Kubernetes capabilities must never advertise expose: env and must always snapshot: %+v", caps)
	}

	// Strict isolation MUST always reject expose:env even with snapshots disabled.
	strictUnsafe := *unsafeIntent
	strictUnsafe.Isolation.Level = intent.IsolationStrict
	if _, err := bDefault.Ensure(ctx, &strictUnsafe, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expose:env under strict isolation returned %v, want ErrPolicyViolation", err)
	}
}

func TestC10DigestPinningEnforcement(t *testing.T) {
	badImages := []struct {
		name   string
		mutate func(*Config)
	}{
		{
			name:   "unpinned OpenClaw image",
			mutate: func(c *Config) { c.OpenClawImage = "ghcr.io/openclaw/openclaw:2026.6.10" },
		},
		{
			name:   "latest OpenClaw image",
			mutate: func(c *Config) { c.OpenClawImage = "ghcr.io/openclaw/openclaw:latest" },
		},
		{
			name:   "unpinned worker image",
			mutate: func(c *Config) { c.WorkerImage = "ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1" },
		},
		{
			name:   "latest worker image",
			mutate: func(c *Config) { c.WorkerImage = "ghcr.io/agent-substrate/substrate/ateworker-gvisor:latest" },
		},
	}

	for _, tc := range badImages {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				Client:       NewFakeSubstrateClient(),
				ClusterProbe: healthyClusterProbe(),
			}
			tc.mutate(&cfg)
			if _, err := New(cfg); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("New(%s) = %v, want ErrPolicyViolation (C-10)", tc.name, err)
			}
		})
	}
}

func TestLifecycleSuspendResumeSynchronousAndUpgradeFlow(t *testing.T) {
	ctx := context.Background()

	t.Run("SupportsIdleSuspend=false rejects Suspend/Resume with ErrCapabilityUnsupported", func(t *testing.T) {
		b, _ := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
			cfg.SupportsIdleSuspend = false
		})
		_, desired := canonicalK8sIntent(t, "always-on", "prod", 1)
		ref := backend.WorkloadRefFromIntent(desired)

		if _, err := b.Ensure(ctx, desired, backend.ApplyOptions{}); err != nil {
			t.Fatalf("Ensure failed: %v", err)
		}
		if _, err := b.Suspend(ctx, ref); !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("Suspend returned %v, want ErrCapabilityUnsupported/intent.ErrCapability", err)
		}
		if _, err := b.Resume(ctx, ref); !errors.Is(err, backend.ErrCapabilityUnsupported) || !errors.Is(err, intent.ErrCapability) {
			t.Fatalf("Resume returned %v, want ErrCapabilityUnsupported/intent.ErrCapability", err)
		}
	})

	t.Run("SupportsIdleSuspend=true synchronous Suspend/Resume and ADR-011 UpdateActor upgrade", func(t *testing.T) {
		b, client := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
			cfg.SupportsIdleSuspend = true
		})
		ocV1, inV1 := canonicalK8sIntent(t, "upgradable", "prod", 1)
		ref := backend.WorkloadRefFromIntent(inV1)
		opts := backend.ApplyOptions{
			OwnershipLabels: ownership.Labels(ownership.OwnerRefFromOpenClaw(ocV1), backend.ComponentRuntime),
		}

		// 1. Initial Ensure brings actor Running (minReady=1).
		st1, err := b.Ensure(ctx, inV1, opts)
		if err != nil {
			t.Fatalf("initial Ensure failed: %v", err)
		}
		if st1.State != backend.WorkloadStateRunning || !st1.Ready || !st1.SandboxVerified || !st1.BrowserReady {
			t.Fatalf("unexpected initial status: %+v", st1)
		}

		// 2. Idempotent re-Ensure at generation 1 must not trigger SuspendActor or UpdateActor.
		client.ResetCalls()
		stAgain, err := b.Ensure(ctx, inV1, opts)
		if err != nil {
			t.Fatalf("idempotent Ensure failed: %v", err)
		}
		if stAgain.State != backend.WorkloadStateRunning || !stAgain.Ready {
			t.Fatalf("unexpected idempotent status: %+v", stAgain)
		}
		for _, call := range client.Calls() {
			if call.Operation == "SuspendActor" || call.Operation == "UpdateActor" {
				t.Fatalf("idempotent Ensure unexpectedly called %s", call.Operation)
			}
		}

		// 3. Explicit Suspend uses DURABILITY_MODE_SYNCHRONOUS and maps to Suspended + OpenClawPhaseSuspended.
		client.ResetCalls()
		suspSt, err := b.Suspend(ctx, ref)
		if err != nil {
			t.Fatalf("Suspend failed: %v", err)
		}
		if suspSt.State != backend.WorkloadStateSuspended || suspSt.Ready {
			t.Fatalf("unexpected suspended status: %+v", suspSt)
		}
		// Verify compatibility with internal/status phase derivation.
		ocStatus := v1alpha1.OpenClawStatus{Conditions: suspSt.Conditions}
		if gotPhase := status.ComputePhase(&ocStatus); gotPhase != v1alpha1.OpenClawPhaseSuspended {
			t.Fatalf("status.ComputePhase for suspended RuntimeStatus = %q, want %q", gotPhase, v1alpha1.OpenClawPhaseSuspended)
		}
		foundSyncSuspend := false
		for _, call := range client.Calls() {
			if call.Operation == "SuspendActor" && call.DurabilityMode == DurabilityModeSynchronous {
				foundSyncSuspend = true
			}
		}
		if !foundSyncSuspend {
			t.Fatalf("expected SuspendActor with DURABILITY_MODE_SYNCHRONOUS, got calls: %+v", client.Calls())
		}

		// 4. Resume reactivates to Running.
		resSt, err := b.Resume(ctx, ref)
		if err != nil {
			t.Fatalf("Resume failed: %v", err)
		}
		if resSt.State != backend.WorkloadStateRunning || !resSt.Ready || !resSt.SandboxVerified {
			t.Fatalf("unexpected resumed status: %+v", resSt)
		}

		// 5. Upgrade generation 1 -> 2 executes SuspendActor(--mode=sync) -> UpdateActor -> ResumeActor
		// while preserving immutable canonical logical volume names ("workspace", "openclaw-state").
		client.ResetCalls()
		_, inV2 := canonicalK8sIntent(t, "upgradable", "prod", 2)
		inV2.Model.Model = "claude-opus"
		st2, err := b.Ensure(ctx, inV2, opts)
		if err != nil {
			t.Fatalf("upgrade Ensure failed: %v", err)
		}
		if st2.State != backend.WorkloadStateRunning || !st2.Ready || st2.ObservedGeneration != 2 {
			t.Fatalf("unexpected upgraded status: %+v", st2)
		}

		var ops []string
		for _, call := range client.Calls() {
			if call.Operation == "SuspendActor" {
				if call.DurabilityMode != DurabilityModeSynchronous {
					t.Fatalf("upgrade SuspendActor durability mode = %q, want %q", call.DurabilityMode, DurabilityModeSynchronous)
				}
			}
			ops = append(ops, call.Operation)
		}
		suspIdx := slices.Index(ops, "SuspendActor")
		updIdx := slices.Index(ops, "UpdateActor")
		resIdx := slices.Index(ops, "ResumeActor")
		if suspIdx < 0 || updIdx < 0 || resIdx < 0 || !(suspIdx < updIdx && updIdx < resIdx) {
			t.Fatalf("expected upgrade call order SuspendActor -> UpdateActor -> ResumeActor, got %v", ops)
		}

		act, err := client.GetActor(ctx, atespaceNameForRef(ref), actorNameForRef(ref))
		if err != nil {
			t.Fatalf("GetActor after upgrade failed: %v", err)
		}
		if len(act.Volumes) != 2 ||
			act.Volumes[0].Name != CanonicalWorkspaceVolumeName || act.Volumes[0].MountPath != DefaultWorkspaceMountPath ||
			act.Volumes[1].Name != CanonicalStateVolumeName || act.Volumes[1].MountPath != DefaultOpenClawStateMountPath {
			t.Fatalf("canonical logical volumes altered across upgrade: %+v", act.Volumes)
		}

		// 6. Scale-to-zero intent (minReady=0, idleSuspend=true) suspends synchronously.
		_, inZero := canonicalK8sIntent(t, "upgradable", "prod", 2)
		inZero.Model.Model = "claude-opus"
		inZero.Scale.MinReady = 0
		inZero.Scale.IdleSuspend = true
		stZero, err := b.Ensure(ctx, inZero, opts)
		if err != nil {
			t.Fatalf("Ensure with minReady=0 idleSuspend=true failed: %v", err)
		}
		if stZero.State != backend.WorkloadStateSuspended {
			t.Fatalf("expected Suspended state for minReady=0 idleSuspend=true, got %q", stZero.State)
		}

		// 7. Negative ADR-011 test: mutating volume list across upgrade fails closed.
		_, inNoPersist := canonicalK8sIntent(t, "upgradable", "prod", 3)
		inNoPersist.Persistence.Enabled = false
		if _, err := b.Ensure(ctx, inNoPersist, opts); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("mutating logical volumes across upgrade returned %v, want ErrPolicyViolation", err)
		}
	})
}

func TestDryRunDeleteIdempotencyAndStatusAbstractionHygiene(t *testing.T) {
	ctx := context.Background()
	b, client := newTestBackend(t, healthyClusterProbe(), nil)
	_, desired := canonicalK8sIntent(t, "hygiene-check", "prod", 4)
	ref := backend.WorkloadRefFromIntent(desired)

	// DryRun must validate without calling SubstrateClient.
	drySt, err := b.Ensure(ctx, desired, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun Ensure failed: %v", err)
	}
	if drySt.State != backend.WorkloadStateRunning || !drySt.Ready || !drySt.SandboxVerified {
		t.Fatalf("unexpected DryRun status: %+v", drySt)
	}
	if len(client.Calls()) != 0 {
		t.Fatalf("DryRun mutated SubstrateClient: %+v", client.Calls())
	}

	// Real Ensure followed by Status mapping check across all Substrate ActorStates.
	if _, err := b.Ensure(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Ensure failed: %v", err)
	}

	forbiddenLeaks := []string{
		"actor", "actortemplate", "workerpool", "sandboxconfig",
		"atespace", "ateworker", "runsc", "durabledir", "kagent", "atenet",
	}

	stateChecks := []struct {
		subState  ActorState
		wantState backend.WorkloadState
		wantReady bool
	}{
		{ActorStateCreating, backend.WorkloadStateProvisioning, false},
		{ActorStateRunning, backend.WorkloadStateRunning, true},
		{ActorStateSuspending, backend.WorkloadStateProvisioning, false},
		{ActorStateSuspended, backend.WorkloadStateSuspended, false},
		{ActorStateResuming, backend.WorkloadStateProvisioning, false},
		{ActorStateFailed, backend.WorkloadStateFailed, false},
		{ActorStateUnspecified, backend.WorkloadStatePending, false},
	}

	ate := atespaceNameForRef(ref)
	actorName := actorNameForRef(ref)
	for _, sc := range stateChecks {
		if !client.SetActorState(ate, actorName, sc.subState, "internal substrate message") {
			t.Fatalf("SetActorState failed")
		}
		st, err := b.Status(ctx, ref)
		if err != nil {
			t.Fatalf("Status(%s) failed: %v", sc.subState, err)
		}
		if st.State != sc.wantState || st.Ready != sc.wantReady {
			t.Fatalf("Status(%s) = (state=%q, ready=%v), want (%q, %v)",
				sc.subState, st.State, st.Ready, sc.wantState, sc.wantReady)
		}
		assertNoSubstrateLeaks(t, st.Message, forbiddenLeaks)
		assertNoSubstrateLeaks(t, st.Endpoint, forbiddenLeaks)
		for _, cond := range st.Conditions {
			assertNoSubstrateLeaks(t, cond.Message, forbiddenLeaks)
		}
	}

	// Delete cleans up Actor -> ActorTemplate -> WorkerPool -> Atespace and is idempotent.
	client.ResetCalls()
	if err := b.Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	var delOps []string
	for _, c := range client.Calls() {
		delOps = append(delOps, c.Operation)
	}
	wantOrder := []string{"DeleteActor", "ListActorTemplates", "DeleteActorTemplate", "DeleteWorkerPool", "DeleteAtespace"}
	if !slices.Equal(delOps, wantOrder) {
		t.Fatalf("Delete call order = %v, want %v", delOps, wantOrder)
	}

	afterDel, err := b.Status(ctx, ref)
	if !errors.Is(err, backend.ErrNotFound) || afterDel.State != backend.WorkloadStateNotFound {
		t.Fatalf("Status after Delete = (%+v, %v), want NotFound/ErrNotFound", afterDel, err)
	}

	// Idempotent second Delete.
	if err := b.Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("idempotent Delete failed: %v", err)
	}
}

func assertNoSubstrateLeaks(t *testing.T, text string, forbidden []string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, term := range forbidden {
		if strings.Contains(lower, term) {
			t.Fatalf("backend-neutral status text %q leaked internal Substrate term %q", text, term)
		}
	}
}

func TestNoAgentSubstrateTypesInPublicAPIPackage(t *testing.T) {
	apiDir := filepath.Join("..", "..", "..", "..", "api", "v1alpha1")
	entries, err := os.ReadDir(apiDir)
	if err != nil {
		t.Fatalf("read api/v1alpha1 directory: %v", err)
	}
	forbidden := []string{
		"ActorTemplate", "WorkerPool", "SandboxConfig", "CSIDriverConfig",
		"Atespace", "ateworker", "ate.dev/v1", "ateapi", "kagent",
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(apiDir, entry.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		content := string(raw)
		for _, term := range forbidden {
			if strings.Contains(content, term) {
				t.Fatalf("public API file api/v1alpha1/%s leaked Agent Substrate term %q", entry.Name(), term)
			}
		}
	}
}

func TestConformancePortableSuiteIntegration(t *testing.T) {
	t.Run("FullPortableSuite_IdleSuspendDisabled", func(t *testing.T) {
		rt, _ := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
			cfg.SupportsIdleSuspend = false
		})
		composite := &compositeConformanceBackend{
			runtime: rt,
			fake:    conformance.NewFakeBackend(intent.TargetKubernetes),
		}
		// StatusRollup's expose:env subcase is a capability error on Kubernetes
		// (ADR-016.1), so it is skipped here; every other portable case runs.
		for _, tc := range conformance.PortableCases(conformance.SuiteConfig{Backend: composite, Target: intent.TargetKubernetes}) {
			if tc.Name == "StatusRollup" {
				continue
			}
			tc := tc
			t.Run(tc.Name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				tc.Run(t, ctx, composite)
			})
		}
	})

	t.Run("LifecycleAndPreflight_IdleSuspendEnabled_MemorySnapshotsDefault", func(t *testing.T) {
		rt, _ := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
			cfg.SupportsIdleSuspend = true
		})
		composite := &compositeConformanceBackend{
			runtime: rt,
			fake:    conformance.NewFakeBackend(intent.TargetKubernetes, conformance.WithIdleSuspendSupport(true)),
		}
		cases := conformance.PortableCases(conformance.SuiteConfig{
			Backend: composite,
			Target:  intent.TargetKubernetes,
		})
		for _, tc := range cases {
			if tc.Name == "PreflightAndCapabilities" || tc.Name == "Lifecycle" || tc.Name == "FailClosedCapabilityNegotiation" {
				tc := tc
				t.Run(tc.Name, func(t *testing.T) {
					ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
					defer cancel()
					tc.Run(t, ctx, composite)
				})
			}
		}
	})
}

func TestSecurityReviewRegressions(t *testing.T) {
	ctx := context.Background()

	t.Run("Finding1_CrossTenantTruncationAndSanitizationCollisionProtection", func(t *testing.T) {
		// Two long tenant namespaces sharing the first 50 characters must never collapse into
		// the same WorkerPool namespace or Atespace.
		longPrefix := "enterprise-division-platform-team-organization-prod"
		nsA := longPrefix + "-tenant-a"
		nsB := longPrefix + "-tenant-b"

		wpNSA := workerNamespaceForTenant(DefaultWorkerNamespacePrefix, nsA)
		wpNSB := workerNamespaceForTenant(DefaultWorkerNamespacePrefix, nsB)
		if len(wpNSA) > 63 || len(wpNSB) > 63 {
			t.Fatalf("WorkerPool namespaces exceeded 63-char DNS limit: len(A)=%d len(B)=%d", len(wpNSA), len(wpNSB))
		}
		if wpNSA == wpNSB {
			t.Fatalf("long tenant WorkerPool namespaces collided: %q", wpNSA)
		}

		// Tenants differing only by sanitized characters must not collide.
		wpUnderscore := workerNamespaceForTenant(DefaultWorkerNamespacePrefix, "tenant_alpha")
		wpHyphen := workerNamespaceForTenant(DefaultWorkerNamespacePrefix, "tenant-alpha")
		if wpUnderscore == wpHyphen {
			t.Fatalf("sanitized tenant WorkerPool namespaces collided: %q", wpUnderscore)
		}

		// Long workloads and namespace/name boundary shifts must not collide on Atespace.
		ateLongA := atespaceNameForRef(backend.WorkloadRef{Namespace: nsA, Name: "openclaw-primary-workload-service-instance-01"})
		ateLongB := atespaceNameForRef(backend.WorkloadRef{Namespace: nsB, Name: "openclaw-primary-workload-service-instance-01"})
		if len(ateLongA) > 63 || len(ateLongB) > 63 {
			t.Fatalf("Atespace names exceeded 63-char DNS limit: len(A)=%d len(B)=%d", len(ateLongA), len(ateLongB))
		}
		if ateLongA == ateLongB {
			t.Fatalf("long Atespace names collided: %q", ateLongA)
		}

		ateShift1 := atespaceNameForRef(backend.WorkloadRef{Namespace: "a-b", Name: "c"})
		ateShift2 := atespaceNameForRef(backend.WorkloadRef{Namespace: "a", Name: "b-c"})
		if ateShift1 == ateShift2 {
			t.Fatalf("namespace/name boundary shift collided on Atespace: %q", ateShift1)
		}

		// End-to-end Ensure for both long tenants places them in distinct WorkerPool namespaces.
		b, client := newTestBackend(t, healthyClusterProbe(), nil)
		_, inA := canonicalK8sIntent(t, "agent-main", nsA, 1)
		_, inB := canonicalK8sIntent(t, "agent-main", nsB, 1)
		if _, err := b.Ensure(ctx, inA, backend.ApplyOptions{}); err != nil {
			t.Fatalf("Ensure long tenant A failed: %v", err)
		}
		if _, err := b.Ensure(ctx, inB, backend.ApplyOptions{}); err != nil {
			t.Fatalf("Ensure long tenant B failed: %v", err)
		}
		if _, ok := client.GetWorkerPool(wpNSA, workerPoolNameForWorkload("agent-main")); !ok {
			t.Fatalf("expected WorkerPool in isolated namespace %q", wpNSA)
		}
		if _, ok := client.GetWorkerPool(wpNSB, workerPoolNameForWorkload("agent-main")); !ok {
			t.Fatalf("expected WorkerPool in isolated namespace %q", wpNSB)
		}
	})

	t.Run("Finding2_C03EmptyFidelityEnumValidationAndIncompatibleFlag", func(t *testing.T) {
		_, baseIntent := canonicalK8sIntent(t, "c03-regression", "prod", 1)
		compiled, err := Compile(baseIntent, Config{ModelGatewayEndpoint: testModelGatewayEndpoint, GoldenSnapshots: boolPtr(false)}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("Compile base failed: %v", err)
		}
		if compiled.ActorTemplate.SnapshotConfig.PreferredFidelity != SnapshotFidelityMemory || compiled.ActorTemplate.SnapshotConfig.GoldenSnapshot {
			t.Fatalf("golden=false must keep MEMORY runtime snapshots and disable golden only, got %+v", compiled.ActorTemplate.SnapshotConfig)
		}

		// Every snapshot config fails closed when hasEnvCredentials=true (ADR-016.1).
		badConfigs := []SnapshotConfig{
			{PreferredFidelity: "", GoldenSnapshot: false},
			{PreferredFidelity: SnapshotFidelityUnspecified, GoldenSnapshot: false},
			{PreferredFidelity: SnapshotFidelityMemory, GoldenSnapshot: false},
			{PreferredFidelity: SnapshotFidelityRootFS, GoldenSnapshot: false},
			{PreferredFidelity: SnapshotFidelityVolumes, GoldenSnapshot: false},
			{PreferredFidelity: SnapshotFidelityNone, GoldenSnapshot: false},
			{PreferredFidelity: SnapshotFidelityNone, GoldenSnapshot: true},
		}
		for _, sc := range badConfigs {
			mut := compiled.ActorTemplate.Clone()
			mut.SnapshotConfig = sc
			if err := ValidateActorTemplateSecurity(mut, true); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("ValidateActorTemplateSecurity(hasEnv=true, %+v) = %v, want ErrCapabilityUnsupported", sc, err)
			}
		}
		// F7: NONE, empty and UNSPECIFIED never pass template validation, even without env credentials.
		for _, f := range []SnapshotFidelity{SnapshotFidelityNone, "", SnapshotFidelityUnspecified} {
			mut := compiled.ActorTemplate.Clone()
			mut.SnapshotConfig = SnapshotConfig{PreferredFidelity: f}
			if err := ValidateActorTemplateSecurity(mut, false); !errors.Is(err, backend.ErrCapabilityUnsupported) {
				t.Fatalf("ValidateActorTemplateSecurity(hasEnv=false, %q) = %v, want ErrCapabilityUnsupported", f, err)
			}
		}

		// Unknown SnapshotFidelity enum value rejected fail-closed in New().
		if _, err := New(Config{
			Client:                    NewFakeSubstrateClient(),
			ClusterProbe:              healthyClusterProbe(),
			PreferredSnapshotFidelity: SnapshotFidelity("SNAPSHOT_FIDELITY_BOGUS"),
		}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("New with unknown SnapshotFidelity returned %v, want ErrPolicyViolation", err)
		}

		// IncompatibleWithMemorySnapshot=true consistently disables snapshots and emits CredentialsMediated=False.
		_, inCompat := canonicalK8sIntent(t, "c03-incompat", "prod", 1)
		inCompat.Credentials = append(inCompat.Credentials, intent.CredentialIntent{
			Name:                           "custom-incompat",
			Expose:                         intent.CredentialExposeMediated,
			IncompatibleWithMemorySnapshot: true,
		})
		bMem, _ := newTestBackend(t, healthyClusterProbe(), nil)
		if _, err := bMem.Ensure(ctx, inCompat, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("IncompatibleWithMemorySnapshot under memory snapshots returned %v, want ErrCapabilityUnsupported", err)
		}
		bNoGolden, _ := newTestBackend(t, healthyClusterProbe(), func(cfg *Config) {
			cfg.GoldenSnapshots = boolPtr(false)
		})
		if _, err := bNoGolden.Ensure(ctx, inCompat, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("IncompatibleWithMemorySnapshot with golden=false returned %v, want ErrCapabilityUnsupported (ADR-016.1)", err)
		}
	})

	t.Run("Finding3_SPIFFERevocationPropagationTemplateImmutabilityAndStrictSPIFFEValidation", func(t *testing.T) {
		client := NewFakeSubstrateClient()
		probe := healthyClusterProbe()
		spiffeGood := "spiffe://cluster.local/ns/ate-system/sa/atenet-client"
		spiffeRevoked := "spiffe://cluster.local/ns/ate-system/sa/compromised-router"

		b1, err := New(Config{ModelGatewayEndpoint: testModelGatewayEndpoint,
			Client:                  client,
			ClusterProbe:            probe,
			IngressAllowedSPIFFEIDs: []string{spiffeGood, spiffeRevoked},
		})
		if err != nil {
			t.Fatalf("New b1 failed: %v", err)
		}
		_, in := canonicalK8sIntent(t, "spiffe-agent", "prod", 1)
		ref := backend.WorkloadRefFromIntent(in)
		if _, err := b1.Ensure(ctx, in, backend.ApplyOptions{}); err != nil {
			t.Fatalf("b1.Ensure failed: %v", err)
		}
		ate := atespaceNameForRef(ref)
		actorName := actorNameForRef(ref)
		actBefore, err := client.GetActor(ctx, ate, actorName)
		if err != nil {
			t.Fatalf("GetActor before revocation failed: %v", err)
		}
		if len(actBefore.IngressAllowedSPIFFEIDs) != 2 {
			t.Fatalf("expected 2 SPIFFE IDs before revocation, got %v", actBefore.IngressAllowedSPIFFEIDs)
		}

		// Revoke compromised SPIFFE ID at the SAME Generation (1): must create a NEW immutable
		// ActorTemplate revision, run SuspendActor(--mode=sync)->UpdateActor->ResumeActor, and
		// remove the revoked SPIFFE ID from the live Actor.
		b2, err := New(Config{ModelGatewayEndpoint: testModelGatewayEndpoint,
			Client:                  client,
			ClusterProbe:            probe,
			IngressAllowedSPIFFEIDs: []string{spiffeGood},
		})
		if err != nil {
			t.Fatalf("New b2 failed: %v", err)
		}
		client.ResetCalls()
		if _, err := b2.Ensure(ctx, in, backend.ApplyOptions{}); err != nil {
			t.Fatalf("b2.Ensure after SPIFFE revocation failed: %v", err)
		}
		actAfter, err := client.GetActor(ctx, ate, actorName)
		if err != nil {
			t.Fatalf("GetActor after revocation failed: %v", err)
		}
		if actAfter.TemplateName == actBefore.TemplateName {
			t.Fatalf("expected new immutable ActorTemplate revision on SPIFFE change, got same %q", actAfter.TemplateName)
		}
		if !slices.Equal(actAfter.IngressAllowedSPIFFEIDs, []string{spiffeGood}) {
			t.Fatalf("Actor.IngressAllowedSPIFFEIDs not updated after revocation: got %v, want [%s]", actAfter.IngressAllowedSPIFFEIDs, spiffeGood)
		}

		// Changing VolumeKind at the SAME Generation must produce a distinct template revision
		// and fail closed on ADR-011 volume invariance during upgrade.
		bVolChange, err := New(Config{ModelGatewayEndpoint: testModelGatewayEndpoint,
			Client:                  client,
			ClusterProbe:            probe,
			IngressAllowedSPIFFEIDs: []string{spiffeGood},
			VolumeKind:              VolumeKindDurableDir,
		})
		if err != nil {
			t.Fatalf("New bVolChange failed: %v", err)
		}
		if _, err := bVolChange.Ensure(ctx, in, backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("changing VolumeKind at same generation returned %v, want ErrPolicyViolation", err)
		}

		// FakeSubstrateClient must reject mutating an existing immutable ActorTemplate in place.
		existingTmpl, ok := client.GetActorTemplate(ate, actAfter.TemplateName)
		if !ok {
			t.Fatal("expected active ActorTemplate to exist")
		}
		mutatedTmpl := existingTmpl.Clone()
		mutatedTmpl.Resources.CPUMillicores += 500
		if _, err := client.EnsureActorTemplate(ctx, mutatedTmpl); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("mutating immutable ActorTemplate in place returned %v, want ErrConflict", err)
		}

		// Strict SPIFFE ID validation rejects traversal, empty segments, and malformed trust domains.
		badSPIFFE := []string{
			"spiffe://cluster.local/ns/../sa/atenet-client",
			"spiffe://cluster.local/ns/./sa/atenet-client",
			"spiffe://cluster.local/ns//sa/atenet-client",
			"spiffe://cluster..local/ns/ate-system/sa/atenet-client",
			"spiffe://.cluster.local/ns/ate-system/sa/atenet-client",
			"spiffe://-cluster.local/ns/ate-system/sa/atenet-client",
			"spiffe://cluster.local-/ns/ate-system/sa/atenet-client",
			"spiffe://Cluster.Local/ns/ate-system/sa/atenet-client",
			"spiffe://cluster.local/",
			"spiffe://cluster.local/ns/ate-system?foo=bar",
		}
		for _, id := range badSPIFFE {
			if err := validateSPIFFEIDs([]string{id}); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("validateSPIFFEIDs(%q) = %v, want ErrPolicyViolation", id, err)
			}
		}
	})

	t.Run("Finding4_PostRestartDeleteCleansUpAllTemplatesAndAtespaceAndCustomGatewayPort", func(t *testing.T) {
		client := NewFakeSubstrateClient()
		probe := healthyClusterProbe()

		b1, err := New(Config{ModelGatewayEndpoint: testModelGatewayEndpoint,
			Client:       client,
			ClusterProbe: probe,
			GatewayPort:  19443,
		})
		if err != nil {
			t.Fatalf("New b1 failed: %v", err)
		}
		_, inV1 := canonicalK8sIntent(t, "restart-agent", "tenant-restart", 1)
		ref := backend.WorkloadRefFromIntent(inV1)
		st1, err := b1.Ensure(ctx, inV1, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("b1.Ensure v1 failed: %v", err)
		}
		if !strings.HasSuffix(st1.Endpoint, ":19443") {
			t.Fatalf("expected custom GatewayPort 19443 in Endpoint, got %q", st1.Endpoint)
		}

		// Upgrade to generation 2 so 2 ActorTemplate revisions exist in the Atespace.
		_, inV2 := canonicalK8sIntent(t, "restart-agent", "tenant-restart", 2)
		inV2.Model.Model = "claude-opus"
		if _, err := b1.Ensure(ctx, inV2, backend.ApplyOptions{}); err != nil {
			t.Fatalf("b1.Ensure v2 failed: %v", err)
		}

		ate := atespaceNameForRef(ref)
		beforeTmpls, err := client.ListActorTemplates(ctx, ate)
		if err != nil || len(beforeTmpls) != 2 {
			t.Fatalf("expected 2 ActorTemplates before restart delete, got %d (err=%v)", len(beforeTmpls), err)
		}

		// Simulate controller restart: brand-new Backend instance with empty in-memory tracked map.
		bRestarted, err := New(Config{ModelGatewayEndpoint: testModelGatewayEndpoint,
			Client:       client,
			ClusterProbe: probe,
			GatewayPort:  19443,
		})
		if err != nil {
			t.Fatalf("New bRestarted failed: %v", err)
		}

		stRestarted, err := bRestarted.Status(ctx, ref)
		if err != nil || stRestarted.State != backend.WorkloadStateRunning || !strings.HasSuffix(stRestarted.Endpoint, ":19443") {
			t.Fatalf("post-restart Status = (%+v, %v), want Running with :19443", stRestarted, err)
		}

		if err := bRestarted.Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("post-restart Delete failed: %v", err)
		}

		// Verify zero leaked ActorTemplates, WorkerPools, or Atespaces.
		afterTmpls, err := client.ListActorTemplates(ctx, ate)
		if err != nil || len(afterTmpls) != 0 {
			t.Fatalf("expected 0 ActorTemplates after post-restart Delete, got %d (err=%v)", len(afterTmpls), err)
		}
		if _, exists := client.GetAtespace(ate); exists {
			t.Fatalf("Atespace %q was leaked after post-restart Delete", ate)
		}
		wpNS := workerNamespaceForTenant(DefaultWorkerNamespacePrefix, ref.Namespace)
		if _, exists := client.GetWorkerPool(wpNS, workerPoolNameForWorkload(ref.Name)); exists {
			t.Fatalf("WorkerPool was leaked after post-restart Delete")
		}

		// Idempotent second post-restart Delete succeeds cleanly.
		if err := bRestarted.Delete(ctx, ref, backend.DeleteOptions{}); err != nil {
			t.Fatalf("idempotent post-restart Delete failed: %v", err)
		}
	})
}

const testModelGatewayEndpoint = "http://kc-gw.kc-gw.svc.cluster.local:8080"
