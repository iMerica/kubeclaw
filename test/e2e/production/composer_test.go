package production

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/credential"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/model"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/network"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/storage"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/telemetry"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// healthyProbe is the offline stand-in for bootstrap.KubeClusterProbe. The live gate uses the
// real probe (TestLiveKind*).
type healthyProbe struct{}

func (healthyProbe) CheckCertificateAPIs(context.Context) (bootstrap.CertificateAPIsStatus, error) {
	return bootstrap.CertificateAPIsStatus{
		HasPodCertificateRequest: true, HasClusterTrustBundle: true, HasClusterTrustBundleProjection: true,
		TrustBundles: []string{bootstrap.TrustBundleEgressMITM, bootstrap.TrustBundleSystemRoots},
	}, nil
}

func (healthyProbe) CheckSubstrateControlPlane(context.Context) (bootstrap.SubstrateControlPlaneStatus, error) {
	return bootstrap.SubstrateControlPlaneStatus{
		AteAPIServerReady: true, AteControllerReady: true, AteletDaemonSetReady: true, AtenetEgressReady: true,
		AtenetEgressDNSLookupFamily: bootstrap.DNSLookupFamilyV4Only, GVisorSandboxConfigPresent: true,
		GVisorSandboxConfigName: bootstrap.GVisorSandboxConfigName, WorkerPoolSandboxClassResolved: true,
	}, nil
}

func (healthyProbe) CheckNodeSysctl(context.Context) (bootstrap.NodeSysctlStatus, error) {
	return bootstrap.NodeSysctlStatus{NodesChecked: 1, AllProxyARPEnabled: true}, nil
}

func (healthyProbe) CheckCNIEnforcement(context.Context) (bootstrap.CNIProbeResult, error) {
	return healthyProbe{}.ProbeDefaultDenyEgress(context.Background())
}

func (healthyProbe) ProbeDefaultDenyEgress(context.Context) (bootstrap.CNIProbeResult, error) {
	return bootstrap.CNIProbeResult{NetworkPolicyAPIPresent: true, ActiveProbeExecuted: true, DefaultDenyBlockedEgress: true, CNIName: "offline"}, nil
}

func boolPtr(b bool) *bool { return &b }

// vclock is a virtual clock: Wait advances time instead of sleeping (the live gate uses real
// time against the 10s atenet-egress cache TTL).
type vclock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *vclock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *vclock) Wait(ctx context.Context, d time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
	return nil
}

func offlineObjectStore() *storage.ObjectStoreConfig {
	return &storage.ObjectStoreConfig{
		Endpoint: "https://s3.us-west-2.amazonaws.com",
		Bucket:   "kubeclaw-e2e-snapshots",
		Region:   "us-west-2",
		Prefix:   "kubeclaw/snapshots/",
		TLS:      storage.ObjectStoreTLSConfig{Enabled: true, CABundleRef: "ate-system/s3-ca-bundle"},
		Encryption: storage.ObjectStoreEncryptionConfig{
			Enabled: true, Mode: storage.EncryptionModeSSEKMS,
			KMSKeyID: "arn:aws:kms:us-west-2:123456789012:key/kubeclaw-e2e",
		},
		IAM: storage.ObjectStoreIAMConfig{
			LeastPrivilege:      true,
			Principal:           "spiffe://cluster.local/ns/ate-system/sa/ate-snapshot-writer",
			AllowedPrefix:       "kubeclaw/snapshots/",
			AllowedActions:      []string{"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"},
			PublicAccessBlocked: true,
		},
		GarbageCollection: storage.ObjectStoreGCConfig{
			Enabled: true, DeleteOnWorkloadRemoval: true,
			MaxRetention:                  storage.DefaultObjectStoreGCRetention,
			AbortIncompleteMultipartAfter: storage.DefaultAbortIncompleteMultipartAfter,
		},
	}
}

type offline struct {
	stack  *Stack
	egress *network.FakeEgressPolicyClient
	sub    *substrate.FakeSubstrateClient
	cred   *credential.FakeClient
	sink   *telemetry.MemorySink
}

func newOffline(t *testing.T, mutateSub func(*substrate.Config), mutateStorage func(*storage.Config)) *offline {
	t.Helper()
	reg := network.NewContributionRegistry()
	subCfg := substrate.Config{
		Client:       substrate.NewFakeSubstrateClient(),
		ClusterProbe: healthyProbe{},
		Now:          func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	if mutateSub != nil {
		mutateSub(&subCfg)
	}
	dir := NewActorDirectory(subCfg)
	clk := &vclock{now: time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)}
	egress := network.NewFakeEgressPolicyClient(network.FakeEgressPolicyClientOptions{Now: clk.Now, CacheTTL: network.DefaultPolicyCacheTTL})
	fc := credential.NewFakeClient().
		SeedSecret("conformance", "github-token", "token", "kc-canary-e2e-gh-771100").
		SeedSecret("tenant-a", "github-token", "token", "kc-canary-e2e-gh-771100").
		SeedSecret("conformance", "legacy-secret", "token", "kc-canary-e2e-legacy-993311").
		SeedSecret(credential.DefaultGatewayNamespace, "anthropic-api-key", "api-key", "sk-ant-canary-e2e-445566")
	stCfg := storage.Config{
		Client: storage.NewFakeStorageClient(),
		CapabilityProbe: storage.StaticCapabilityProbe{Caps: storage.ClusterStorageCapabilities{
			ExternalVolumesAvailable: true, PreviewGateEnabled: true, CSIDriverConfigReady: true,
			CSIDriverConfigName: storage.DefaultCSIDriverConfigName, StorageClassName: storage.DefaultCSIStorageClassName,
			UsePodIdentity: true, ControllerEndpoint: storage.DefaultCSIControllerEndpoint,
			NodeSocketReady: true, NodeSocketPath: storage.DefaultCSINodeSocketPath, ObjectStoreAvailable: true,
		}},
		ObjectStore:               offlineObjectStore(),
		PreferredSnapshotFidelity: subCfg.PreferredSnapshotFidelity,
		GoldenSnapshots:           subCfg.GoldenSnapshots,
	}
	if mutateStorage != nil {
		mutateStorage(&stCfg)
	}
	sink := telemetry.NewMemorySink()
	s, err := NewStack(StackConfig{
		Registry:  reg,
		Directory: dir,
		Network: network.Config{
			EgressClient:                   egress,
			CNIApplier:                     network.NewMemoryNetworkPolicyApplier(),
			CNIProbe:                       healthyProbe{},
			UnsafeSkipDNSLookupFamilyProbe: true,
			Now:                            clk.Now,
			Wait:                           clk.Wait,
		},
		Cred:      credential.Config{Client: fc},
		Substrate: subCfg,
		Storage:   stCfg,
		Model:     model.Options{Applier: model.NewMemoryApplier()},
		Telemetry: telemetry.Options{Applier: telemetry.NewMemoryApplier(), ClusterServiceAliases: []string{"otel", "otel-collector.observability"}},
		Sink:      sink,
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	return &offline{stack: s, egress: egress, sub: subCfg.Client.(*substrate.FakeSubstrateClient), cred: fc, sink: sink}
}

func e2eIntent(t *testing.T, ns, name string, gen int64) *intent.OpenClawIntent {
	t.Helper()
	oc := conformance.CanonicalPortableOpenClaw(name, intent.TargetKubernetes)
	oc.Namespace = ns
	oc.Generation = gen
	in, err := intent.Normalize(oc)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	return in
}

// TestComposedProductionBackendConformance runs the shared portable suite against the composed
// production backend (every sub-backend is the real production implementation; only the
// cluster clients are in-memory).
//
// Full suite: snapshots disabled (NONE, golden=false) so StatusRollup's opted-in expose: env
// subcase can run without violating C-03 (same precedent as the substrate and storage packages).
// MEMORY default: every portable case except StatusRollup, whose expose: env subcase is refused
// by design under MEMORY snapshots (C-03).
func TestComposedProductionBackendConformance(t *testing.T) {
	t.Run("FullSuite_SnapshotsDisabled", func(t *testing.T) {
		o := newOffline(t, func(c *substrate.Config) {
			c.PreferredSnapshotFidelity = substrate.SnapshotFidelityNone
			c.GoldenSnapshots = boolPtr(false)
		}, nil)
		conformance.RunPortableSuite(t, conformance.SuiteConfig{Backend: o.stack.Backend(), Target: intent.TargetKubernetes})
	})
	t.Run("MemorySnapshotsDefault", func(t *testing.T) {
		o := newOffline(t, nil, nil)
		b := o.stack.Backend()
		for _, c := range conformance.PortableCases(conformance.SuiteConfig{Backend: b, Target: intent.TargetKubernetes}) {
			c := c
			t.Run(c.Name, func(t *testing.T) {
				if c.Name == "StatusRollup" {
					t.Skip("expose: env subcase is refused under MEMORY snapshots (C-03); covered by FullSuite_SnapshotsDisabled")
				}
				c.Run(t, context.Background(), b)
			})
		}
	})
}

// TestComposedSingleWriterAndNaming: credential never writes the EgressPolicy, the network merge
// carries workload-namespace ate-secret URIs, and the resolver addresses the substrate Actor.
func TestComposedSingleWriterAndNaming(t *testing.T) {
	o := newOffline(t, nil, nil)
	ctx := context.Background()
	in := e2eIntent(t, "tenant-a", "agent", 4)
	ref := backend.WorkloadRefFromIntent(in)
	r, err := o.stack.Up(ctx, in, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Up: %v (steps %v)", err, r.Steps)
	}
	want := []string{"preflight", "storage", "credential", "network", "model-gateway", "runtime"}
	if strings.Join(r.Steps, ",") != strings.Join(want, ",") {
		t.Fatalf("steps %v, want %v", r.Steps, want)
	}
	if n := o.cred.EgressPolicyCount(); n != 0 {
		t.Fatalf("credential backend wrote %d EgressPolicies; network must be the single writer", n)
	}
	if _, ok := o.sub.GetAtespace(r.Atespace); !ok {
		t.Fatalf("substrate did not create atespace %q", r.Atespace)
	}
	act, err := o.sub.GetActor(ctx, r.Atespace, r.Actor)
	if err != nil {
		t.Fatalf("substrate actor %q not found: %v", r.Actor, err)
	}
	got, err := o.stack.Directory.Resolve(r.Atespace, network.EgressPolicyNameForRef(ref))
	if err != nil || got != act.Name {
		t.Fatalf("ResolveActor = %q, %v; substrate actor %q", got, err, act.Name)
	}
	if _, err := o.stack.Directory.Resolve(r.Atespace, "kc-egress-foreign"); err == nil {
		t.Fatal("resolver must fail closed for an unregistered policy")
	}
	sp, err := o.egress.GetEgressPolicy(ctx, r.Atespace, network.EgressPolicyNameForRef(ref))
	if err != nil {
		t.Fatalf("GetEgressPolicy: %v", err)
	}
	var uris []string
	for _, rule := range sp.Policy.Rules {
		if rule.HTTPS != nil && rule.HTTPS.Effects != nil {
			for _, rh := range rule.HTTPS.Effects.ReplaceHeaders {
				uris = append(uris, rh.CredentialURI)
			}
		}
	}
	if len(uris) != 1 || !strings.HasPrefix(uris[0], credential.CredentialURIPrefix+"tenant-a/github-token/") {
		t.Fatalf("merged credential URIs %v", uris)
	}

	// Unbind revokes credential rules from the policy before it is deleted.
	if err := o.stack.Cred.UnbindCredentials(ctx, ref, backend.DeleteOptions{}); err != nil {
		t.Fatalf("Unbind: %v", err)
	}
	sp, err = o.egress.GetEgressPolicy(ctx, r.Atespace, network.EgressPolicyNameForRef(ref))
	if err == nil {
		for _, rule := range sp.Policy.Rules {
			if rule.HTTPS != nil && rule.HTTPS.Effects != nil && len(rule.HTTPS.Effects.ReplaceHeaders) > 0 {
				t.Fatal("credential replaceHeaders survived unbind")
			}
		}
	} else if !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("Get after unbind: %v", err)
	}
	if err := o.stack.Down(ctx, ref, backend.DeleteOptions{Force: true}); err != nil {
		t.Fatalf("Down: %v", err)
	}
}

// TestComposedTelemetryProducersWiredToEmitter: every Up step reaches telemetry.NewEmitter and no
// secret canary leaks into telemetry.
func TestComposedTelemetryProducersWiredToEmitter(t *testing.T) {
	o := newOffline(t, nil, nil)
	ctx := context.Background()
	in := e2eIntent(t, "tenant-a", "agent", 2)
	if _, err := o.stack.Up(ctx, in, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	recs := o.sink.Records()
	seen := map[string]bool{}
	for _, r := range recs {
		seen[r.Name] = true
		for k, v := range r.Attributes {
			if strings.Contains(v, "kc-canary-e2e") || strings.Contains(v, "sk-ant-canary") {
				t.Fatalf("canary in telemetry %s.%s", r.Name, k)
			}
		}
	}
	for _, ev := range []string{telemetry.EventPolicyDecision, telemetry.EventCredentialMediated, telemetry.EventSandboxVerified} {
		if !seen[ev] {
			t.Fatalf("event %s not emitted; got %v", ev, keys(seen))
		}
	}
	if len(o.sink.ByKind(telemetry.SignalEvent)) == 0 {
		t.Fatal("no audit records emitted")
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestComposedFidelityAlignment covers W4-P04 Revision 4 live checks 1 and 2 at the composition
// layer and the carried positive control (expose: env accepted when fidelity is empty and
// GoldenSnapshots=false).
func TestComposedFidelityAlignment(t *testing.T) {
	ctx := context.Background()
	envIntent := func(t *testing.T) *intent.OpenClawIntent {
		in := e2eIntent(t, "tenant-a", "envagent", 1)
		for i := range in.Credentials {
			if in.Credentials[i].Name == "github" {
				in.Credentials[i].Expose = intent.CredentialExposeEnv
				in.Credentials[i].Hosts = nil
				in.Credentials[i].Inject = nil
				in.Credentials[i].UnsafeAllowEnv = true
			}
		}
		return in
	}

	t.Run("empty fidelity, golden unset: MEMORY+golden, env refused by storage and substrate", func(t *testing.T) {
		o := newOffline(t, func(c *substrate.Config) { c.PreferredSnapshotFidelity = "" }, nil)
		caps, err := o.stack.Runtime.Capabilities(ctx)
		if err != nil || !caps.Storage.SupportsSnapshots {
			t.Fatalf("substrate snapshots = %v, %v; want MEMORY (enabled)", caps.Storage.SupportsSnapshots, err)
		}
		in := envIntent(t)
		if _, err := o.stack.Storage.EnsureStorage(ctx, in, backend.ApplyOptions{}); err == nil {
			t.Fatal("storage accepted expose: env under MEMORY snapshots")
		}
		if _, err := o.stack.Runtime.Ensure(ctx, in, backend.ApplyOptions{}); err == nil {
			t.Fatal("substrate accepted expose: env under MEMORY snapshots")
		}
	})

	t.Run("empty fidelity, golden=false: NONE, env accepted (positive control)", func(t *testing.T) {
		o := newOffline(t, func(c *substrate.Config) {
			c.PreferredSnapshotFidelity = ""
			c.GoldenSnapshots = boolPtr(false)
		}, nil)
		caps, err := o.stack.Runtime.Capabilities(ctx)
		if err != nil || caps.Storage.SupportsSnapshots {
			t.Fatalf("substrate snapshots = %v, %v; want NONE (disabled)", caps.Storage.SupportsSnapshots, err)
		}
		in := envIntent(t)
		if _, err := o.stack.Storage.EnsureStorage(ctx, in, backend.ApplyOptions{}); err != nil {
			t.Fatalf("storage refused expose: env with fidelity NONE: %v", err)
		}
		st, err := o.stack.Runtime.Ensure(ctx, in, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("substrate refused expose: env with fidelity NONE: %v", err)
		}
		at, actor, _ := o.stack.Directory.Names(in)
		tmpls, _ := o.sub.ListActorTemplates(ctx, at)
		for _, tp := range tmpls {
			if tp.SnapshotConfig.PreferredFidelity != substrate.SnapshotFidelityNone {
				t.Fatalf("template %s fidelity %s, want NONE", tp.Name, tp.SnapshotConfig.PreferredFidelity)
			}
		}
		_ = st
		_ = actor
	})
}
