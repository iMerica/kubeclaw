package substrate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	k8stesting "k8s.io/client-go/testing"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
)

const fakeSubstrateToken = "tok-substrate-secret-987"

// fakeControl is an in-memory substrate.ateapi.v1.Control server modelling the
// v1.0.1 validation that matters to KubeClaw (fidelity range, immutability,
// preconditions, non-empty atespace deletion).
type fakeControl struct {
	ateapi.UnimplementedControlServer
	mu        sync.Mutex
	atespaces map[string]*ateapi.Atespace
	templates map[string]*ateapi.ActorTemplate
	actors    map[string]*ateapi.Actor
	seq       int64
	calls     map[string]int
	failWith  error
	// mutate hooks the response of the named RPC before it is returned.
	mutate func(rpc string, m proto.Message)
}

func newFakeControl() *fakeControl {
	return &fakeControl{
		atespaces: map[string]*ateapi.Atespace{},
		templates: map[string]*ateapi.ActorTemplate{},
		actors:    map[string]*ateapi.Actor{},
		calls:     map[string]int{},
	}
}

func (f *fakeControl) enter(ctx context.Context, rpc string) error {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get("authorization"); len(v) != 1 || v[0] != "Bearer "+fakeSubstrateToken {
		return status.Error(codes.Unauthenticated, "bad token "+strings.Join(v, ","))
	}
	f.calls[rpc]++
	return f.failWith
}

func (f *fakeControl) out(rpc string, m proto.Message) proto.Message {
	c := proto.Clone(m)
	if f.mutate != nil {
		f.mutate(rpc, c)
	}
	return c
}

func (f *fakeControl) md(atespace, name string) *ateapi.ResourceMetadata {
	f.seq++
	return &ateapi.ResourceMetadata{Atespace: atespace, Name: name, Uid: fmt.Sprintf("00000000-0000-0000-0000-%012d", f.seq), Version: 1}
}

func (f *fakeControl) GetAtespace(ctx context.Context, r *ateapi.GetAtespaceRequest) (*ateapi.Atespace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "GetAtespace"); err != nil {
		return nil, err
	}
	a, ok := f.atespaces[r.GetAtespace().GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "atespace "+r.GetAtespace().GetName()+" not found")
	}
	return f.out("GetAtespace", a).(*ateapi.Atespace), nil
}

func (f *fakeControl) CreateAtespace(ctx context.Context, r *ateapi.CreateAtespaceRequest) (*ateapi.Atespace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "CreateAtespace"); err != nil {
		return nil, err
	}
	n := r.GetAtespace().GetMetadata().GetName()
	if _, ok := f.atespaces[n]; ok {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	a := &ateapi.Atespace{Metadata: f.md("", n)}
	f.atespaces[n] = a
	return f.out("CreateAtespace", a).(*ateapi.Atespace), nil
}

func (f *fakeControl) DeleteAtespace(ctx context.Context, r *ateapi.DeleteAtespaceRequest) (*ateapi.Atespace, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "DeleteAtespace"); err != nil {
		return nil, err
	}
	n := r.GetAtespace().GetName()
	a, ok := f.atespaces[n]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	for k := range f.templates {
		if strings.HasPrefix(k, n+"/") {
			return nil, status.Error(codes.FailedPrecondition, "atespace not empty: template "+k)
		}
	}
	for k := range f.actors {
		if strings.HasPrefix(k, n+"/") {
			return nil, status.Error(codes.FailedPrecondition, "atespace not empty: actor "+k)
		}
	}
	delete(f.atespaces, n)
	return a, nil
}

func (f *fakeControl) CreateActorTemplate(ctx context.Context, r *ateapi.CreateActorTemplateRequest) (*ateapi.ActorTemplate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "CreateActorTemplate"); err != nil {
		return nil, err
	}
	t := proto.Clone(r.GetActorTemplate()).(*ateapi.ActorTemplate)
	// Mirrors the live v1.0.1 rejection seen in W4-P10 run 1 (F7).
	if fid := t.GetSnapshotConfig().GetPreferredFidelity(); fid < 1 || fid > 3 {
		return nil, status.Error(codes.InvalidArgument, fmt.Sprintf("invalid value for enum field preferredFidelity: %d", fid))
	}
	as := t.GetMetadata().GetAtespace()
	if _, ok := f.atespaces[as]; !ok {
		return nil, status.Error(codes.NotFound, "atespace")
	}
	k := as + "/" + t.GetMetadata().GetName()
	if _, ok := f.templates[k]; ok {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	t.Metadata = f.md(as, t.GetMetadata().GetName())
	f.templates[k] = t
	return f.out("CreateActorTemplate", t).(*ateapi.ActorTemplate), nil
}

func (f *fakeControl) GetActorTemplate(ctx context.Context, r *ateapi.GetActorTemplateRequest) (*ateapi.ActorTemplate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "GetActorTemplate"); err != nil {
		return nil, err
	}
	t, ok := f.templates[r.GetActorTemplate().GetAtespace()+"/"+r.GetActorTemplate().GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	return f.out("GetActorTemplate", t).(*ateapi.ActorTemplate), nil
}

func (f *fakeControl) ListActorTemplates(ctx context.Context, r *ateapi.ListActorTemplatesRequest) (*ateapi.ListActorTemplatesResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "ListActorTemplates"); err != nil {
		return nil, err
	}
	resp := &ateapi.ListActorTemplatesResponse{}
	for k, t := range f.templates {
		if strings.HasPrefix(k, r.GetAtespace()+"/") {
			resp.ActorTemplates = append(resp.ActorTemplates, proto.Clone(t).(*ateapi.ActorTemplate))
		}
	}
	return f.out("ListActorTemplates", resp).(*ateapi.ListActorTemplatesResponse), nil
}

func (f *fakeControl) DeleteActorTemplate(ctx context.Context, r *ateapi.DeleteActorTemplateRequest) (*ateapi.ActorTemplate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "DeleteActorTemplate"); err != nil {
		return nil, err
	}
	k := r.GetActorTemplate().GetAtespace() + "/" + r.GetActorTemplate().GetName()
	t, ok := f.templates[k]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	delete(f.templates, k)
	return t, nil
}

func (f *fakeControl) actorOut(rpc string, a *ateapi.Actor) *ateapi.Actor {
	return f.out(rpc, a).(*ateapi.Actor)
}

func (f *fakeControl) GetActor(ctx context.Context, r *ateapi.GetActorRequest) (*ateapi.Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "GetActor"); err != nil {
		return nil, err
	}
	a, ok := f.actors[r.GetActor().GetAtespace()+"/"+r.GetActor().GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	return f.actorOut("GetActor", a), nil
}

func (f *fakeControl) CreateActor(ctx context.Context, r *ateapi.CreateActorRequest) (*ateapi.Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "CreateActor"); err != nil {
		return nil, err
	}
	in := r.GetActor()
	as, n := in.GetMetadata().GetAtespace(), in.GetMetadata().GetName()
	if _, ok := f.templates[as+"/"+in.GetActorTemplate().GetName()]; !ok {
		return nil, status.Error(codes.NotFound, "template")
	}
	if _, ok := f.actors[as+"/"+n]; ok {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	a := &ateapi.Actor{Metadata: f.md(as, n), ActorTemplate: proto.Clone(in.GetActorTemplate()).(*ateapi.ObjectRef),
		Status: &ateapi.ActorStatus{State: ateapi.ActorState_ACTOR_STATE_SUSPENDED}}
	f.actors[as+"/"+n] = a
	return f.actorOut("CreateActor", a), nil
}

func (f *fakeControl) UpdateActor(ctx context.Context, r *ateapi.UpdateActorRequest) (*ateapi.Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "UpdateActor"); err != nil {
		return nil, err
	}
	in := r.GetActor()
	k := in.GetMetadata().GetAtespace() + "/" + in.GetMetadata().GetName()
	cur, ok := f.actors[k]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	if in.GetMetadata().GetUid() != cur.GetMetadata().GetUid() || in.GetMetadata().GetVersion() != cur.GetMetadata().GetVersion() {
		return nil, status.Error(codes.FailedPrecondition, "stale")
	}
	cur.ActorTemplate = proto.Clone(in.GetActorTemplate()).(*ateapi.ObjectRef)
	cur.Metadata.Version++
	return f.actorOut("UpdateActor", cur), nil
}

func (f *fakeControl) SuspendActor(ctx context.Context, r *ateapi.SuspendActorRequest) (*ateapi.SuspendActorResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "SuspendActor"); err != nil {
		return nil, err
	}
	if r.GetOptions().GetMode() != ateapi.DurabilityMode_DURABILITY_MODE_SYNCHRONOUS {
		return nil, status.Error(codes.InvalidArgument, "test fake expects synchronous suspend")
	}
	a, ok := f.actors[r.GetActor().GetAtespace()+"/"+r.GetActor().GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	a.Status.State = ateapi.ActorState_ACTOR_STATE_SUSPENDED
	a.Status.WorkerAssignment = nil
	a.Metadata.Version++
	resp := &ateapi.SuspendActorResponse{Actor: proto.Clone(a).(*ateapi.Actor)}
	return f.out("SuspendActor", resp).(*ateapi.SuspendActorResponse), nil
}

func (f *fakeControl) ResumeActor(ctx context.Context, r *ateapi.ResumeActorRequest) (*ateapi.ResumeActorResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "ResumeActor"); err != nil {
		return nil, err
	}
	a, ok := f.actors[r.GetActor().GetAtespace()+"/"+r.GetActor().GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	a.Status.State = ateapi.ActorState_ACTOR_STATE_RUNNING
	a.Status.WorkerAssignment = &ateapi.WorkerAssignment{WorkerNamespace: "kc-wk", WorkerPool: "pool", WorkerPod: "pod-1"}
	a.Metadata.Version++
	resp := &ateapi.ResumeActorResponse{Actor: proto.Clone(a).(*ateapi.Actor), Resumed: true}
	return f.out("ResumeActor", resp).(*ateapi.ResumeActorResponse), nil
}

func (f *fakeControl) DeleteActor(ctx context.Context, r *ateapi.DeleteActorRequest) (*ateapi.Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.enter(ctx, "DeleteActor"); err != nil {
		return nil, err
	}
	k := r.GetActor().GetAtespace() + "/" + r.GetActor().GetName()
	a, ok := f.actors[k]
	if !ok {
		return nil, status.Error(codes.NotFound, "nf")
	}
	delete(f.actors, k)
	return a, nil
}

func (f *fakeControl) count(rpc string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[rpc]
}

type substrateHarness struct {
	fake *fakeControl
	lis  *bufconn.Listener
	pool *x509.CertPool
	dyn  *dynfake.FakeDynamicClient
}

func testCert(t *testing.T, dns string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func newSubstrateHarness(t *testing.T) *substrateHarness {
	t.Helper()
	cert, pool := testCert(t, "api.ate-system.svc")
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})))
	fake := newFakeControl()
	ateapi.RegisterControlServer(srv, fake)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		workerPoolGVR: "WorkerPoolList",
		namespaceGVR:  "NamespaceList",
	})
	return &substrateHarness{fake: fake, lis: lis, pool: pool, dyn: dyn}
}

// autoResolveWorkerPools simulates ate-controller resolving gvisor on every stored WorkerPool.
func (h *substrateHarness) autoResolveWorkerPools() {
	dyn := h.dyn
	for _, verb := range []string{"create", "update"} {
		dyn.PrependReactor(verb, "workerpools", func(a k8stesting.Action) (bool, runtime.Object, error) {
			if oa, ok := a.(interface{ GetObject() runtime.Object }); ok {
				if u, ok := oa.GetObject().(*unstructured.Unstructured); ok {
					_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{
						"name": GVisorSandboxClass, "configRef": map[string]any{"name": GVisorSandboxConfigName},
						"conditions": []any{map[string]any{"type": "Resolved", "status": "True"}},
					}}, "status", "sandboxClasses")
				}
			}
			return false, nil, nil
		})
	}
}

func (h *substrateHarness) cfg() GRPCSubstrateClientConfig {
	return GRPCSubstrateClientConfig{
		Target:        "passthrough:///bufnet",
		ServerName:    "api.ate-system.svc",
		RootCAs:       h.pool,
		Token:         func(context.Context) (string, error) { return fakeSubstrateToken, nil },
		Dynamic:       h.dyn,
		CallTimeout:   5 * time.Second,
		ContextDialer: func(ctx context.Context, _ string) (net.Conn, error) { return h.lis.DialContext(ctx) },
	}
}

func (h *substrateHarness) client(t *testing.T) *GRPCSubstrateClient {
	t.Helper()
	c, err := NewGRPCSubstrateClient(h.cfg())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func compiledForTest(t *testing.T, mutate func(*Config)) *CompiledWorkload {
	t.Helper()
	_, in := canonicalK8sIntent(t, "agent", "tenant-a", 1)
	cfg := Config{ModelGatewayEndpoint: testModelGatewayEndpoint, VolumeKind: VolumeKindDurableDir}
	if mutate != nil {
		mutate(&cfg)
	}
	cw, err := Compile(in, cfg, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return cw
}

func TestW4P02Rev2_GRPCSubstrateClientRoundTrip(t *testing.T) {
	h := newSubstrateHarness(t)
	c := h.client(t)
	ctx := context.Background()
	cw := compiledForTest(t, nil)

	if _, err := c.EnsureAtespace(ctx, cw.Atespace); err != nil {
		t.Fatalf("EnsureAtespace: %v", err)
	}
	if _, err := c.EnsureAtespace(ctx, cw.Atespace); err != nil {
		t.Fatalf("EnsureAtespace idempotent: %v", err)
	}
	wp, err := c.EnsureWorkerPool(ctx, cw.WorkerPool)
	if err != nil {
		t.Fatalf("EnsureWorkerPool: %v", err)
	}
	if len(wp.ResolvedSandboxClasses) != 0 {
		t.Fatalf("unresolved WorkerPool status must not report resolved classes: %+v", wp.ResolvedSandboxClasses)
	}
	obj, err := h.dyn.Resource(workerPoolGVR).Namespace(cw.WorkerPool.Namespace).Get(ctx, cw.WorkerPool.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("WorkerPool not created: %v", err)
	}
	if img, _, _ := unstructured.NestedString(obj.Object, "spec", "workerImage"); img != cw.WorkerPool.WorkerImage {
		t.Fatalf("workerImage = %q", img)
	}
	if _, err := c.EnsureWorkerPool(ctx, cw.WorkerPool); err != nil {
		t.Fatalf("EnsureWorkerPool update: %v", err)
	}
	if _, err := c.EnsureActorTemplate(ctx, cw.ActorTemplate); err != nil {
		t.Fatalf("EnsureActorTemplate: %v", err)
	}
	if _, err := c.EnsureActorTemplate(ctx, cw.ActorTemplate); err != nil {
		t.Fatalf("EnsureActorTemplate idempotent: %v", err)
	}
	tp := h.fake.templates[cw.Atespace.Name+"/"+cw.ActorTemplate.Name]
	if tp.GetSnapshotConfig().GetPreferredFidelity() != ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY ||
		tp.GetSnapshotConfig().GetGoldenSnapshotConfig().GetMode() != ateapi.GoldenSnapshotMode_GOLDEN_SNAPSHOT_MODE_ENABLED {
		t.Fatalf("wire snapshot config = %v", tp.GetSnapshotConfig())
	}
	if got := tp.GetContainers()[0].GetSecurityContext().GetCapabilities().GetDrop(); len(got) != 1 || got[0] != "ALL" {
		t.Fatalf("capabilities drop = %v", got)
	}
	for _, e := range tp.GetContainers()[0].GetEnv() {
		if strings.Contains(strings.ToUpper(e.GetName()), "TOKEN") && e.GetName() != "OPENCLAW_GATEWAY_TOKEN_ENV" {
			t.Fatalf("template env carries a token variable: %s", e.GetName())
		}
	}

	if _, err := c.GetActor(ctx, cw.Actor.Atespace, cw.Actor.Name); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("GetActor before create = %v, want ErrNotFound", err)
	}
	a, err := c.EnsureActor(ctx, cw.Actor)
	if err != nil {
		t.Fatalf("EnsureActor: %v", err)
	}
	if a.State != ActorStateSuspended || a.TemplateName != cw.Actor.TemplateName || a.OpenClawConfigSHA256 != cw.Actor.OpenClawConfigSHA256 || len(a.Volumes) != 2 {
		t.Fatalf("EnsureActor result = %+v", a)
	}
	a, err = c.ResumeActor(ctx, cw.Actor.Atespace, cw.Actor.Name)
	if err != nil || a.State != ActorStateRunning || a.WorkerNamespace != "kc-wk" {
		t.Fatalf("ResumeActor = %+v, %v", a, err)
	}
	if _, err := c.UpdateActor(ctx, UpdateActorRequest{Atespace: cw.Actor.Atespace, ActorName: cw.Actor.Name, TemplateName: cw.Actor.TemplateName, Volumes: cw.Actor.Volumes}); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("UpdateActor while running = %v, want ErrConflict", err)
	}
	a, err = c.SuspendActor(ctx, SuspendRequest{Atespace: cw.Actor.Atespace, ActorName: cw.Actor.Name})
	if err != nil || a.State != ActorStateSuspended || a.LastDurabilityMode != DurabilityModeSynchronous {
		t.Fatalf("SuspendActor = %+v, %v", a, err)
	}
	a, err = c.UpdateActor(ctx, UpdateActorRequest{Atespace: cw.Actor.Atespace, ActorName: cw.Actor.Name, TemplateName: cw.Actor.TemplateName,
		Generation: 2, Volumes: cw.Actor.Volumes, OpenClawConfigSHA256: "sha-2"})
	if err != nil || a.Generation != 2 || a.OpenClawConfigSHA256 != "sha-2" {
		t.Fatalf("UpdateActor suspended = %+v, %v", a, err)
	}
	tmpls, err := c.ListActorTemplates(ctx, cw.Atespace.Name)
	if err != nil || len(tmpls) != 1 || tmpls[0].Name != cw.ActorTemplate.Name {
		t.Fatalf("ListActorTemplates = %+v, %v", tmpls, err)
	}
	if err := c.DeleteAtespace(ctx, cw.Atespace.Name); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("DeleteAtespace non-empty = %v, want ErrConflict", err)
	}
	if err := c.DeleteActor(ctx, cw.Actor.Atespace, cw.Actor.Name); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteActorTemplate(ctx, cw.Atespace.Name, cw.ActorTemplate.Name); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteWorkerPool(ctx, cw.WorkerPool.Namespace, cw.WorkerPool.Name); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteAtespace(ctx, cw.Atespace.Name); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteActor(ctx, cw.Actor.Atespace, cw.Actor.Name); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("second DeleteActor = %v, want ErrNotFound", err)
	}
}

// The production Backend drives the live client end to end, and a restarted
// client (empty side table) does not trigger a spurious upgrade.
func TestW4P02Rev2_BackendOverGRPCClientAndRestart(t *testing.T) {
	h := newSubstrateHarness(t)
	h.autoResolveWorkerPools()
	ctx := context.Background()
	_, in := canonicalK8sIntent(t, "agent", "tenant-a", 1)
	mk := func() *Backend {
		b, err := New(Config{Client: h.client(t), ClusterProbe: healthyClusterProbe(), ModelGatewayEndpoint: testModelGatewayEndpoint, VolumeKind: VolumeKindDurableDir})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	st, err := mk().Ensure(ctx, in, backend.ApplyOptions{})
	if err != nil || !st.Ready {
		t.Fatalf("Ensure over gRPC = %+v, %v", st, err)
	}
	before := h.fake.count("UpdateActor") + h.fake.count("SuspendActor")
	if _, err := mk().Ensure(ctx, in, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Ensure after restart: %v", err)
	}
	if after := h.fake.count("UpdateActor") + h.fake.count("SuspendActor"); after != before {
		t.Fatalf("restart triggered %d suspend/update RPCs, want 0", after-before)
	}
	if err := mk().Delete(ctx, backend.WorkloadRefFromIntent(in), backend.DeleteOptions{}); err != nil {
		t.Fatalf("Delete over gRPC: %v", err)
	}
	if len(h.fake.atespaces) != 0 || len(h.fake.templates) != 0 || len(h.fake.actors) != 0 {
		t.Fatalf("Delete left resources: %d atespaces, %d templates, %d actors", len(h.fake.atespaces), len(h.fake.templates), len(h.fake.actors))
	}
}

func TestW4P02Rev2_GRPCSubstrateClientConstructionFailsClosed(t *testing.T) {
	h := newSubstrateHarness(t)
	for name, mut := range map[string]func(*GRPCSubstrateClientConfig){
		"no target":      func(c *GRPCSubstrateClientConfig) { c.Target = " " },
		"no server name": func(c *GRPCSubstrateClientConfig) { c.ServerName = "" },
		"no root CAs":    func(c *GRPCSubstrateClientConfig) { c.RootCAs = nil },
		"no token":       func(c *GRPCSubstrateClientConfig) { c.Token = nil },
		"no dynamic":     func(c *GRPCSubstrateClientConfig) { c.Dynamic = nil },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := h.cfg()
			mut(&cfg)
			if _, err := NewGRPCSubstrateClient(cfg); !errors.Is(err, backend.ErrBackendUnavailable) {
				t.Fatalf("got %v, want ErrBackendUnavailable", err)
			}
		})
	}
	var nilClient *GRPCSubstrateClient
	if _, err := nilClient.GetActor(context.Background(), "a", "b"); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("nil client = %v", err)
	}
}

func TestW4P02Rev2_GRPCSubstrateClientTransportAndAuthFailClosed(t *testing.T) {
	h := newSubstrateHarness(t)
	_, otherPool := testCert(t, "api.ate-system.svc")
	cw := compiledForTest(t, nil)
	for name, mut := range map[string]func(*GRPCSubstrateClientConfig){
		"untrusted CA":         func(c *GRPCSubstrateClientConfig) { c.RootCAs = otherPool },
		"server name mismatch": func(c *GRPCSubstrateClientConfig) { c.ServerName = "evil.example" },
		"wrong token": func(c *GRPCSubstrateClientConfig) {
			c.Token = func(context.Context) (string, error) { return "nope-123", nil }
		},
		"empty token": func(c *GRPCSubstrateClientConfig) {
			c.Token = func(context.Context) (string, error) { return "  ", nil }
		},
		"newline token": func(c *GRPCSubstrateClientConfig) {
			c.Token = func(context.Context) (string, error) { return "a\r\nX-Evil: 1", nil }
		},
		"token source error": func(c *GRPCSubstrateClientConfig) {
			c.Token = func(context.Context) (string, error) { return "", errors.New("leak " + fakeSubstrateToken) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := h.cfg()
			cfg.CallTimeout = 2 * time.Second
			mut(&cfg)
			c, err := NewGRPCSubstrateClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = c.Close() }()
			_, err = c.EnsureAtespace(context.Background(), cw.Atespace)
			if err == nil {
				t.Fatal("expected failure")
			}
			if errors.Is(err, backend.ErrNotFound) || errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("transport/auth failure mapped to %v", err)
			}
			if strings.Contains(err.Error(), fakeSubstrateToken) || strings.Contains(err.Error(), "bad token") {
				t.Fatalf("error leaks token or server message: %v", err)
			}
			if h.fake.count("CreateAtespace") != 0 {
				t.Fatal("no write may happen without TLS and auth")
			}
		})
	}
	// wrong token reaches the server and maps to ErrBackendUnavailable.
	cfg := h.cfg()
	cfg.Token = func(context.Context) (string, error) { return "nope-123", nil }
	c, _ := NewGRPCSubstrateClient(cfg)
	defer func() { _ = c.Close() }()
	if _, err := c.GetActor(context.Background(), "a", "b"); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("Unauthenticated = %v, want ErrBackendUnavailable", err)
	}
}

func TestW4P02Rev2_GRPCSubstrateClientErrorsOmitServerMessages(t *testing.T) {
	h := newSubstrateHarness(t)
	c := h.client(t)
	cw := compiledForTest(t, nil)
	for code, want := range map[codes.Code]error{
		codes.InvalidArgument:    backend.ErrPolicyViolation,
		codes.FailedPrecondition: backend.ErrConflict,
		codes.PermissionDenied:   backend.ErrBackendUnavailable,
		codes.Unavailable:        backend.ErrTransient,
		codes.NotFound:           backend.ErrNotFound,
	} {
		h.fake.failWith = status.Error(code, "secret-uri ate-secret://k8s.io/x/y "+fakeSubstrateToken)
		_, err := c.EnsureAtespace(context.Background(), cw.Atespace)
		if !errors.Is(err, want) {
			t.Fatalf("code %s -> %v, want %v", code, err, want)
		}
		if strings.Contains(err.Error(), "ate-secret://") || strings.Contains(err.Error(), fakeSubstrateToken) {
			t.Fatalf("error leaks server message: %v", err)
		}
	}
	h.fake.failWith = nil
}

func appendUnknown(m proto.Message) {
	r := m.ProtoReflect()
	b := protowire.AppendTag(nil, 999, protowire.BytesType)
	b = protowire.AppendBytes(b, []byte("hidden"))
	r.SetUnknown(append(r.GetUnknown(), b...))
}

func TestW4P02Rev2_GRPCSubstrateClientUnknownFieldsRejectedAtAnyDepth(t *testing.T) {
	cases := map[string]struct {
		rpc  string
		hook func(proto.Message)
		call func(c *GRPCSubstrateClient, cw *CompiledWorkload) error
	}{
		"Atespace": {"GetAtespace", func(m proto.Message) { appendUnknown(m) }, func(c *GRPCSubstrateClient, cw *CompiledWorkload) error {
			_, err := c.EnsureAtespace(context.Background(), cw.Atespace)
			return err
		}},
		"Atespace.metadata": {"GetAtespace", func(m proto.Message) { appendUnknown(m.(*ateapi.Atespace).Metadata) }, func(c *GRPCSubstrateClient, cw *CompiledWorkload) error {
			_, err := c.EnsureAtespace(context.Background(), cw.Atespace)
			return err
		}},
		"ActorTemplate.containers[0].securityContext": {"GetActorTemplate", func(m proto.Message) {
			appendUnknown(m.(*ateapi.ActorTemplate).Containers[0].SecurityContext)
		}, func(c *GRPCSubstrateClient, cw *CompiledWorkload) error {
			_, err := c.EnsureActorTemplate(context.Background(), cw.ActorTemplate)
			return err
		}},
		"ActorTemplate.volumes[0]": {"GetActorTemplate", func(m proto.Message) {
			appendUnknown(m.(*ateapi.ActorTemplate).Volumes[0])
		}, func(c *GRPCSubstrateClient, cw *CompiledWorkload) error {
			_, err := c.GetActor(context.Background(), cw.Actor.Atespace, cw.Actor.Name)
			return err
		}},
		"Actor.status": {"GetActor", func(m proto.Message) { appendUnknown(m.(*ateapi.Actor).Status) }, func(c *GRPCSubstrateClient, cw *CompiledWorkload) error {
			_, err := c.GetActor(context.Background(), cw.Actor.Atespace, cw.Actor.Name)
			return err
		}},
		"ResumeActorResponse.actor.status.workerAssignment": {"ResumeActor", func(m proto.Message) {
			appendUnknown(m.(*ateapi.ResumeActorResponse).Actor.Status.WorkerAssignment)
		}, func(c *GRPCSubstrateClient, cw *CompiledWorkload) error {
			_, err := c.ResumeActor(context.Background(), cw.Actor.Atespace, cw.Actor.Name)
			return err
		}},
		"ListActorTemplatesResponse.actorTemplates[0].snapshotConfig": {"ListActorTemplates", func(m proto.Message) {
			appendUnknown(m.(*ateapi.ListActorTemplatesResponse).ActorTemplates[0].SnapshotConfig)
		}, func(c *GRPCSubstrateClient, cw *CompiledWorkload) error {
			_, err := c.ListActorTemplates(context.Background(), cw.Atespace.Name)
			return err
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newSubstrateHarness(t)
			c := h.client(t)
			cw := compiledForTest(t, nil)
			ctx := context.Background()
			if _, err := c.EnsureAtespace(ctx, cw.Atespace); err != nil {
				t.Fatal(err)
			}
			if _, err := c.EnsureActorTemplate(ctx, cw.ActorTemplate); err != nil {
				t.Fatal(err)
			}
			if _, err := c.EnsureActor(ctx, cw.Actor); err != nil {
				t.Fatal(err)
			}
			h.fake.mutate = func(rpc string, m proto.Message) {
				if rpc == tc.rpc {
					tc.hook(m)
				}
			}
			if err := tc.call(c, cw); !errors.Is(err, backend.ErrPolicyViolation) || !strings.Contains(err.Error(), "unknown fields") {
				t.Fatalf("got %v, want unknown-field ErrPolicyViolation", err)
			}
		})
	}
}

// F7 / ADR-016.1: SNAPSHOT_FIDELITY_NONE and UNSPECIFIED never reach the wire.
func TestW4P02Rev2_F7FidelityNoneNeverOnTheWire(t *testing.T) {
	h := newSubstrateHarness(t)
	c := h.client(t)
	cw := compiledForTest(t, nil)
	ctx := context.Background()
	if _, err := c.EnsureAtespace(ctx, cw.Atespace); err != nil {
		t.Fatal(err)
	}
	for _, f := range []SnapshotFidelity{SnapshotFidelityNone, SnapshotFidelityUnspecified, "", "SNAPSHOT_FIDELITY_BOGUS"} {
		tmpl := cw.ActorTemplate.Clone()
		tmpl.Name = "t-" + strings.ToLower(strings.TrimPrefix(string(f), "SNAPSHOT_FIDELITY_")) + "x"
		tmpl.SnapshotConfig = SnapshotConfig{PreferredFidelity: f, GoldenSnapshot: false}
		if _, err := c.EnsureActorTemplate(ctx, tmpl); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("fidelity %q -> %v, want ErrCapabilityUnsupported", f, err)
		}
	}
	if n := h.fake.count("CreateActorTemplate") + h.fake.count("GetActorTemplate"); n != 0 {
		t.Fatalf("refused fidelities produced %d template RPCs, want 0", n)
	}
	// golden=false with a valid fidelity maps to GOLDEN_SNAPSHOT_MODE_DISABLED.
	tmpl := cw.ActorTemplate.Clone()
	tmpl.Name = "t-golden-off"
	tmpl.SnapshotConfig = SnapshotConfig{PreferredFidelity: SnapshotFidelityVolumes}
	if _, err := c.EnsureActorTemplate(ctx, tmpl); err != nil {
		t.Fatal(err)
	}
	got := h.fake.templates[cw.Atespace.Name+"/t-golden-off"].GetSnapshotConfig()
	if got.GetPreferredFidelity() != ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_VOLUMES || got.GetGoldenSnapshotConfig().GetMode() != ateapi.GoldenSnapshotMode_GOLDEN_SNAPSHOT_MODE_DISABLED {
		t.Fatalf("wire snapshot config = %v", got)
	}
	// A live template reporting an unmodelled fidelity is refused on read.
	h.fake.mutate = func(rpc string, m proto.Message) {
		if rpc == "GetActorTemplate" {
			m.(*ateapi.ActorTemplate).SnapshotConfig.PreferredFidelity = 0
		}
	}
	if _, err := c.EnsureActorTemplate(ctx, tmpl); !errors.Is(err, backend.ErrConflict) {
		t.Fatalf("server-side fidelity drift = %v, want ErrConflict (immutable mismatch)", err)
	}
}

func TestW4P02Rev2_GRPCSubstrateClientRefusesUnsafeOrForeignSpecs(t *testing.T) {
	ctx := context.Background()
	t.Run("immutable template conflict", func(t *testing.T) {
		h := newSubstrateHarness(t)
		c := h.client(t)
		cw := compiledForTest(t, nil)
		_, _ = c.EnsureAtespace(ctx, cw.Atespace)
		if _, err := c.EnsureActorTemplate(ctx, cw.ActorTemplate); err != nil {
			t.Fatal(err)
		}
		changed := cw.ActorTemplate.Clone()
		changed.Containers[0].Args = append(changed.Containers[0].Args, "--evil")
		if _, err := c.EnsureActorTemplate(ctx, changed); !errors.Is(err, backend.ErrConflict) {
			t.Fatalf("changed same-name template = %v, want ErrConflict", err)
		}
	})
	t.Run("security context", func(t *testing.T) {
		h := newSubstrateHarness(t)
		c := h.client(t)
		cw := compiledForTest(t, nil)
		for name, mut := range map[string]func(*ActorSecurityContext){
			"root uid":         func(s *ActorSecurityContext) { s.RunAsUser = 0 },
			"root gid":         func(s *ActorSecurityContext) { s.RunAsGroup = 0 },
			"runAsNonRoot off": func(s *ActorSecurityContext) { s.RunAsNonRoot = false },
			"privilege esc":    func(s *ActorSecurityContext) { s.AllowPrivilegeEscalation = true },
			"no drop ALL":      func(s *ActorSecurityContext) { s.CapabilitiesDrop = []string{"NET_RAW"} },
		} {
			tmpl := cw.ActorTemplate.Clone()
			mut(&tmpl.Containers[0].SecurityContext)
			if _, err := c.EnsureActorTemplate(ctx, tmpl); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("%s: %v, want ErrPolicyViolation", name, err)
			}
		}
		tmpl := cw.ActorTemplate.Clone()
		tmpl.Containers[0].Image = "ghcr.io/openclaw/openclaw:latest"
		if _, err := c.EnsureActorTemplate(ctx, tmpl); err == nil {
			t.Fatal("tag-only image accepted")
		}
		tmpl = cw.ActorTemplate.Clone()
		tmpl.SandboxClass = "runc"
		if _, err := c.EnsureActorTemplate(ctx, tmpl); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("runc template = %v", err)
		}
		wp := cw.WorkerPool.Clone()
		wp.SandboxClasses = []SandboxClassRef{{Name: "gvisor"}, {Name: "runc"}}
		if _, err := c.EnsureWorkerPool(ctx, wp); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("runc worker pool = %v", err)
		}
		if h.fake.count("CreateActorTemplate") != 0 {
			t.Fatal("refused specs reached the server")
		}
	})
	t.Run("foreign actor", func(t *testing.T) {
		for name, hook := range map[string]func(*ateapi.Actor){
			"template in other atespace": func(a *ateapi.Actor) { a.ActorTemplate.Atespace = "kc-other" },
			"seeded from tag":            func(a *ateapi.Actor) { a.SourceTag = &ateapi.ObjectRef{Atespace: a.Metadata.Atespace, Name: "evil"} },
			"name mismatch":              func(a *ateapi.Actor) { a.Metadata.Name = "other" },
			"no status":                  func(a *ateapi.Actor) { a.Status = nil },
			"unknown state":              func(a *ateapi.Actor) { a.Status.State = 42 },
		} {
			t.Run(name, func(t *testing.T) {
				h := newSubstrateHarness(t)
				c := h.client(t)
				cw := compiledForTest(t, nil)
				_, _ = c.EnsureAtespace(ctx, cw.Atespace)
				_, _ = c.EnsureActorTemplate(ctx, cw.ActorTemplate)
				if _, err := c.EnsureActor(ctx, cw.Actor); err != nil {
					t.Fatal(err)
				}
				h.fake.mutate = func(rpc string, m proto.Message) {
					if rpc == "GetActor" {
						hook(m.(*ateapi.Actor))
					}
				}
				if _, err := c.GetActor(ctx, cw.Actor.Atespace, cw.Actor.Name); !errors.Is(err, backend.ErrPolicyViolation) {
					t.Fatalf("got %v, want ErrPolicyViolation", err)
				}
			})
		}
	})
	t.Run("update changes volumes", func(t *testing.T) {
		h := newSubstrateHarness(t)
		c := h.client(t)
		cw := compiledForTest(t, nil)
		_, _ = c.EnsureAtespace(ctx, cw.Atespace)
		_, _ = c.EnsureActorTemplate(ctx, cw.ActorTemplate)
		_, _ = c.EnsureActor(ctx, cw.Actor)
		vols := append([]ActorVolume(nil), cw.Actor.Volumes...)
		vols[0].MountPath = "/elsewhere"
		if _, err := c.UpdateActor(ctx, UpdateActorRequest{Atespace: cw.Actor.Atespace, ActorName: cw.Actor.Name, TemplateName: cw.Actor.TemplateName, Volumes: vols}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("volume change = %v, want ErrPolicyViolation", err)
		}
		// Target template whose volumes differ from the current one is refused too.
		other := cw.ActorTemplate.Clone()
		other.Name = cw.ActorTemplate.Name + "-v2"
		other.Volumes = other.Volumes[:1]
		other.Containers[0].VolumeMounts = other.Containers[0].VolumeMounts[:1]
		if _, err := c.EnsureActorTemplate(ctx, other); err != nil {
			t.Fatal(err)
		}
		if _, err := c.UpdateActor(ctx, UpdateActorRequest{Atespace: cw.Actor.Atespace, ActorName: cw.Actor.Name, TemplateName: other.Name, Volumes: cw.Actor.Volumes}); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("target template volume change = %v, want ErrPolicyViolation", err)
		}
		if h.fake.count("UpdateActor") != 0 {
			t.Fatal("refused update reached the server")
		}
	})
}

// A WorkerPool that never resolves gvisor fails Ensure closed before any Actor exists.
func TestW4P10_EnsureFailsClosedOnUnresolvedWorkerPool(t *testing.T) {
	h := newSubstrateHarness(t)
	_, in := canonicalK8sIntent(t, "agent", "tenant-a", 1)
	b, err := New(Config{Client: h.client(t), ClusterProbe: healthyClusterProbe(), ModelGatewayEndpoint: testModelGatewayEndpoint,
		VolumeKind: VolumeKindDurableDir, WorkerPoolResolveTimeout: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Ensure(context.Background(), in, backend.ApplyOptions{}); err == nil || !strings.Contains(err.Error(), "did not resolve sandbox class gvisor") {
		t.Fatalf("Ensure = %v, want fail closed on unresolved WorkerPool", err)
	}
	if n := len(h.fake.actors); n != 0 {
		t.Fatalf("%d actors created despite unresolved WorkerPool", n)
	}
}

// Prepare creates the Actor without resuming it; Ensure then resumes it.
func TestW4P10_PrepareCreatesSuspendedActor(t *testing.T) {
	h := newSubstrateHarness(t)
	h.autoResolveWorkerPools()
	_, in := canonicalK8sIntent(t, "agent", "tenant-a", 1)
	b, err := New(Config{Client: h.client(t), ClusterProbe: healthyClusterProbe(), ModelGatewayEndpoint: testModelGatewayEndpoint, VolumeKind: VolumeKindDurableDir})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := b.Prepare(ctx, in, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	cw, _ := Compile(in, b.cfg, backend.ApplyOptions{})
	a, err := h.client(t).GetActor(ctx, cw.Actor.Atespace, cw.Actor.Name)
	if err != nil || a.State == ActorStateRunning {
		t.Fatalf("after Prepare actor = %+v, %v; want created, not running", a, err)
	}
	st, err := b.Ensure(ctx, in, backend.ApplyOptions{})
	if err != nil || st.State != backend.WorkloadStateRunning {
		t.Fatalf("Ensure after Prepare = %+v, %v", st, err)
	}
}
