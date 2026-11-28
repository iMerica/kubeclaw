package network

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
)

const fakeAteapiToken = "tok-very-secret-123"

type fakeAteapi struct {
	ateapi.UnimplementedControlServer
	mu       sync.Mutex
	now      func() time.Time
	policies map[string]*ateapi.EgressPolicy // atespace/actor
	actors   map[string][]string             // atespace -> actors
	lastUpd  *ateapi.UpdateActorEgressPolicyRequest
	// hooks
	mutateResp func(*ateapi.EgressPolicy)
	mutateList func(*ateapi.ListActorsResponse)
	failWith   error
	pageLoop   bool
	calls      int
}

func (f *fakeAteapi) auth(ctx context.Context) error {
	md, _ := metadata.FromIncomingContext(ctx)
	if v := md.Get("authorization"); len(v) != 1 || v[0] != "Bearer "+fakeAteapiToken {
		return status.Error(codes.Unauthenticated, "bad token "+strings.Join(v, ","))
	}
	return nil
}

func (f *fakeAteapi) out(p *ateapi.EgressPolicy) *ateapi.EgressPolicy {
	c := proto.Clone(p).(*ateapi.EgressPolicy)
	if f.mutateResp != nil {
		f.mutateResp(c)
	}
	return c
}

func (f *fakeAteapi) GetActorEgressPolicy(ctx context.Context, r *ateapi.GetActorEgressPolicyRequest) (*ateapi.EgressPolicy, error) {
	if err := f.auth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.failWith != nil {
		return nil, f.failWith
	}
	p, ok := f.policies[r.GetActor().GetAtespace()+"/"+r.GetActor().GetName()]
	if !ok || r.GetName() != "default" {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return f.out(p), nil
}

func (f *fakeAteapi) CreateActorEgressPolicy(ctx context.Context, r *ateapi.CreateActorEgressPolicyRequest) (*ateapi.EgressPolicy, error) {
	if err := f.auth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := r.GetActor().GetAtespace() + "/" + r.GetActor().GetName()
	if _, ok := f.policies[key]; ok {
		return nil, status.Error(codes.AlreadyExists, "exists")
	}
	p := proto.Clone(r.GetEgressPolicy()).(*ateapi.EgressPolicy)
	if p.GetMetadata().GetName() != "default" || p.GetMetadata().GetAtespace() != r.GetActor().GetAtespace() {
		return nil, status.Error(codes.InvalidArgument, "bad metadata")
	}
	p.Metadata.Uid = "uid-1"
	p.Metadata.Version = 1
	p.Metadata.UpdateTime = timestamppb.New(f.now())
	f.policies[key] = p
	return f.out(p), nil
}

func (f *fakeAteapi) UpdateActorEgressPolicy(ctx context.Context, r *ateapi.UpdateActorEgressPolicyRequest) (*ateapi.EgressPolicy, error) {
	if err := f.auth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastUpd = proto.Clone(r).(*ateapi.UpdateActorEgressPolicyRequest)
	key := r.GetActor().GetAtespace() + "/" + r.GetActor().GetName()
	cur, ok := f.policies[key]
	if !ok {
		return nil, status.Error(codes.NotFound, "not found")
	}
	md := r.GetEgressPolicy().GetMetadata()
	if md.GetUid() != cur.Metadata.Uid || md.GetVersion() != cur.Metadata.Version {
		return nil, status.Error(codes.FailedPrecondition, "stale")
	}
	p := proto.Clone(r.GetEgressPolicy()).(*ateapi.EgressPolicy)
	p.Metadata.Version = cur.Metadata.Version + 1
	p.Metadata.UpdateTime = timestamppb.New(f.now())
	f.policies[key] = p
	return f.out(p), nil
}

func (f *fakeAteapi) DeleteActorEgressPolicy(ctx context.Context, r *ateapi.DeleteActorEgressPolicyRequest) (*ateapi.EgressPolicy, error) {
	if err := f.auth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := r.GetActor().GetAtespace() + "/" + r.GetActor().GetName()
	p, ok := f.policies[key]
	if !ok {
		return nil, status.Error(codes.NotFound, "not found")
	}
	delete(f.policies, key)
	return p, nil
}

func (f *fakeAteapi) ListActors(ctx context.Context, r *ateapi.ListActorsRequest) (*ateapi.ListActorsResponse, error) {
	if err := f.auth(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pageLoop {
		return &ateapi.ListActorsResponse{NextPageToken: "same"}, nil
	}
	names := f.actors[r.GetAtespace()]
	start := 0
	if t := r.GetOptions().GetPageToken(); t != "" {
		start = 1
	}
	var out []*ateapi.Actor
	end := min(start+1, len(names))
	for _, n := range names[start:end] {
		out = append(out, &ateapi.Actor{Metadata: &ateapi.ResourceMetadata{Atespace: r.GetAtespace(), Name: n}})
	}
	next := ""
	if end < len(names) {
		next = "p2"
	}
	resp := &ateapi.ListActorsResponse{Actors: out, NextPageToken: next}
	if f.mutateList != nil {
		f.mutateList(resp)
	}
	return resp, nil
}

type ateapiHarness struct {
	fake   *fakeAteapi
	lis    *bufconn.Listener
	pool   *x509.CertPool
	now    time.Time
	nowMu  sync.Mutex
	server *grpc.Server
}

func selfSigned(t *testing.T, dns string) (tls.Certificate, *x509.CertPool) {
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

func newAteapiHarness(t *testing.T) *ateapiHarness {
	t.Helper()
	cert, pool := selfSigned(t, "api.ate-system.svc")
	h := &ateapiHarness{lis: bufconn.Listen(1 << 20), pool: pool, now: time.Unix(1_800_000_000, 0).UTC()}
	h.fake = &fakeAteapi{now: h.clock, policies: map[string]*ateapi.EgressPolicy{}, actors: map[string][]string{}}
	h.server = grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})))
	ateapi.RegisterControlServer(h.server, h.fake)
	go func() { _ = h.server.Serve(h.lis) }()
	t.Cleanup(h.server.Stop)
	return h
}

func (h *ateapiHarness) clock() time.Time {
	h.nowMu.Lock()
	defer h.nowMu.Unlock()
	return h.now
}

func (h *ateapiHarness) advance(d time.Duration) {
	h.nowMu.Lock()
	h.now = h.now.Add(d)
	h.nowMu.Unlock()
}

func (h *ateapiHarness) cfg() GRPCEgressPolicyClientConfig {
	return GRPCEgressPolicyClientConfig{
		Target:       "passthrough:///bufnet",
		ServerName:   "api.ate-system.svc",
		RootCAs:      h.pool,
		Token:        func(context.Context) (string, error) { return fakeAteapiToken, nil },
		ResolveActor: func(_, name string) (string, error) { return "actor-" + name, nil },
		Now:          h.clock,
		ContextDialer: func(ctx context.Context, _ string) (net.Conn, error) {
			return h.lis.DialContext(ctx)
		},
	}
}

func (h *ateapiHarness) client(t *testing.T, mut func(*GRPCEgressPolicyClientConfig)) *GRPCEgressPolicyClient {
	t.Helper()
	cfg := h.cfg()
	if mut != nil {
		mut(&cfg)
	}
	c, err := NewGRPCEgressPolicyClient(cfg)
	if err != nil {
		t.Fatalf("NewGRPCEgressPolicyClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func sampleStored(host string) StoredEgressPolicy {
	return StoredEgressPolicy{
		Atespace: "kc-tenant-a-x", Name: "kc-egress-x", Generation: 3, Digest: "d1",
		Policy: EgressPolicy{Rules: []EgressRule{{HTTPS: &HTTPSRule{
			Hostnames: []string{host}, Ports: &Ports{Numbers: []int32{443}},
			Effects: &HTTPRuleEffects{ReplaceHeaders: []ReplaceHeader{{Header: "authorization", Prefix: "Bearer ", CredentialURI: "ate-secret://k8s.io/default/tenant-a/gh/token"}}},
		}}}},
	}
}

func TestRev6_AteapiClientRoundTrip(t *testing.T) {
	h := newAteapiHarness(t)
	c := h.client(t, nil)
	ctx := context.Background()

	s1, err := c.PutEgressPolicy(ctx, sampleStored("api.github.com"))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if s1.Revision != 1 || s1.Generation != 3 || s1.Digest != "d1" || !s1.ConvergesAt.Equal(h.clock().Add(DefaultPolicyCacheTTL)) {
		t.Fatalf("unexpected stored: %+v", s1)
	}
	// Idempotent put preserves revision and deadline.
	h.advance(time.Second)
	s2, err := c.PutEgressPolicy(ctx, sampleStored("api.github.com"))
	if err != nil || s2.Revision != 1 || !s2.ConvergesAt.Equal(s1.ConvergesAt) {
		t.Fatalf("idempotent put: %+v %v", s2, err)
	}
	if ok, _ := c.IsPolicyConverged(ctx, s1.Atespace, s1.Name, 1); ok {
		t.Fatal("converged before TTL")
	}
	// Update sends uid+version preconditions and bumps revision.
	s3, err := c.PutEgressPolicy(ctx, sampleStored("api.gitlab.com"))
	if err != nil || s3.Revision != 2 {
		t.Fatalf("update: %+v %v", s3, err)
	}
	if md := h.fake.lastUpd.GetEgressPolicy().GetMetadata(); md.GetUid() != "uid-1" || md.GetVersion() != 1 {
		t.Fatalf("update preconditions not sent: %v", md)
	}
	if ok, _ := c.IsPolicyConverged(ctx, s1.Atespace, s1.Name, 1); ok {
		t.Fatal("stale revision reported converged")
	}
	h.advance(DefaultPolicyCacheTTL)
	if ok, _ := c.IsPolicyConverged(ctx, s1.Atespace, s1.Name, 2); ok {
		t.Fatal("converged inside clock-skew margin")
	}
	h.advance(AteapiClockSkewMargin)
	if ok, err := c.IsPolicyConverged(ctx, s1.Atespace, s1.Name, 2); !ok || err != nil {
		t.Fatalf("expected converged: %v %v", ok, err)
	}
	got, err := c.GetEgressPolicy(ctx, s1.Atespace, s1.Name)
	if err != nil || !policiesEqual(got.Policy, sampleStored("api.gitlab.com").Policy) || got.Name != s1.Name {
		t.Fatalf("get: %+v %v", got, err)
	}
	if err := c.DeleteEgressPolicy(ctx, s1.Atespace, s1.Name); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteEgressPolicy(ctx, s1.Atespace, s1.Name); err != nil {
		t.Fatalf("delete not idempotent: %v", err)
	}
	if _, err := c.GetEgressPolicy(ctx, s1.Atespace, s1.Name); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestRev6_AteapiClientListPaginates(t *testing.T) {
	h := newAteapiHarness(t)
	c := h.client(t, func(cfg *GRPCEgressPolicyClientConfig) {
		cfg.ResolveActor = func(_, name string) (string, error) { return name, nil }
	})
	ctx := context.Background()
	h.fake.actors["kc-tenant-a-x"] = []string{"a1", "a2"}
	for _, n := range []string{"a1", "a2"} {
		s := sampleStored("api.github.com")
		s.Name = n
		if _, err := c.PutEgressPolicy(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	got, err := c.ListEgressPolicies(ctx, "kc-tenant-a-x")
	if err != nil || len(got) != 2 || got[0].Name != "a1" || got[1].Name != "a2" {
		t.Fatalf("list: %+v %v", got, err)
	}
	if _, err := c.ListEgressPolicies(ctx, ""); err == nil {
		t.Fatal("empty atespace list must be rejected")
	}
	h.fake.pageLoop = true
	if _, err := c.ListEgressPolicies(ctx, "kc-tenant-a-x"); err == nil {
		t.Fatal("repeated page token must fail closed")
	}
}

func TestRev6_AteapiClientConstructionFailsClosed(t *testing.T) {
	h := newAteapiHarness(t)
	cases := map[string]func(*GRPCEgressPolicyClientConfig){
		"no target":      func(c *GRPCEgressPolicyClientConfig) { c.Target = "" },
		"no server name": func(c *GRPCEgressPolicyClientConfig) { c.ServerName = " " },
		"no roots":       func(c *GRPCEgressPolicyClientConfig) { c.RootCAs = nil },
		"no token":       func(c *GRPCEgressPolicyClientConfig) { c.Token = nil },
		"no resolver":    func(c *GRPCEgressPolicyClientConfig) { c.ResolveActor = nil },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := h.cfg()
			mut(&cfg)
			if _, err := NewGRPCEgressPolicyClient(cfg); !errors.Is(err, backend.ErrBackendUnavailable) {
				t.Fatalf("want ErrBackendUnavailable, got %v", err)
			}
		})
	}
}

func TestRev6_AteapiClientTransportAndAuthFailClosed(t *testing.T) {
	h := newAteapiHarness(t)
	ctx := context.Background()
	_, otherPool := selfSigned(t, "api.ate-system.svc")
	cases := map[string]func(*GRPCEgressPolicyClientConfig){
		"untrusted server CA":  func(c *GRPCEgressPolicyClientConfig) { c.RootCAs = otherPool },
		"server name mismatch": func(c *GRPCEgressPolicyClientConfig) { c.ServerName = "evil.ate-system.svc" },
		"wrong token": func(c *GRPCEgressPolicyClientConfig) {
			c.Token = func(context.Context) (string, error) { return "nope", nil }
		},
		"empty token": func(c *GRPCEgressPolicyClientConfig) {
			c.Token = func(context.Context) (string, error) { return " ", nil }
		},
		"token source error": func(c *GRPCEgressPolicyClientConfig) {
			c.Token = func(context.Context) (string, error) { return "", errors.New("leak " + fakeAteapiToken) }
		},
		"resolver error": func(c *GRPCEgressPolicyClientConfig) {
			c.ResolveActor = func(string, string) (string, error) { return "", errors.New("unknown") }
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := h.client(t, func(cfg *GRPCEgressPolicyClientConfig) { mut(cfg); cfg.CallTimeout = 2 * time.Second })
			_, err := c.PutEgressPolicy(ctx, sampleStored("api.github.com"))
			if err == nil {
				t.Fatal("expected failure")
			}
			if strings.Contains(err.Error(), fakeAteapiToken) || strings.Contains(err.Error(), "nope") {
				t.Fatalf("error leaks token: %v", err)
			}
			if ok, err := c.IsPolicyConverged(ctx, "kc-tenant-a-x", "kc-egress-x", 0); ok || err == nil {
				t.Fatal("convergence must fail closed")
			}
		})
	}
	if len(h.fake.policies) != 0 {
		t.Fatal("no policy may be written on transport/auth failure")
	}
}

func TestRev6_AteapiClientUnmodelledReadsFailClosed(t *testing.T) {
	cases := map[string]func(*ateapi.EgressPolicy){
		"all ports": func(p *ateapi.EgressPolicy) { p.Rules[0].Https.Ports = &ateapi.Ports{All: &ateapi.AllPorts{}} },
		"actor jwt effect": func(p *ateapi.EgressPolicy) {
			p.Rules[0].Https.Effects.ReplaceHeaders[0].ActorJwt = &ateapi.ActorJwtSource{}
		},
		"two protocols in one rule": func(p *ateapi.EgressPolicy) {
			p.Rules[0].Http = &ateapi.HttpRule{Hostnames: []string{"evil.example.com"}}
		},
		"empty rule":       func(p *ateapi.EgressPolicy) { p.Rules = append(p.Rules, &ateapi.EgressRule{}) },
		"foreign atespace": func(p *ateapi.EgressPolicy) { p.Metadata.Atespace = "kc-tenant-b-y" },
		"non-default name": func(p *ateapi.EgressPolicy) { p.Metadata.Name = "other" },
		"zero version":     func(p *ateapi.EgressPolicy) { p.Metadata.Version = 0 },
		"pending delete":   func(p *ateapi.EgressPolicy) { p.Metadata.DeleteTime = timestamppb.Now() },
		"extra rule widened": func(p *ateapi.EgressPolicy) {
			p.Rules = append(p.Rules, &ateapi.EgressRule{Https: &ateapi.HttpsRule{Hostnames: []string{"evil.example.com"}}})
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			h := newAteapiHarness(t)
			c := h.client(t, nil)
			h.fake.mutateResp = mut
			_, err := c.PutEgressPolicy(context.Background(), sampleStored("api.github.com"))
			if !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("put: want ErrPolicyViolation, got %v", err)
			}
			if name == "extra rule widened" {
				return // Get is a faithful read; drift detection lives in VerifyEnforcement.
			}
			if _, err := c.GetEgressPolicy(context.Background(), "kc-tenant-a-x", "kc-egress-x"); !errors.Is(err, backend.ErrPolicyViolation) {
				t.Fatalf("get: want ErrPolicyViolation, got %v", err)
			}
		})
	}
}

func TestRev6_AteapiClientErrorsOmitServerMessages(t *testing.T) {
	h := newAteapiHarness(t)
	c := h.client(t, nil)
	h.fake.failWith = status.Error(codes.Internal, "pq: ate-secret://k8s/default/tenant-a/gh/token leaked")
	_, err := c.GetEgressPolicy(context.Background(), "kc-tenant-a-x", "kc-egress-x")
	if !errors.Is(err, backend.ErrTransient) || strings.Contains(err.Error(), "ate-secret://") || strings.Contains(err.Error(), "pq:") {
		t.Fatalf("want sanitized transient error, got %v", err)
	}
	h.fake.failWith = status.Error(codes.PermissionDenied, "denied")
	if _, err := c.GetEgressPolicy(context.Background(), "kc-tenant-a-x", "kc-egress-x"); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("want ErrBackendUnavailable, got %v", err)
	}
	if err := c.DeleteEgressPolicy(context.Background(), "kc-tenant-a-x", "kc-egress-x"); err != nil {
		t.Fatalf("delete NotFound should succeed: %v", err)
	}
}

func TestRev6_AteapiClientRejectsInvalidPolicyBeforeRPC(t *testing.T) {
	h := newAteapiHarness(t)
	c := h.client(t, nil)
	bad := sampleStored("api.github.com")
	bad.Policy.Rules[0].HTTPS.Hostnames = []string{"10.0.0.1"}
	if _, err := c.PutEgressPolicy(context.Background(), bad); err == nil {
		t.Fatal("invalid policy must be rejected")
	}
	if h.fake.calls != 0 || len(h.fake.policies) != 0 {
		t.Fatal("invalid policy reached the server")
	}
}
