package storage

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
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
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
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/conformance"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	b2Token      = "sa-token-SECRET-b2"
	b2ServerEcho = "server-echo-SECRET"
	b2AccessKey  = "AKIAB2TESTKEY0000000"
	b2SecretKey  = "s3-secret-SECRET-b2"
	b2Bucket     = "ate-snapshots"
	b2Prefix     = "atespaces/"
)

func b2Cert(t *testing.T, dns string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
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

// --- fake ateapi ---

type b2Ateapi struct {
	ateapi.UnimplementedControlServer
	mu       sync.Mutex
	actor    *ateapi.Actor
	mutate   func(*ateapi.Actor)
	failCode codes.Code
}

func b2Actor(state ateapi.ActorState, snaps ...*ateapi.Snapshot) *ateapi.Actor {
	return &ateapi.Actor{
		Metadata: &ateapi.ResourceMetadata{Atespace: "kc-as", Name: "kc-actor", Uid: "uid-1", Version: 1},
		Status:   &ateapi.ActorStatus{State: state, Snapshots: snaps},
	}
}

func b2Snap(gen int32, uri string, st ateapi.SnapshotStorageState) *ateapi.Snapshot {
	return &ateapi.Snapshot{
		Uuid: fmt.Sprintf("snap-%d", gen), Generation: gen, Owner: ateapi.SnapshotOwner_SNAPSHOT_OWNER_ACTOR,
		Fidelity:        ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_MEMORY,
		DurableSnapshot: &ateapi.SnapshotStorage{State: st, Object: &ateapi.ObjectSnapshot{SnapshotUri: uri}},
	}
}

func (f *b2Ateapi) current() (*ateapi.Actor, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failCode != codes.OK {
		return nil, status.Error(f.failCode, b2ServerEcho)
	}
	if f.actor == nil {
		return nil, status.Error(codes.NotFound, b2ServerEcho)
	}
	a := f.actor
	if f.mutate != nil {
		f.mutate(a)
	}
	return a, nil
}

func (f *b2Ateapi) GetActor(_ context.Context, _ *ateapi.GetActorRequest) (*ateapi.Actor, error) {
	return f.current()
}

func (f *b2Ateapi) SuspendActor(_ context.Context, r *ateapi.SuspendActorRequest) (*ateapi.SuspendActorResponse, error) {
	if r.GetOptions().GetMode() != ateapi.DurabilityMode_DURABILITY_MODE_SYNCHRONOUS {
		return nil, status.Error(codes.InvalidArgument, "async")
	}
	a, err := f.current()
	if err != nil {
		return nil, err
	}
	return &ateapi.SuspendActorResponse{Actor: a}, nil
}

func (f *b2Ateapi) RevertActor(_ context.Context, _ *ateapi.RevertActorRequest) (*ateapi.RevertActorResponse, error) {
	a, err := f.current()
	if err != nil {
		return nil, err
	}
	return &ateapi.RevertActorResponse{Actor: a}, nil
}

type b2Harness struct {
	fake *b2Ateapi
	lis  *bufconn.Listener
	pool *x509.CertPool
	s3   *b2S3
}

func newB2Harness(t *testing.T) *b2Harness {
	t.Helper()
	cert, pool := b2Cert(t, "api.ate-system.svc")
	h := &b2Harness{fake: &b2Ateapi{}, lis: bufconn.Listen(1 << 20), pool: pool}
	auth := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		md, _ := metadata.FromIncomingContext(ctx)
		if got := md.Get("authorization"); len(got) != 1 || got[0] != "Bearer "+b2Token {
			return nil, status.Error(codes.Unauthenticated, b2ServerEcho)
		}
		return next(ctx, req)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})),
		grpc.UnaryInterceptor(auth))
	ateapi.RegisterControlServer(srv, h.fake)
	go func() { _ = srv.Serve(h.lis) }()
	t.Cleanup(srv.Stop)
	h.s3 = newB2S3(t)
	return h
}

func (h *b2Harness) cfg() GRPCStorageClientConfig {
	return GRPCStorageClientConfig{
		Target: "passthrough:///bufnet", ServerName: "api.ate-system.svc", RootCAs: h.pool,
		Token:        func(context.Context) (string, error) { return b2Token, nil },
		ResolveActor: func(backend.WorkloadRef) (string, string, error) { return "kc-as", "kc-actor", nil },
		ObjectStore:  h.s3.client,
		ContextDialer: func(ctx context.Context, _ string) (net.Conn, error) {
			return h.lis.DialContext(ctx)
		},
	}
}

func (h *b2Harness) client(t *testing.T, mut func(*GRPCStorageClientConfig)) *GRPCStorageClient {
	t.Helper()
	cfg := h.cfg()
	if mut != nil {
		mut(&cfg)
	}
	c, err := NewGRPCStorageClient(cfg)
	if err != nil {
		t.Fatalf("NewGRPCStorageClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// --- fake S3 (TLS) ---

type b2S3 struct {
	srv     *httptest.Server
	pool    *x509.CertPool
	client  *S3ObjectStoreClient
	mu      sync.Mutex
	objects map[string][]byte
	extra   []string // keys injected into listings
	handler func(w http.ResponseWriter, r *http.Request) bool
	seen    []*http.Request
}

func b2StoreCfg() ObjectStoreConfig {
	c := hardenedObjectStoreConfig().Clone()
	c.Endpoint = "https://s3.test"
	c.Bucket = b2Bucket
	c.Prefix = b2Prefix
	c.IAM.AllowedPrefix = b2Prefix
	return c
}

func newB2S3(t *testing.T) *b2S3 {
	t.Helper()
	cert, pool := b2Cert(t, "s3.test")
	s := &b2S3{pool: pool, objects: map[string][]byte{}}
	s.srv = httptest.NewUnstartedServer(http.HandlerFunc(s.serve))
	s.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	addr := s.srv.Listener.Addr().String()
	c, err := NewS3ObjectStoreClient(S3ObjectStoreClientConfig{
		Store: b2StoreCfg(), RootCAs: pool,
		Credentials: func(context.Context) (ObjectStoreCredentials, error) {
			return ObjectStoreCredentials{AccessKeyID: b2AccessKey, SecretAccessKey: b2SecretKey}, nil
		},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	})
	if err != nil {
		t.Fatalf("NewS3ObjectStoreClient: %v", err)
	}
	s.client = c
	return s
}

func (s *b2S3) serve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.seen = append(s.seen, r)
	h := s.handler
	s.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="+b2AccessKey+"/") ||
		r.Header.Get("x-amz-date") == "" || r.Header.Get("x-amz-content-sha256") == "" {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(b2ServerEcho))
		return
	}
	if h != nil && h(w, r) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/"+b2Bucket)
	switch {
	case r.Method == http.MethodHead && path == "":
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodGet && path == "" && r.URL.Query().Get("list-type") == "2":
		prefix := r.URL.Query().Get("prefix")
		var b strings.Builder
		fmt.Fprintf(&b, "<ListBucketResult><Name>%s</Name><IsTruncated>false</IsTruncated>", b2Bucket)
		for k, v := range s.objects {
			if strings.HasPrefix(k, prefix) {
				fmt.Fprintf(&b, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", k, len(v))
			}
		}
		for _, k := range s.extra {
			fmt.Fprintf(&b, "<Contents><Key>%s</Key><Size>1</Size></Contents>", k)
		}
		b.WriteString("</ListBucketResult>")
		_, _ = w.Write([]byte(b.String()))
	case r.Method == http.MethodGet:
		v, ok := s.objects[strings.TrimPrefix(path, "/")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(v)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func b2Ref() backend.WorkloadRef {
	return backend.WorkloadRef{Namespace: "tenant-a", Name: "agent", Generation: 1, Target: intent.TargetKubernetes}
}

func assertNoSecrets(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range []string{b2Token, b2ServerEcho, b2AccessKey, b2SecretKey} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error leaks %q: %v", s, err)
		}
	}
}

const b2SnapPrefix = "atespaces/kc-as/actors/uid-1/snapshots/snap-2"

func TestRevB2_GRPCStorageClientConstructionFailsClosed(t *testing.T) {
	h := newB2Harness(t)
	for name, mut := range map[string]func(*GRPCStorageClientConfig){
		"no target":      func(c *GRPCStorageClientConfig) { c.Target = "" },
		"no server name": func(c *GRPCStorageClientConfig) { c.ServerName = "" },
		"no roots":       func(c *GRPCStorageClientConfig) { c.RootCAs = nil },
		"no token":       func(c *GRPCStorageClientConfig) { c.Token = nil },
		"no resolver":    func(c *GRPCStorageClientConfig) { c.ResolveActor = nil },
		"no objectstore": func(c *GRPCStorageClientConfig) { c.ObjectStore = nil },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := h.cfg()
			mut(&cfg)
			if _, err := NewGRPCStorageClient(cfg); !errors.Is(err, backend.ErrBackendUnavailable) {
				t.Fatalf("want ErrBackendUnavailable, got %v", err)
			}
		})
	}
}

func TestRevB2_GRPCStorageClientTransportAndAuthFailClosed(t *testing.T) {
	h := newB2Harness(t)
	h.fake.actor = b2Actor(ateapi.ActorState_ACTOR_STATE_RUNNING, b2Snap(1, "s3://"+b2Bucket+"/"+b2SnapPrefix, ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_COMPLETED))
	_, otherPool := b2Cert(t, "api.ate-system.svc")
	cases := map[string]func(*GRPCStorageClientConfig){
		"untrusted CA":         func(c *GRPCStorageClientConfig) { c.RootCAs = otherPool },
		"server name mismatch": func(c *GRPCStorageClientConfig) { c.ServerName = "evil.ate-system.svc" },
		"wrong token": func(c *GRPCStorageClientConfig) {
			c.Token = func(context.Context) (string, error) { return "wrong", nil }
		},
		"empty token": func(c *GRPCStorageClientConfig) { c.Token = func(context.Context) (string, error) { return " ", nil } },
		"token with newline": func(c *GRPCStorageClientConfig) {
			c.Token = func(context.Context) (string, error) { return b2Token + "\nx: y", nil }
		},
		"token source error": func(c *GRPCStorageClientConfig) {
			c.Token = func(context.Context) (string, error) { return "", errors.New(b2Token) }
		},
		"resolver error": func(c *GRPCStorageClientConfig) {
			c.ResolveActor = func(backend.WorkloadRef) (string, string, error) { return "", "", errors.New("nope") }
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c := h.client(t, func(cfg *GRPCStorageClientConfig) { mut(cfg); cfg.CallTimeout = 3 * time.Second })
			_, err := c.SyncCheckpoint(context.Background(), b2Ref(), substrate.DurabilityModeSynchronous)
			if err == nil {
				t.Fatal("expected failure")
			}
			if errors.Is(err, backend.ErrNotFound) {
				t.Fatalf("must not look like NotFound: %v", err)
			}
			assertNoSecrets(t, err)
		})
	}
	t.Run("server message dropped", func(t *testing.T) {
		h.fake.failCode = codes.Internal
		defer func() { h.fake.failCode = codes.OK }()
		_, err := h.client(t, nil).SyncCheckpoint(context.Background(), b2Ref(), substrate.DurabilityModeSynchronous)
		if !errors.Is(err, backend.ErrTransient) {
			t.Fatalf("want transient, got %v", err)
		}
		assertNoSecrets(t, err)
	})
}

func TestRevB2_GRPCStorageClientRoundTrip(t *testing.T) {
	h := newB2Harness(t)
	uri := "s3://" + b2Bucket + "/" + b2SnapPrefix
	h.fake.actor = b2Actor(ateapi.ActorState_ACTOR_STATE_SUSPENDED,
		b2Snap(1, "s3://"+b2Bucket+"/atespaces/kc-as/actors/uid-1/snapshots/snap-1", ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_COMPLETED),
		b2Snap(2, uri, ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_COMPLETED),
		b2Snap(3, "s3://"+b2Bucket+"/atespaces/kc-as/actors/uid-1/snapshots/snap-3", ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_PENDING))
	h.s3.objects[b2SnapPrefix+"/pages.img"] = []byte("plain pages")
	h.s3.objects[b2SnapPrefix+"/fs/pages.img"] = []byte("fs pages")
	c := h.client(t, nil)
	ctx := context.Background()

	cp, err := c.SyncCheckpoint(ctx, b2Ref(), substrate.DurabilityModeSynchronous)
	if err != nil || cp.SnapshotID != "snap-2" || cp.Fidelity != substrate.SnapshotFidelityMemory {
		t.Fatalf("SyncCheckpoint = %+v, %v", cp, err)
	}
	if _, err := c.SyncCheckpoint(ctx, b2Ref(), substrate.DurabilityModeAsynchronous); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("async checkpoint must be refused, got %v", err)
	}
	b, err := c.GetSnapshotBundle(ctx, b2Ref())
	if err != nil {
		t.Fatalf("GetSnapshotBundle: %v", err)
	}
	if b.SnapshotID != "snap-2" || len(b.Artifacts) != 2 {
		t.Fatalf("bundle = %+v", b)
	}
	rep, err := NewSnapshotScanner(nil).ScanBundle(ctx, b, ScanOptions{Canaries: map[string]string{"X": "kc-canary-not-there-0001"}})
	if err != nil || !rep.Clean {
		t.Fatalf("scan: %+v %v", rep, err)
	}
	if n, err := c.PurgeSnapshots(ctx, b2Ref()); !errors.Is(err, backend.ErrConflict) || n != 0 {
		t.Fatalf("purge of a live actor must be refused, got %d %v", n, err)
	}
	if _, err := c.RevertToCheckpoint(ctx, b2Ref()); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("revert without record should return NotFound record, got %v", err)
	}
	h.fake.actor = nil
	if n, err := c.PurgeSnapshots(ctx, b2Ref()); err != nil || n != 0 {
		t.Fatalf("purge of deleted actor = %d %v", n, err)
	}
}

func TestRevB2_GRPCStorageClientRejectsUnmodelledResponses(t *testing.T) {
	uri := "s3://" + b2Bucket + "/" + b2SnapPrefix
	cases := map[string]func(*ateapi.Actor){
		"unknown field on actor": func(a *ateapi.Actor) { a.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01}) },
		"unknown field deep in snapshot": func(a *ateapi.Actor) {
			a.Status.Snapshots[0].DurableSnapshot.Object.ProtoReflect().SetUnknown([]byte{0xf8, 0x07, 0x01})
		},
		"foreign actor name": func(a *ateapi.Actor) { a.Metadata.Name = "other" },
		"foreign atespace":   func(a *ateapi.Actor) { a.Metadata.Atespace = "other" },
		"missing uid":        func(a *ateapi.Actor) { a.Metadata.Uid = "" },
		"missing status":     func(a *ateapi.Actor) { a.Status = nil },
		"unknown fidelity":   func(a *ateapi.Actor) { a.Status.Snapshots[0].Fidelity = ateapi.SnapshotFidelity(9) },
		"unspecified fidelity": func(a *ateapi.Actor) {
			a.Status.Snapshots[0].Fidelity = ateapi.SnapshotFidelity_SNAPSHOT_FIDELITY_UNSPECIFIED
		},
		"no completed snapshot": func(a *ateapi.Actor) {
			a.Status.Snapshots[0].DurableSnapshot.State = ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_PENDING
		},
		"tag-owned snapshot only": func(a *ateapi.Actor) { a.Status.Snapshots[0].Owner = ateapi.SnapshotOwner_SNAPSHOT_OWNER_TAG },
		"uri other bucket": func(a *ateapi.Actor) {
			a.Status.Snapshots[0].DurableSnapshot.Object.SnapshotUri = "s3://evil/" + b2SnapPrefix
		},
		"uri outside prefix": func(a *ateapi.Actor) {
			a.Status.Snapshots[0].DurableSnapshot.Object.SnapshotUri = "s3://" + b2Bucket + "/other/x"
		},
		"uri traversal": func(a *ateapi.Actor) {
			a.Status.Snapshots[0].DurableSnapshot.Object.SnapshotUri = "s3://" + b2Bucket + "/atespaces/../secrets"
		},
		"uri not s3": func(a *ateapi.Actor) {
			a.Status.Snapshots[0].DurableSnapshot.Object.SnapshotUri = "https://" + b2Bucket + "/" + b2SnapPrefix
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			h := newB2Harness(t)
			h.s3.objects[b2SnapPrefix+"/pages.img"] = []byte("x")
			h.fake.actor = b2Actor(ateapi.ActorState_ACTOR_STATE_SUSPENDED, b2Snap(1, uri, ateapi.SnapshotStorageState_SNAPSHOT_STORAGE_STATE_COMPLETED))
			h.fake.mutate = mut
			_, err := h.client(t, nil).GetSnapshotBundle(context.Background(), b2Ref())
			if err == nil {
				t.Fatal("expected refusal")
			}
			assertNoSecrets(t, err)
		})
	}
}

func TestRevB2_S3ClientFailsClosed(t *testing.T) {
	ctx := context.Background()
	t.Run("construction", func(t *testing.T) {
		_, pool := b2Cert(t, "s3.test")
		creds := func(context.Context) (ObjectStoreCredentials, error) { return ObjectStoreCredentials{}, nil }
		bad := map[string]S3ObjectStoreClientConfig{
			"http endpoint": {Store: func() ObjectStoreConfig {
				c := b2StoreCfg()
				c.Endpoint = "http://rustfs.ate-system.svc:9000"
				return c
			}(), RootCAs: pool, Credentials: creds},
			"insecure skip": {Store: func() ObjectStoreConfig { c := b2StoreCfg(); c.TLS.InsecureSkipVerify = true; return c }(), RootCAs: pool, Credentials: creds},
			"endpoint path": {Store: func() ObjectStoreConfig { c := b2StoreCfg(); c.Endpoint = "https://s3.test/x"; return c }(), RootCAs: pool, Credentials: creds},
			"no roots":      {Store: b2StoreCfg(), Credentials: creds},
			"no creds":      {Store: b2StoreCfg(), RootCAs: pool},
		}
		for name, cfg := range bad {
			if _, err := NewS3ObjectStoreClient(cfg); err == nil {
				t.Errorf("%s: expected refusal", name)
			}
		}
	})
	t.Run("untrusted CA", func(t *testing.T) {
		s := newB2S3(t)
		_, other := b2Cert(t, "s3.test")
		addr := s.srv.Listener.Addr().String()
		c, err := NewS3ObjectStoreClient(S3ObjectStoreClientConfig{Store: b2StoreCfg(), RootCAs: other,
			Credentials: func(context.Context) (ObjectStoreCredentials, error) {
				return ObjectStoreCredentials{AccessKeyID: b2AccessKey, SecretAccessKey: b2SecretKey}, nil
			},
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, addr)
			}})
		if err != nil {
			t.Fatal(err)
		}
		err = c.HeadBucket(ctx)
		if !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatalf("want unavailable, got %v", err)
		}
		assertNoSecrets(t, err)
		if len(s.seen) != 0 {
			t.Fatal("request must not reach an untrusted server")
		}
	})
	t.Run("server name pin", func(t *testing.T) {
		s := newB2S3(t)
		addr := s.srv.Listener.Addr().String()
		c, _ := NewS3ObjectStoreClient(S3ObjectStoreClientConfig{Store: b2StoreCfg(), RootCAs: s.pool, ServerName: "other.test",
			Credentials: func(context.Context) (ObjectStoreCredentials, error) {
				return ObjectStoreCredentials{AccessKeyID: b2AccessKey, SecretAccessKey: b2SecretKey}, nil
			},
			DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, n, addr)
			}})
		if err := c.HeadBucket(ctx); !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatalf("want unavailable, got %v", err)
		}
	})
	t.Run("credential source error", func(t *testing.T) {
		s := newB2S3(t)
		s.client.creds = func(context.Context) (ObjectStoreCredentials, error) {
			return ObjectStoreCredentials{}, errors.New(b2SecretKey)
		}
		err := s.client.HeadBucket(ctx)
		if !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatalf("got %v", err)
		}
		assertNoSecrets(t, err)
	})
	t.Run("forbidden keeps only status", func(t *testing.T) {
		s := newB2S3(t)
		s.handler = func(w http.ResponseWriter, _ *http.Request) bool {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(b2ServerEcho))
			return true
		}
		err := s.client.HeadBucket(ctx)
		if !errors.Is(err, backend.ErrBackendUnavailable) || !strings.Contains(err.Error(), "403") {
			t.Fatalf("got %v", err)
		}
		assertNoSecrets(t, err)
	})
	t.Run("redirect not followed", func(t *testing.T) {
		s := newB2S3(t)
		var hits int
		s.handler = func(w http.ResponseWriter, r *http.Request) bool {
			hits++
			http.Redirect(w, r, "https://evil.test/steal", http.StatusTemporaryRedirect)
			return true
		}
		if err := s.client.HeadBucket(ctx); !errors.Is(err, backend.ErrBackendUnavailable) || hits != 1 {
			t.Fatalf("redirect: hits=%d err=%v", hits, err)
		}
	})
	t.Run("listing key outside prefix", func(t *testing.T) {
		s := newB2S3(t)
		s.extra = []string{"atespaces/kc-as/other/secret"}
		if _, err := s.client.ListObjects(ctx, b2SnapPrefix+"/"); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("listing traversal key", func(t *testing.T) {
		s := newB2S3(t)
		s.extra = []string{b2SnapPrefix + "/../../x"}
		if _, err := s.client.ListObjects(ctx, b2SnapPrefix+"/"); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("listing other bucket", func(t *testing.T) {
		s := newB2S3(t)
		s.handler = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Query().Get("list-type") == "2" {
				_, _ = w.Write([]byte("<ListBucketResult><Name>evil</Name><IsTruncated>false</IsTruncated></ListBucketResult>"))
				return true
			}
			return false
		}
		if _, err := s.client.ListObjects(ctx, b2SnapPrefix+"/"); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("truncated without token", func(t *testing.T) {
		s := newB2S3(t)
		s.handler = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Query().Get("list-type") == "2" {
				_, _ = w.Write([]byte("<ListBucketResult><Name>" + b2Bucket + "</Name><IsTruncated>true</IsTruncated></ListBucketResult>"))
				return true
			}
			return false
		}
		if _, err := s.client.ListObjects(ctx, b2SnapPrefix+"/"); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("out of scope requests", func(t *testing.T) {
		s := newB2S3(t)
		if _, err := s.client.ListObjects(ctx, "other/"); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("list: %v", err)
		}
		if _, err := s.client.GetObject(ctx, "other/x", 10); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("get: %v", err)
		}
		if len(s.seen) != 0 {
			t.Fatal("out-of-scope requests must not be sent")
		}
	})
	t.Run("oversize object", func(t *testing.T) {
		s := newB2S3(t)
		s.objects[b2SnapPrefix+"/pages.img"] = []byte(strings.Repeat("a", 100))
		if _, err := s.client.GetObject(ctx, b2SnapPrefix+"/pages.img", 10); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("credentials redacted in fmt", func(t *testing.T) {
		c := ObjectStoreCredentials{AccessKeyID: b2AccessKey, SecretAccessKey: b2SecretKey}
		for _, s := range []string{fmt.Sprint(c), fmt.Sprintf("%v %+v %#v %s", c, c, c, c)} {
			if strings.Contains(s, b2SecretKey) || strings.Contains(s, b2AccessKey) {
				t.Fatalf("credentials leak via fmt: %s", s)
			}
		}
	})
	t.Run("secret ref credential source", func(t *testing.T) {
		kube := kubefake.NewSimpleClientset(&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "ate-system", Name: "rustfs"},
			Data: map[string][]byte{"ak": []byte(b2AccessKey), "sk": []byte(b2SecretKey)}})
		got, err := SecretRefCredentialSource(kube, "ate-system", "rustfs", "ak", "sk")(ctx)
		if err != nil || got.SecretAccessKey != b2SecretKey {
			t.Fatalf("got %v", err)
		}
		for name, src := range map[string]ObjectStoreCredentialSource{
			"missing secret": SecretRefCredentialSource(kube, "ate-system", "nope", "ak", "sk"),
			"missing key":    SecretRefCredentialSource(kube, "ate-system", "rustfs", "ak", "zz"),
			"empty ref":      SecretRefCredentialSource(kube, "", "rustfs", "ak", "sk"),
		} {
			_, err := src(ctx)
			if !errors.Is(err, backend.ErrBackendUnavailable) {
				t.Errorf("%s: %v", name, err)
			}
			assertNoSecrets(t, err)
		}
	})
}

func TestRevB2_SigV4Canonicalization(t *testing.T) {
	if got := uriEncode("a b/c~d*", false); got != "a%20b/c~d%2A" {
		t.Fatalf("uriEncode = %q", got)
	}
	if got := canonicalQuery(map[string][]string{"prefix": {"a/b"}, "list-type": {"2"}}); got != "list-type=2&prefix=a%2Fb" {
		t.Fatalf("canonicalQuery = %q", got)
	}
	// AWS SigV4 documented signing-key derivation (secret wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY,
	// 20120215, us-east-1, iam).
	k := hmacSHA256([]byte("AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"), "20120215")
	k = hmacSHA256(k, "us-east-1")
	k = hmacSHA256(k, "iam")
	k = hmacSHA256(k, "aws4_request")
	if fmt.Sprintf("%x", k) != "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d" {
		t.Fatalf("signing key = %x", k)
	}
}

// --- live probe ---

func b2Deployment(args ...string) *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: "ate-system", Name: "ate-api-server"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "ate-api-server", Args: args}}}}}}
}

func b2CSI(name string, tlsOn, podID bool) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ate.dev/v1", "kind": "CSIDriverConfig", "metadata": map[string]any{"name": name},
		"spec": map[string]any{"driverName": "hostpath.csi.k8s.io", "controllerEndpoint": "dns:///csi:9000",
			"tls": map[string]any{"enabled": tlsOn, "usePodIdentity": podID, "serverName": "csi"}},
	}}
}

func b2Dyn(objs ...runtime.Object) *dynfake.FakeDynamicClient {
	return dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{CSIDriverConfigGVR: "CSIDriverConfigList"}, objs...)
}

type b2ObjProbe struct{ err error }

func (p b2ObjProbe) HeadBucket(context.Context) error { return p.err }

func TestRevB2_LiveCapabilityProbe(t *testing.T) {
	ctx := context.Background()
	sc := &storagev1.StorageClass{ObjectMeta: metav1.ObjectMeta{Name: "csi-hostpath"}, Provisioner: "hostpath.csi.k8s.io"}
	ok := func(context.Context, string) error { return nil }

	t.Run("constructor requires clients", func(t *testing.T) {
		if _, err := NewLiveCapabilityProbe(LiveCapabilityProbeConfig{}); !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatal(err)
		}
		if _, err := NewLiveCapabilityProbe(LiveCapabilityProbeConfig{Kube: kubefake.NewSimpleClientset(), Dynamic: b2Dyn()}); !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatal(err)
		}
	})
	run := func(t *testing.T, kube *kubefake.Clientset, dyn *dynfake.FakeDynamicClient, obj error, ns NodeSocketVerifier) (ClusterStorageCapabilities, error) {
		t.Helper()
		p, err := NewLiveCapabilityProbe(LiveCapabilityProbeConfig{Kube: kube, Dynamic: dyn, ObjectStore: b2ObjProbe{obj}, NodeSocket: ns})
		if err != nil {
			t.Fatal(err)
		}
		return p.ProbeStorageCapabilities(ctx)
	}
	t.Run("kind-substrate shape: preview off", func(t *testing.T) {
		caps, err := run(t, kubefake.NewSimpleClientset(b2Deployment("--preview="), sc), b2Dyn(b2CSI("c", true, true)), nil, ok)
		if err != nil || caps.PreviewGateEnabled || caps.ExternalStorageReady() || !caps.ObjectStoreAvailable {
			t.Fatalf("caps=%+v err=%v", caps, err)
		}
	})
	t.Run("all prerequisites", func(t *testing.T) {
		caps, err := run(t, kubefake.NewSimpleClientset(b2Deployment("--preview=Foo,ExternalVolumes"), sc), b2Dyn(b2CSI("c", true, true)), nil, ok)
		if err != nil || !caps.ExternalStorageReady() || caps.StorageClassName != "csi-hostpath" || caps.CSIDriverConfigName != "c" {
			t.Fatalf("caps=%+v err=%v", caps, err)
		}
	})
	t.Run("separate preview arg", func(t *testing.T) {
		caps, _ := run(t, kubefake.NewSimpleClientset(b2Deployment("--preview", "ExternalVolumes"), sc), b2Dyn(b2CSI("c", true, true)), nil, ok)
		if !caps.ExternalStorageReady() {
			t.Fatalf("caps=%+v", caps)
		}
	})
	gaps := map[string]struct {
		kube *kubefake.Clientset
		dyn  *dynfake.FakeDynamicClient
		ns   NodeSocketVerifier
	}{
		"no node socket verifier": {kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumes"), sc), b2Dyn(b2CSI("c", true, true)), nil},
		"node socket unreachable": {kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumes"), sc), b2Dyn(b2CSI("c", true, true)),
			func(context.Context, string) error { return errors.New("x") }},
		"no tls pod identity":    {kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumes"), sc), b2Dyn(b2CSI("c", false, false)), ok},
		"no CSIDriverConfig":     {kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumes"), sc), b2Dyn(), ok},
		"ambiguous CSI configs":  {kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumes"), sc), b2Dyn(b2CSI("a", true, true), b2CSI("b", true, true)), ok},
		"no matching StorageCl.": {kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumes")), b2Dyn(b2CSI("c", true, true)), ok},
		"preview substring only": {kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumesX"), sc), b2Dyn(b2CSI("c", true, true)), ok},
	}
	for name, g := range gaps {
		t.Run("gap "+name, func(t *testing.T) {
			caps, err := run(t, g.kube, g.dyn, nil, g.ns)
			if err != nil || caps.ExternalStorageReady() || caps.ExternalVolumesAvailable {
				t.Fatalf("caps=%+v err=%v", caps, err)
			}
		})
	}
	t.Run("object store down", func(t *testing.T) {
		caps, err := run(t, kubefake.NewSimpleClientset(b2Deployment("--preview="), sc), b2Dyn(), errors.New("down"), ok)
		if err != nil || caps.ObjectStoreAvailable {
			t.Fatalf("caps=%+v err=%v", caps, err)
		}
	})
	t.Run("ate-api-server unreadable is an error", func(t *testing.T) {
		if _, err := run(t, kubefake.NewSimpleClientset(sc), b2Dyn(), nil, ok); !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatal(err)
		}
	})
	t.Run("CSIDriverConfig list error is an error", func(t *testing.T) {
		dyn := b2Dyn()
		dyn.PrependReactor("list", "csidriverconfigs", func(k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, errors.New("forbidden")
		})
		if _, err := run(t, kubefake.NewSimpleClientset(b2Deployment("--preview=ExternalVolumes"), sc), dyn, nil, ok); !errors.Is(err, backend.ErrBackendUnavailable) {
			t.Fatal(err)
		}
	})
	t.Run("backend fails closed without object store", func(t *testing.T) {
		p, _ := NewLiveCapabilityProbe(LiveCapabilityProbeConfig{Kube: kubefake.NewSimpleClientset(b2Deployment("--preview="), sc),
			Dynamic: b2Dyn(), ObjectStore: b2ObjProbe{errors.New("down")}})
		b, err := New(Config{Client: NewFakeStorageClient(), CapabilityProbe: p, ObjectStore: hardenedObjectStoreConfig(),
			PreferredSnapshotFidelity: substrate.SnapshotFidelityMemory})
		if err != nil {
			t.Fatal(err)
		}
		caps, err := b.Capabilities(ctx)
		if err != nil || caps.SupportsPersistence || caps.SupportsSnapshots {
			t.Fatalf("caps=%+v err=%v", caps, err)
		}
		_, desired := conformance.CanonicalPortableIntent(t, "b2-probe", intent.TargetKubernetes)
		if _, err := b.EnsureStorage(ctx, desired, backend.ApplyOptions{}); err == nil {
			t.Fatal("EnsureStorage must fail closed without an object store")
		}
	})
}

// --- F7 / ADR-016.1 ---

func TestRevF7_EnvRefusedRegardlessOfFidelity(t *testing.T) {
	ctx := context.Background()
	fids := []substrate.SnapshotFidelity{"", substrate.SnapshotFidelityUnspecified, substrate.SnapshotFidelityVolumes,
		substrate.SnapshotFidelityRootFS, substrate.SnapshotFidelityMemory}
	goldens := map[string]*bool{"nil": nil, "true": boolPtr(true), "false": boolPtr(false)}
	for _, f := range fids {
		for gn, g := range goldens {
			t.Run(string(f)+"/golden="+gn, func(t *testing.T) {
				b, _ := newTestBackend(t, healthyExternalProbe(), func(c *Config) {
					c.PreferredSnapshotFidelity = f
					c.GoldenSnapshots = g
				})
				d := envCredentialIntent(t, "f7-env")
				if _, err := b.EnsureStorage(ctx, d, backend.ApplyOptions{}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
					t.Fatalf("EnsureStorage env = %v", err)
				}
				if _, err := b.EnsureStorage(ctx, d, backend.ApplyOptions{DryRun: true}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
					t.Fatalf("dry-run env = %v", err)
				}
			})
		}
	}
	t.Run("hand-built NONE policy still refuses env", func(t *testing.T) {
		d := envCredentialIntent(t, "f7-none")
		if err := ValidateEnvCredentialSnapshotPolicy(d, SnapshotPolicy{PreferredFidelity: substrate.SnapshotFidelityNone}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("IncompatibleWithMemorySnapshot refused", func(t *testing.T) {
		_, d := conformance.CanonicalPortableIntent(t, "f7-incompat", intent.TargetKubernetes)
		d.Credentials = append(d.Credentials, intent.CredentialIntent{Name: "x", IncompatibleWithMemorySnapshot: true})
		if err := ValidateEnvCredentialSnapshotPolicy(d, SnapshotPolicy{PreferredFidelity: substrate.SnapshotFidelityVolumes}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("mediated credentials still accepted", func(t *testing.T) {
		b, _ := newTestBackend(t, healthyExternalProbe(), nil)
		_, d := conformance.CanonicalPortableIntent(t, "f7-ok", intent.TargetKubernetes)
		if _, err := b.EnsureStorage(ctx, d, backend.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRevF7_NoneNeverReachesWire(t *testing.T) {
	for _, g := range []*bool{nil, boolPtr(true), boolPtr(false)} {
		if _, err := resolveSnapshotPolicy(Config{PreferredSnapshotFidelity: substrate.SnapshotFidelityNone, GoldenSnapshots: g}); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("NONE config accepted: %v", err)
		}
	}
	for _, f := range []substrate.SnapshotFidelity{substrate.SnapshotFidelityNone, "", substrate.SnapshotFidelityUnspecified, "SNAPSHOT_FIDELITY_BOGUS"} {
		if _, err := KubernetesWireSnapshotFidelity(f); !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("wire %q accepted: %v", f, err)
		}
	}
	for _, f := range []substrate.SnapshotFidelity{substrate.SnapshotFidelityVolumes, substrate.SnapshotFidelityRootFS, substrate.SnapshotFidelityMemory} {
		if got, err := KubernetesWireSnapshotFidelity(f); err != nil || got != f {
			t.Fatalf("wire %q = %q %v", f, got, err)
		}
	}
	// Empty + golden=false resolves to MEMORY, not NONE (ADR-016.1).
	pol, err := resolveSnapshotPolicy(Config{GoldenSnapshots: boolPtr(false)})
	if err != nil || pol.PreferredFidelity != substrate.SnapshotFidelityMemory || pol.GoldenSnapshot {
		t.Fatalf("pol=%+v err=%v", pol, err)
	}
	// The live client refuses a hand-built NONE spec before any RPC.
	h := newB2Harness(t)
	c := h.client(t, nil)
	b, _ := newTestBackend(t, healthyExternalProbe(), nil)
	_, d := conformance.CanonicalPortableIntent(t, "f7-wire", intent.TargetKubernetes)
	spec, err := b.CompiledSpec(context.Background(), d, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec.SnapshotPolicy = SnapshotPolicy{PreferredFidelity: substrate.SnapshotFidelityNone, ActivationOnly: true, ZeroSecretsRequired: true}
	if _, err := c.EnsureStorage(context.Background(), spec); err == nil {
		t.Fatal("NONE spec must be refused by the live client")
	}
}

func TestRevF7_CompiledSpecRejectsNone(t *testing.T) {
	b, _ := newTestBackend(t, healthyExternalProbe(), nil)
	_, d := conformance.CanonicalPortableIntent(t, "f7-spec", intent.TargetKubernetes)
	spec, err := b.CompiledSpec(context.Background(), d, backend.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	spec.SnapshotPolicy = SnapshotPolicy{PreferredFidelity: substrate.SnapshotFidelityNone, ActivationOnly: true, ZeroSecretsRequired: true}
	if err := ValidateCompiledStorageSpec(spec, d); !errors.Is(err, backend.ErrCapabilityUnsupported) {
		t.Fatalf("got %v", err)
	}
}
