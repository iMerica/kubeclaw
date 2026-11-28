package storage

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type liveNoObjectStore struct{}

func (liveNoObjectStore) HeadBucket(context.Context) error {
	return errors.New("no https object store configured")
}

// TestRevB2_LiveKindReadOnly probes kind-substrate read-only: the
// ate-api-server Deployment args, CSIDriverConfigs and StorageClasses. With
// KUBECLAW_ATEAPI_* set it also calls GetActor and PurgeSnapshots (which only
// reads) for a nonexistent actor. Nothing is created, updated or deleted.
//
//	KUBECLAW_LIVE_KIND=1 [KUBECONFIG=...]
//	KUBECLAW_ATEAPI_ADDR, KUBECLAW_ATEAPI_CA_FILE, KUBECLAW_ATEAPI_TOKEN_FILE (optional)
func TestRevB2_LiveKindReadOnly(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_KIND") != "1" {
		t.Skip("set KUBECLAW_LIVE_KIND=1 to run against kind-substrate")
	}
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rc, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: "kind-substrate"}).ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	kube := kubernetes.NewForConfigOrDie(rc)
	dyn := dynamic.NewForConfigOrDie(rc)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	p, err := NewLiveCapabilityProbe(LiveCapabilityProbeConfig{Kube: kube, Dynamic: dyn, ObjectStore: liveNoObjectStore{}})
	if err != nil {
		t.Fatal(err)
	}
	caps, err := p.ProbeStorageCapabilities(ctx)
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	t.Logf("caps: preview=%v csiReady=%v podIdentity=%v nodeSocket=%v externalReady=%v objectStore=%v details=%q",
		caps.PreviewGateEnabled, caps.CSIDriverConfigReady, caps.UsePodIdentity, caps.NodeSocketReady,
		caps.ExternalStorageReady(), caps.ObjectStoreAvailable, caps.Details)
	if caps.ExternalStorageReady() || caps.ObjectStoreAvailable {
		t.Fatal("kind-substrate has no node socket verifier and no https object store; probe must not report them ready")
	}

	addr, caFile, tokFile := os.Getenv("KUBECLAW_ATEAPI_ADDR"), os.Getenv("KUBECLAW_ATEAPI_CA_FILE"), os.Getenv("KUBECLAW_ATEAPI_TOKEN_FILE")
	if addr == "" || caFile == "" || tokFile == "" {
		t.Log("KUBECLAW_ATEAPI_* unset; skipping ateapi read")
		return
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("no CA certificates parsed")
	}
	store := b2StoreCfg()
	objs, err := NewS3ObjectStoreClient(S3ObjectStoreClientConfig{Store: store, RootCAs: pool,
		Credentials: func(context.Context) (ObjectStoreCredentials, error) {
			return ObjectStoreCredentials{}, errors.New("unused")
		}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewGRPCStorageClient(GRPCStorageClientConfig{
		Target: "passthrough:///" + addr, ServerName: "api.ate-system.svc", RootCAs: pool,
		Token: func(context.Context) (string, error) {
			b, err := os.ReadFile(tokFile)
			return strings.TrimSpace(string(b)), err
		},
		ResolveActor: func(backend.WorkloadRef) (string, string, error) {
			return "kubeclaw-nonexistent", "kubeclaw-nonexistent", nil
		},
		ObjectStore: objs,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ref := backend.WorkloadRef{Namespace: "kc-live", Name: "none", Generation: 1, Target: intent.TargetKubernetes}
	if _, err := c.GetSnapshotBundle(ctx, ref); !errors.Is(err, backend.ErrNotFound) {
		t.Fatalf("GetSnapshotBundle nonexistent actor: want NotFound, got %v", err)
	}
	if n, err := c.PurgeSnapshots(ctx, ref); err != nil || n != 0 {
		t.Fatalf("PurgeSnapshots nonexistent actor: %d %v", n, err)
	}
	bad, _ := NewGRPCStorageClient(GRPCStorageClientConfig{
		Target: "passthrough:///" + addr, ServerName: "api.ate-system.svc", RootCAs: pool,
		Token:        func(context.Context) (string, error) { return "bogus", nil },
		ResolveActor: func(backend.WorkloadRef) (string, string, error) { return "a", "b", nil }, ObjectStore: objs,
	})
	defer func() { _ = bad.Close() }()
	if _, err := bad.GetSnapshotBundle(ctx, ref); !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("bogus token: want unavailable, got %v", err)
	}
}
