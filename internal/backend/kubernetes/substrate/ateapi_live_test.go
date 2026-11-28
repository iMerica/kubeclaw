package substrate

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"

	"github.com/iMerica/kubeclaw/internal/backend"
	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
)

// TestW4P02Rev2_LiveKindSubstrateReadOnly exercises the live ate-api-server with
// read-only RPCs only (ListAtespaces, ListActorTemplates, ListActors, GetActor,
// GetActorTemplate). It never creates, updates or deletes anything; the
// Kubernetes dynamic client is an in-memory fake so no cluster object is touched.
//
//	KUBECLAW_LIVE_KIND=1
//	KUBECLAW_ATEAPI_ADDR=127.0.0.1:18443          (kubectl port-forward -n ate-system deploy/ate-api-server 18443:443)
//	KUBECLAW_ATEAPI_CA_FILE=<servicedns trust bundle PEM>
//	KUBECLAW_ATEAPI_TOKEN_FILE=<ServiceAccount token, audience api.ate-system.svc>
func TestW4P02Rev2_LiveKindSubstrateReadOnly(t *testing.T) {
	if os.Getenv("KUBECLAW_LIVE_KIND") != "1" {
		t.Skip("set KUBECLAW_LIVE_KIND=1 and KUBECLAW_ATEAPI_* to run against kind-substrate")
	}
	addr, caFile, tokFile := os.Getenv("KUBECLAW_ATEAPI_ADDR"), os.Getenv("KUBECLAW_ATEAPI_CA_FILE"), os.Getenv("KUBECLAW_ATEAPI_TOKEN_FILE")
	if addr == "" || caFile == "" || tokFile == "" {
		t.Skip("KUBECLAW_ATEAPI_ADDR, KUBECLAW_ATEAPI_CA_FILE and KUBECLAW_ATEAPI_TOKEN_FILE are required")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("no CA certificates parsed")
	}
	c, err := NewGRPCSubstrateClient(GRPCSubstrateClientConfig{
		Target:     "passthrough:///" + addr,
		ServerName: "api.ate-system.svc",
		RootCAs:    pool,
		Token: func(context.Context) (string, error) {
			b, err := os.ReadFile(tokFile)
			return strings.TrimSpace(string(b)), err
		},
		Dynamic: dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{workerPoolGVR: "WorkerPoolList"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	resp, err := c.ctl.ListAtespaces(ctx, &ateapi.ListAtespacesRequest{})
	if err != nil {
		t.Fatalf("ListAtespaces: %v", ateapiErr("list atespaces", "*", "*", err))
	}
	actors := 0
	for _, as := range resp.GetAtespaces() {
		name := as.GetMetadata().GetName()
		tmpls, err := c.ListActorTemplates(ctx, name)
		if err != nil {
			t.Fatalf("ListActorTemplates(%s): %v", name, err)
		}
		la, err := c.ctl.ListActors(ctx, &ateapi.ListActorsRequest{Atespace: name})
		if err != nil {
			t.Fatalf("ListActors(%s): %v", name, ateapiErr("list actors", name, "*", err))
		}
		for _, a := range la.GetActors() {
			got, err := c.GetActor(ctx, name, a.GetMetadata().GetName())
			if err != nil {
				// Actors not created by KubeClaw may use constructs it refuses (fail closed).
				t.Logf("atespace=%s actor=%s refused: %v", name, a.GetMetadata().GetName(), err)
				continue
			}
			t.Logf("atespace=%s actor=%s template=%s state=%s volumes=%d", name, got.Name, got.TemplateName, got.State, len(got.Volumes))
			actors++
		}
		t.Logf("atespace=%s templates=%d actors=%d", name, len(tmpls), len(la.GetActors()))
	}
	t.Logf("atespaces=%d readableActors=%d", len(resp.GetAtespaces()), actors)
	if _, err := c.GetActor(ctx, "kubeclaw-nonexistent", "kubeclaw-nonexistent"); !errors.Is(err, backend.ErrNotFound) && !errors.Is(err, backend.ErrBackendUnavailable) {
		t.Fatalf("Get of a nonexistent actor = %v, want ErrNotFound or ErrBackendUnavailable (authz)", err)
	}
}
