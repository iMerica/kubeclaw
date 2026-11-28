package network

import (
	"context"
	"crypto/x509"
	"os"
	"strings"
	"testing"
	"time"

	ateapi "github.com/iMerica/kubeclaw/internal/backend/kubernetes/internal/ateapiv1"
)

// TestRev6_LiveKindAteapiReadOnly exercises the live ate-api-server with
// read-only RPCs (ListAtespaces, ListActors, GetActorEgressPolicy). It never
// creates, updates or deletes anything.
//
//	KUBECLAW_LIVE_KIND=1
//	KUBECLAW_ATEAPI_ADDR=127.0.0.1:18443          (kubectl port-forward -n ate-system deploy/ate-api-server 18443:443)
//	KUBECLAW_ATEAPI_CA_FILE=<servicedns trust bundle PEM>
//	KUBECLAW_ATEAPI_TOKEN_FILE=<ServiceAccount token, audience api.ate-system.svc>
func TestRev6_LiveKindAteapiReadOnly(t *testing.T) {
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
	c, err := NewGRPCEgressPolicyClient(GRPCEgressPolicyClientConfig{
		Target:     "passthrough:///" + addr,
		ServerName: "api.ate-system.svc",
		RootCAs:    pool,
		Token: func(context.Context) (string, error) {
			b, err := os.ReadFile(tokFile)
			return strings.TrimSpace(string(b)), err
		},
		ResolveActor: func(_, name string) (string, error) { return name, nil },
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
	total := 0
	for _, as := range resp.GetAtespaces() {
		name := as.GetMetadata().GetName()
		pols, err := c.ListEgressPolicies(ctx, name)
		if err != nil {
			t.Fatalf("ListEgressPolicies(%s): %v", name, err)
		}
		for _, p := range pols {
			got, err := c.GetEgressPolicy(ctx, name, p.Name)
			if err != nil {
				t.Fatalf("GetEgressPolicy(%s/%s): %v", name, p.Name, err)
			}
			t.Logf("atespace=%s actor=%s revision=%d rules=%d", name, p.Name, got.Revision, len(got.Policy.Rules))
			total++
		}
	}
	t.Logf("atespaces=%d egressPolicies=%d", len(resp.GetAtespaces()), total)
	if _, err := c.GetEgressPolicy(ctx, "kubeclaw-nonexistent", "kubeclaw-nonexistent"); err == nil {
		t.Fatal("Get of a nonexistent actor policy must error")
	}
}
