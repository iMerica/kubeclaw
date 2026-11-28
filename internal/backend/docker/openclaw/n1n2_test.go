package openclaw

import (
	"context"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

const (
	testModelEnvName  = coreopenclaw.DefaultModelGatewayTokenEnvVar
	testModelEnvValue = "kc-ph-mgw01234"
)

func testModelEnvFunc(backend.WorkloadRef) (map[string]string, error) {
	return map[string]string{testModelEnvName: testModelEnvValue}, nil
}

// N1: a required Model Gateway with no mediated placeholder for its key fails closed.
func TestN1ModelGatewayTokenFailsClosed(t *testing.T) {
	l := New(Config{ModelGatewayEndpoint: testModelGW, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: t.TempDir(), Runner: newHealthyFakeRunner()})
	t.Cleanup(l.Close)
	// Render time: no mediated credential declares the key.
	in := testLocalIntent("n1")
	in.Credentials = nil
	if _, err := l.Launch(context.Background(), in, backend.ApplyOptions{DryRun: true}); err == nil || !strings.Contains(err.Error(), testModelEnvName) {
		t.Fatalf("render: want fail-closed on missing %s, got %v", testModelEnvName, err)
	}
	// Launch time: declared, but no placeholder reaches the launcher.
	if _, err := l.Launch(context.Background(), testLocalIntent("n1"), backend.ApplyOptions{}); err == nil || !strings.Contains(err.Error(), testModelEnvName) {
		t.Fatalf("launch: want fail-closed on missing %s placeholder, got %v", testModelEnvName, err)
	}
}

// N2: Status probes health with the same host-only env file Launch uses.
func TestN2StatusProbeUsesEnvFile(t *testing.T) {
	var reqs []HealthProbeRequest
	p := &recordingProber{fn: func(r HealthProbeRequest) { reqs = append(reqs, r) }}
	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc,
		BaseDir: t.TempDir(), Runner: newHealthyFakeRunner(), Prober: p})
	t.Cleanup(l.Close)
	in := testLocalIntent("n2")
	if _, err := l.Launch(context.Background(), in, backend.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	reqs = nil
	if _, err := l.Status(context.Background(), backend.WorkloadRefFromIntent(in)); err != nil {
		t.Fatal(err)
	}
	if len(reqs) != 1 || !strings.HasSuffix(reqs[0].EnvFile, GatewayEnvFileName) {
		t.Fatalf("Status probe EnvFile not set: %+v", reqs)
	}
}

type recordingProber struct{ fn func(HealthProbeRequest) }

func (p *recordingProber) Probe(_ context.Context, r HealthProbeRequest) (HealthProbeResult, error) {
	p.fn(r)
	return HealthProbeResult{Healthy: true}, nil
}
