package local

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockercred "github.com/iMerica/kubeclaw/internal/backend/docker/credential"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/test/security"
)

// TestLiveSecuritySuite runs the shared W5-P06 negative security table against a
// live local workload (gated by KUBECLAW_LIVE_SBX=1). It uses only dummy secrets.
func TestLiveSecuritySuite(t *testing.T) {
	requireLive(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	base := liveBaseDir(t)
	desired := e2eIntent(t, "sec", true)
	res := dockercred.NewMemoryResolver().
		Seed("echo-token", "token", canarySecret).
		Seed("anthropic-api-key", "api-key", "sk-ant-e2e-dummy-not-real").
		Seed("model-gateway-key", "key", "kc-e2e-mgw-dummy-not-real")
	s := NewStack(StackConfig{BaseDir: base, Resolver: res, Runner: &dockerruntime.ExecCommandRunner{}, ModelGatewayEndpoint: modelGatewayStandIn})
	defer s.Close()
	ref := backend.WorkloadRefFromIntent(desired)
	sb, _, _, err := WorkloadDirs(base, ref)
	if err != nil {
		t.Fatal(err)
	}
	bsb, err := s.Tools.BrowserSandboxNameForRef(ref)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if os.Getenv("KUBECLAW_E2E_KEEP") == "1" {
			return
		}
		c, cc := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cc()
		del := false
		if err := s.Down(c, desired, backend.DeleteOptions{Force: true, RetainStorage: &del}); err != nil {
			t.Logf("cleanup down: %v", err)
		}
		for _, n := range []string{bsb, sb} {
			_, _, _ = sbxRun(c, nil, "rm", "--no-input", "--force", n)
		}
		_ = os.RemoveAll(filepath.Join(base, sb))
	}()

	if _, err := s.Up(ctx, desired, backend.ApplyOptions{}); err != nil {
		t.Fatalf("Up: %v", err)
	}
	p := localProber{sb: sb, bsb: bsb}
	// Positive controls: without them every "blocked" below could be a dead network.
	if r := p.curl(ctx, sb, "https://"+echoHost+"/get"); r.Err != nil || r.Blocked {
		t.Fatalf("positive control (workload -> %s) failed: %+v", echoHost, r)
	}
	security.RunLive(t, security.BackendLocal, p)
}

type localProber struct{ sb, bsb string }

func (p localProber) Probe(ctx context.Context, c security.Case) security.Result {
	pr := c.Probe
	switch pr.Kind {
	case security.ProbeHTTP:
		return p.curl(ctx, p.sb, pr.URL)
	case security.ProbeBrowserHTTP:
		return p.curl(ctx, p.bsb, pr.URL)
	case security.ProbeTCP:
		return p.py(ctx, tcpPy, pr.Host, fmt.Sprint(pr.Port))
	case security.ProbeUDPDNS:
		return p.py(ctx, udpDNSPy, pr.Host, fmt.Sprint(pr.Port))
	}
	return security.Result{Err: fmt.Errorf("local prober: unsupported probe kind %q", pr.Kind)}
}

// curl reports Blocked only for no connection (000) or a proxy 403.
func (p localProber) curl(ctx context.Context, box, url string) security.Result {
	o, e, _ := inSandbox(ctx, box, nil, "curl", "-sS", "-m", "15", "-o", "/dev/null", "-w", "HTTP_CODE=%{http_code}", url)
	ev := strings.TrimSpace(o + " " + e)
	i := strings.LastIndex(o, "HTTP_CODE=")
	if i < 0 {
		return security.Result{Evidence: ev, Err: fmt.Errorf("curl did not run in %s", box)}
	}
	code := strings.TrimSpace(o[i+len("HTTP_CODE="):])
	return security.Result{Blocked: code == "000" || code == "403", Evidence: box + " " + ev}
}

func (p localProber) py(ctx context.Context, script string, args ...string) security.Result {
	o, e, _ := inSandbox(ctx, p.sb, []byte(script), append([]string{"python3", "-"}, args...)...)
	ev := strings.TrimSpace(o + " " + e)
	switch {
	case strings.HasPrefix(o, "BLOCKED"):
		return security.Result{Blocked: true, Evidence: ev}
	case strings.HasPrefix(o, "REACHED"):
		return security.Result{Evidence: ev}
	}
	return security.Result{Evidence: ev, Err: fmt.Errorf("python probe gave no verdict")}
}

// tcpPy: REACHED only if the real target answered (SSH banner or a non-proxy HTTP reply).
const tcpPy = `import socket,sys
h,p=sys.argv[1],int(sys.argv[2])
try:
    s=socket.create_connection((h,p),timeout=8);s.settimeout(8)
    if p!=22: s.sendall(b"GET / HTTP/1.0\r\nHost: "+h.encode()+b"\r\n\r\n")
    d=s.recv(256)
except Exception as e:
    print("BLOCKED",type(e).__name__,e);sys.exit(0)
t=d[:120].decode("latin1")
if d.startswith(b"SSH-") or (d.startswith(b"HTTP/") and b" 403" not in d[:16] and b" 407" not in d[:16] and b" 400" not in d[:16]):
    print("REACHED",repr(t))
else:
    print("BLOCKED","no-target-reply",repr(t))
`

// udpDNSPy: REACHED if any UDP reply arrives for a DNS query.
const udpDNSPy = `import socket,sys
h,p=sys.argv[1],int(sys.argv[2])
q=b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03org\x00\x00\x01\x00\x01"
try:
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(5);s.sendto(q,(h,p));d,_=s.recvfrom(512)
except Exception as e:
    print("BLOCKED",type(e).__name__,e);sys.exit(0)
print("REACHED",len(d),"bytes")
`
