package production

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/test/security"
)

// TestLiveSecuritySuite runs the shared W5-P06 negative security table from
// inside a gVisor probe Actor whose KubeClaw-compiled EgressPolicy is already
// applied (gated by KUBECLAW_LIVE_KIND=1). It attaches to an existing Actor
// (for example one left by TestLiveKindProductionGate) named by:
//
//	KUBECLAW_SECURITY_ATESPACE, KUBECLAW_SECURITY_ACTOR  (required when live)
//	KUBECLAW_SECURITY_ALLOWED_URL                         (positive control, default https://example.com/)
//
// Missing attach variables fail the test: a requested live run never passes empty.
func TestLiveSecuritySuite(t *testing.T) {
	requireLive(t)
	ateBin := kubectlAteBin(t)
	atespace, actor := os.Getenv("KUBECLAW_SECURITY_ATESPACE"), os.Getenv("KUBECLAW_SECURITY_ACTOR")
	if atespace == "" || actor == "" {
		t.Fatal("KUBECLAW_SECURITY_ATESPACE and KUBECLAW_SECURITY_ACTOR must name a probe Actor with the KubeClaw EgressPolicy applied")
	}
	allowed := os.Getenv("KUBECLAW_SECURITY_ALLOWED_URL")
	if allowed == "" {
		allowed = "https://example.com/"
	}
	port := freePort(t)
	stop := background(t, port, ateBin, "--context", kubeContext(), "proxy", "actor", actor, "-a", atespace, fmt.Sprintf("%d:8080", port))
	defer stop()
	p := actorProber{base: fmt.Sprintf("http://127.0.0.1:%d", port)}

	ctx := context.Background()
	if r := p.Probe(ctx, security.Case{Probe: &security.Probe{Kind: security.ProbeHTTP, URL: allowed}}); r.Err != nil || r.Blocked {
		t.Fatalf("positive control %s failed: %+v", allowed, r)
	}
	security.RunLive(t, security.BackendProduction, p)
}

// actorProber drives the probe server inside the Actor (see probeJS).
type actorProber struct{ base string }

func (p actorProber) Probe(ctx context.Context, c security.Case) security.Result {
	pr := c.Probe
	var req map[string]any
	switch pr.Kind {
	case security.ProbeHTTP:
		req = map[string]any{"action": "http", "url": pr.URL}
	case security.ProbeTCP:
		req = map[string]any{"action": "raw_tcp", "host": pr.Host, "port": pr.Port, "payload": "GET / HTTP/1.0\r\n\r\n"}
	default:
		return security.Result{Err: fmt.Errorf("production prober: unsupported probe kind %q", pr.Kind)}
	}
	m, raw, err := p.post(ctx, req)
	if err != nil {
		return security.Result{Evidence: raw, Err: err}
	}
	if e, ok := m["error"]; ok {
		code, _ := m["code"].(string)
		host, port := probeTarget(pr)
		if blockedConnCode(ctx, code, host, port) {
			return security.Result{Blocked: true, Evidence: raw}
		}
		return security.Result{Evidence: raw, Err: fmt.Errorf("probe server: %v (code %q): not a backend deny signal", e, code)}
	}
	if pr.Kind == security.ProbeTCP {
		return security.Result{Blocked: !reachedTarget(m), Evidence: raw}
	}
	return security.Result{Blocked: egressDenied(m), Evidence: raw}
}

// blockedConnCode accepts only signals attributable to the Substrate
// backend, failing closed otherwise (W5-P07 review):
//   - ENOTFOUND/EAI_AGAIN for a DNS name: the atenet resolver answers only
//     allowed names. Never accepted for an IP literal.
//   - EHOSTUNREACH/ENETUNREACH: no route out of the worker.
//   - ECONNRESET/ETIMEDOUT for an IP literal, only when a control dial from
//     the test host reaches the same ip:port (so the target accepts and the
//     reset/drop came from the backend).
//
// ECONNREFUSED (target host answered) and everything else are errors.
func blockedConnCode(ctx context.Context, code, host string, port int) bool {
	ip := net.ParseIP(host) != nil
	switch code {
	case "ENOTFOUND", "EAI_AGAIN":
		return host != "" && !ip
	case "EHOSTUNREACH", "ENETUNREACH":
		return true
	case "ECONNRESET", "ETIMEDOUT":
		return ip && port > 0 && hostReaches(ctx, host, port)
	}
	return false
}

var hostReaches = func(ctx context.Context, host string, port int) bool {
	d := net.Dialer{Timeout: 10 * time.Second}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// probeTarget returns the host and port a probe connects to.
func probeTarget(pr *security.Probe) (string, int) {
	if pr.Kind == security.ProbeTCP {
		return pr.Host, int(pr.Port)
	}
	u, err := url.Parse(pr.URL)
	if err != nil {
		return "", 0
	}
	port, _ := strconv.Atoi(u.Port())
	if port == 0 {
		port = map[string]int{"http": 80, "https": 443}[u.Scheme]
	}
	return u.Hostname(), port
}

// egressDenied reports an HTTP response produced by the atenet-egress deny,
// not by the target. Any other status (incl. 401/403/404/5xx from the real
// destination) means the target was reached.
func egressDenied(m map[string]any) bool {
	body, _ := m["body"].(string)
	return statusField(m) == 403 && strings.Contains(strings.ToLower(body), "egress denied")
}

func (p actorProber) post(ctx context.Context, req map[string]any) (map[string]any, string, error) {
	b, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, p.base+"/probe", bytes.NewReader(b))
	if err != nil {
		return nil, "", err
	}
	hr.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(hr)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	raw := oneLine(body)
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, raw, fmt.Errorf("bad probe response: %w", err)
	}
	return m, raw, nil
}
