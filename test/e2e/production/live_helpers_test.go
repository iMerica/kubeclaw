package production

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/bootstrap"
)

// Live gate environment:
//
//	KUBECLAW_LIVE_KIND=1                 enable the live gate (otherwise every live test skips)
//	KUBECLAW_KUBE_CONTEXT=kind-substrate kube context (default kind-substrate)
//	KUBECLAW_KUBECTL_ATE=<path>          kubectl-ate built from go.ate.dev/substrate v1.0.1
//
// Every namespace the gate creates starts with kc-e2e-. Agent Substrate install components are
// only read, except objects the KubeClaw backends under test create (NetworkPolicies in
// ate-system, the ateapi EgressPolicy) and the ServiceAccount TokenRequest used for ateapi auth.
const (
	liveEnv          = "KUBECLAW_LIVE_KIND"
	nsWorkload       = "kc-e2e-w4p10"
	nsGateway        = "kc-e2e-w4p10-gw"
	nsProbe          = "kc-e2e-w4p10-probe"
	nsOther          = "kc-e2e-w4p10-other"
	workerPrefix     = "kc-e2e-wk"
	ateapiServerName = "api.ate-system.svc"
	ateapiBundle     = "servicedns.podcert.ate.dev:identity:primary-bundle"
	// busybox 1.37.0 (linux/arm64+amd64 index digest), provides /bin/sh and nc.
	probeImage = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
	// Pinned in deploy/dependencies/compatibility-manifest.yaml (W4-P01).
	workerImage   = "ghcr.io/agent-substrate/substrate/ateworker-gvisor:v1.0.1@sha256:fd0c6a46d6c69d485856171e632906e774594bea9d00011a4d7038be3e084a2a"
	openclawImage = "ghcr.io/openclaw/openclaw:2026.6.10@sha256:af7ea052cf216f581fb18fabada01552356c53717461c0399b623cba7ecad4b1"
)

func requireLive(t *testing.T) {
	t.Helper()
	if os.Getenv(liveEnv) != "1" {
		t.Skip("set KUBECLAW_LIVE_KIND=1 to run the live kind-substrate gate")
	}
}

func kubeContext() string {
	if c := os.Getenv("KUBECLAW_KUBE_CONTEXT"); c != "" {
		return c
	}
	return "kind-substrate"
}

type liveClients struct {
	cs  kubernetes.Interface
	dyn dynamic.Interface
}

func newLiveClients(t *testing.T) liveClients {
	t.Helper()
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: kubeContext()})
	rc, err := cc.ClientConfig()
	if err != nil {
		t.Fatalf("kubeconfig: %v", err)
	}
	cs, err := kubernetes.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	dyn, err := dynamic.NewForConfig(rc)
	if err != nil {
		t.Fatal(err)
	}
	return liveClients{cs: cs, dyn: dyn}
}

// run executes a command and returns combined output.
func run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := cmd.Run()
	return b.String(), err
}

func kubectl(ctx context.Context, args ...string) (string, error) {
	return run(ctx, "kubectl", append([]string{"--context", kubeContext()}, args...)...)
}

func kubectlStdin(ctx context.Context, stdin string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "kubectl", append([]string{"--context", kubeContext()}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func kubectlAteBin(t *testing.T) string {
	t.Helper()
	p := os.Getenv("KUBECLAW_KUBECTL_ATE")
	if p == "" {
		t.Skip("KUBECLAW_KUBECTL_ATE is required (kubectl-ate from go.ate.dev/substrate v1.0.1)")
	}
	return p
}

func ate(ctx context.Context, bin string, args ...string) (string, error) {
	out, err := run(ctx, bin, append([]string{"--context", kubeContext()}, args...)...)
	// Drop the shared-identity warning line kubectl-ate prints without --token-file.
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if !strings.HasPrefix(l, "Warning: no --token-file") {
			keep = append(keep, l)
		}
	}
	return strings.TrimSpace(strings.Join(keep, "\n")), err
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// background starts a long-running forwarder (kubectl port-forward / kubectl-ate proxy) and waits
// until the local port accepts connections.
func background(t *testing.T, port int, name string, args ...string) func() {
	t.Helper()
	cmd := exec.Command(name, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	stop := func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
		if err == nil {
			_ = c.Close()
			return stop
		}
		time.Sleep(500 * time.Millisecond)
	}
	stop()
	t.Fatalf("%s %v never listened on %d: %s", name, args, port, out.String())
	return nil
}

func ateapiRoots(ctx context.Context, t *testing.T, lc liveClients) *x509.CertPool {
	t.Helper()
	out, err := kubectl(ctx, "get", "clustertrustbundle", ateapiBundle, "-o", "jsonpath={.spec.trustBundle}")
	if err != nil {
		t.Fatalf("read %s: %v %s", ateapiBundle, err, out)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(out)) {
		t.Fatal("no CA certificates in servicedns trust bundle")
	}
	return pool
}

// ateapiToken requests a short-lived ate-client ServiceAccount token (audience api.ate-system.svc),
// the identity kubectl-ate uses by default.
func ateapiToken(ctx context.Context, lc liveClients) (string, error) {
	exp := int64(3600)
	tr, err := lc.cs.CoreV1().ServiceAccounts("ate-system").CreateToken(ctx, "ate-client", &authv1.TokenRequest{
		Spec: authv1.TokenRequestSpec{Audiences: []string{ateapiServerName}, ExpirationSeconds: &exp},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", err
	}
	return tr.Status.Token, nil
}

// kindNodeInspector reads node sysctls through `docker exec` on kind node containers. It reports
// exactly what it reads; it never assumes a value.
type kindNodeInspector struct{}

func (kindNodeInspector) InspectNodes(ctx context.Context, nodes []corev1.Node) (bootstrap.NodeSysctlStatus, error) {
	st := bootstrap.NodeSysctlStatus{NodesChecked: len(nodes), AllProxyARPEnabled: true}
	for _, n := range nodes {
		out, err := run(ctx, "docker", "exec", n.Name, "sysctl", "-n", "net.ipv4.conf.all.proxy_arp")
		if err != nil {
			return st, fmt.Errorf("docker exec %s: %v", n.Name, err)
		}
		if strings.TrimSpace(out) != "1" {
			st.AllProxyARPEnabled = false
			st.FailingNodes = append(st.FailingNodes, n.Name)
		}
	}
	return st, nil
}

// probeClient talks to the probe server inside the gVisor Actor through `kubectl ate proxy`.
type probeClient struct {
	base string
}

func (p probeClient) do(t *testing.T, req map[string]any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(req)
	c := &http.Client{Timeout: 60 * time.Second}
	var lastErr error
	for i := 0; i < 5; i++ {
		resp, err := c.Post(p.base+"/probe", "application/json", bytes.NewReader(b))
		if err != nil {
			lastErr = err
			time.Sleep(2 * time.Second)
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out map[string]any
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("probe %v: bad response %q", req, body)
		}
		t.Logf("PROBE %s -> %s", b, oneLine(body))
		return out
	}
	t.Fatalf("probe %v: %v", req, lastErr)
	return nil
}

func oneLine(b []byte) string {
	s := string(b)
	if len(s) > 900 {
		s = s[:900] + "..."
	}
	return strings.ReplaceAll(s, "\n", " ")
}

func okField(m map[string]any) bool {
	v, _ := m["ok"].(bool)
	return v
}

// reachedTarget reports whether a raw_tcp probe reached the real target. A reply written by
// the atenet-egress Envoy itself ("server: envoy" with 403 egress denied or 400) means the
// proxy intercepted and refused the connection, so the target was not reached.
func reachedTarget(m map[string]any) bool {
	if !okField(m) {
		return false
	}
	data, _ := m["data"].(string)
	low := strings.ToLower(data)
	if strings.Contains(low, "server: envoy") && (strings.Contains(low, "egress denied") || strings.HasPrefix(low, "http/1.0 400") || strings.HasPrefix(low, "http/1.1 400")) {
		return false
	}
	return true
}

func statusField(m map[string]any) int {
	f, _ := m["status"].(float64)
	return int(f)
}

// scanLines returns lines of s containing sub.
func scanLines(s, sub string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		if strings.Contains(sc.Text(), sub) {
			out = append(out, sc.Text())
		}
	}
	return out
}
