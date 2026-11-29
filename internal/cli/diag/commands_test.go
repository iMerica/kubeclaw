package diag

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/iMerica/kubeclaw/internal/backend"
	localdoctor "github.com/iMerica/kubeclaw/internal/doctor/docker"
	proddoctor "github.com/iMerica/kubeclaw/internal/doctor/production"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const example = "../../../examples/openclaw.local.yaml"

type fakeLocal struct {
	ready  bool
	path   string
	report localdoctor.Report
}

func (l fakeLocal) Preflight(context.Context) (backend.PreflightResult, error) {
	return backend.PreflightResult{Ready: l.ready}, nil
}
func (l fakeLocal) Gateway(context.Context, *intent.OpenClawIntent) (GatewayState, error) {
	return GatewayState{Running: true, Healthy: true, URL: "http://127.0.0.1:18789"}, nil
}
func (l fakeLocal) Diagnose(context.Context, *intent.OpenClawIntent, bool) localdoctor.Report {
	return l.report
}
func (l fakeLocal) Render(w io.Writer, r localdoctor.Report)       { fmt.Fprintln(w, r.Overall) }
func (l fakeLocal) LogPath(*intent.OpenClawIntent) (string, error) { return l.path, nil }
func (l fakeLocal) Close()                                         {}

type fakeCluster struct {
	report proddoctor.Report
	follow bool
	err    error
	tunnel Tunnel
	closed bool
}

func (c *fakeCluster) Diagnose(_ context.Context, _ *intent.OpenClawIntent, advanced bool) proddoctor.Report {
	r := c.report
	r.Advanced = advanced
	return r
}
func (c *fakeCluster) Logs(_ context.Context, _ *intent.OpenClawIntent, w io.Writer, follow bool) error {
	c.follow = follow
	if c.err != nil {
		return c.err
	}
	_, err := io.WriteString(w, "gateway started\n")
	return err
}
func (c *fakeCluster) Tunnel(context.Context, *intent.OpenClawIntent) (Tunnel, error) {
	return c.tunnel, c.err
}
func (c *fakeCluster) Close() { c.closed = true }

func requireCode(t *testing.T, err error, code int) {
	t.Helper()
	var exit *ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != code {
		t.Fatalf("want exit %d, got %v", code, err)
	}
}

func TestLocalDiagnostics(t *testing.T) {
	local := fakeLocal{ready: true, path: filepath.Join(t.TempDir(), "gateway.log"), report: localdoctor.Report{Overall: localdoctor.HealthHealthy}}
	opts := Options{File: example, NewLocal: func(string) (Local, error) { return local, nil }}
	ctx := context.Background()
	var out bytes.Buffer
	for i := 0; i < 2; i++ {
		out.Reset()
		if err := Status(ctx, &out, io.Discard, opts); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"personal", "(local)", "healthy", "http://127.0.0.1:18789", "api.github.com:443"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("status missing %q: %s", want, &out)
			}
		}
	}
	if err := Doctor(ctx, io.Discard, io.Discard, opts); err != nil {
		t.Fatal(err)
	}
	local.report.Overall = localdoctor.HealthUnhealthy
	requireCode(t, Doctor(ctx, io.Discard, io.Discard, opts), ExitFailure)
	local.ready = false
	requireCode(t, Doctor(ctx, io.Discard, io.Discard, opts), ExitUnavailable)
	requireCode(t, Status(ctx, io.Discard, io.Discard, opts), ExitUnavailable)
	requireCode(t, Logs(ctx, io.Discard, io.Discard, opts), ExitFailure)
	if err := os.WriteFile(local.path, []byte("last run\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := Logs(ctx, &out, io.Discard, opts); err != nil || out.String() != "last run\n" {
		t.Fatalf("offline logs %q: %v", &out, err)
	}
}

func TestDeployedDiagnostics(t *testing.T) {
	c := &fakeCluster{report: proddoctor.Report{Overall: proddoctor.HealthUnhealthy, Checks: []proddoctor.Check{
		{ID: "policy", Title: "Network policy", Health: proddoctor.HealthUnhealthy, Message: "Enforcement failed", Remediation: "Run kubeclaw deploy"},
		{ID: "placement", Health: proddoctor.HealthHealthy, Details: map[string]string{"actor": "private-identity"}},
	}}}
	opts := Options{File: example, Deployed: true, Follow: true, Namespace: "team", Context: "work", Kubeconfig: "cluster.yaml",
		NewCluster: func(cfg ClusterConfig) (Cluster, error) {
			if cfg != (ClusterConfig{Kubeconfig: "cluster.yaml", Context: "work", Namespace: "team"}) {
				t.Fatalf("cluster selection %+v", cfg)
			}
			return c, nil
		},
	}
	ctx := context.Background()
	for _, advanced := range []bool{false, true} {
		opts.Advanced = advanced
		var out bytes.Buffer
		if err := Status(ctx, &out, io.Discard, opts); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "Enforcement failed") || strings.Contains(out.String(), "private-identity") != advanced {
			t.Errorf("status advanced=%v: %s", advanced, &out)
		}
		out.Reset()
		requireCode(t, Doctor(ctx, &out, io.Discard, opts), ExitFailure)
		if !strings.Contains(out.String(), "Run kubeclaw deploy") || strings.Contains(out.String(), "private-identity") != advanced {
			t.Errorf("doctor advanced=%v: %s", advanced, &out)
		}
	}
	var out bytes.Buffer
	if err := Logs(ctx, &out, io.Discard, opts); err != nil || out.String() != "gateway started\n" || !c.follow {
		t.Fatalf("deployed logs: %q, follow=%v, err=%v", &out, c.follow, err)
	}
	for _, tc := range []struct {
		err  error
		code int
	}{{ErrNotRunning, ExitFailure}, {ErrNotDeployed, ExitFailure}, {intent.ErrCapability, ExitCapability}, {ErrUnavailable, ExitUnavailable}} {
		c.err = tc.err
		requireCode(t, Logs(ctx, io.Discard, io.Discard, opts), tc.code)
	}
}

func TestConfigErrorsBeforeBackend(t *testing.T) {
	base, err := os.ReadFile(example)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, config string
		code         int
	}{
		{"malformed", "[bad", ExitFailure}, {"unsupported isolation", strings.Replace(string(base), "level: sandboxed", "level: unrestricted", 1), ExitCapability},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			opts := Options{File: path, NewLocal: func(string) (Local, error) { t.Fatal("backend opened for rejected config"); return nil, nil }}
			requireCode(t, Status(context.Background(), io.Discard, io.Discard, opts), tc.code)
		})
	}
}

type testListener struct {
	net.Listener
	closed bool
}

func (*testListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345} }
func (l *testListener) Close() error { l.closed = true; return nil }

type testTunnel struct {
	req            chan string
	served, closed bool
}

func (t *testTunnel) Dial(context.Context) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		r, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil {
			return
		}
		t.req <- r.Method + " " + r.URL.Path
		_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
	}()
	return client, nil
}
func (t *testTunnel) Serve(context.Context, net.Listener) error { t.served = true; return nil }
func (*testTunnel) IDs() map[string]string                      { return map[string]string{"actor": "private-identity"} }
func (t *testTunnel) Close()                                    { t.closed = true }

func TestConnectHealthAndCleanup(t *testing.T) {
	for _, wait := range []bool{false, true} {
		tunnel := &testTunnel{req: make(chan string, 1)}
		cluster := &fakeCluster{tunnel: tunnel}
		lis := &testListener{}
		opts := Options{File: example, Wait: wait, Advanced: wait, Port: 12345,
			NewCluster: func(c ClusterConfig) (Cluster, error) {
				if c.Namespace != DeployedNamespace {
					t.Fatalf("namespace %q", c.Namespace)
				}
				return cluster, nil
			},
			Listen: func(port int) (net.Listener, error) {
				if port != 12345 {
					t.Fatalf("port %d", port)
				}
				return lis, nil
			},
		}
		var out bytes.Buffer
		if err := Connect(context.Background(), &out, io.Discard, opts); err != nil {
			t.Fatal(err)
		}
		if got := <-tunnel.req; got != "GET /healthz" {
			t.Fatalf("probe %q", got)
		}
		if !tunnel.closed || !lis.closed || !cluster.closed || tunnel.served != wait {
			t.Fatalf("tunnel=%+v, closed listener=%v cluster=%v", tunnel, lis.closed, cluster.closed)
		}
		if !strings.Contains(out.String(), "http://127.0.0.1:12345") || !strings.Contains(out.String(), ConnectNoAuth) || strings.Contains(out.String(), "private-identity") != opts.Advanced {
			t.Fatalf("connect output: %s", &out)
		}
	}
}
