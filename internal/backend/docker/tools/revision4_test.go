package tools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// Item 1: the real Browser.getVersion of the pinned image is accepted; anything else is not.
func TestRev4Item1PinnedBrowserIdentity(t *testing.T) {
	verify := ExpectBrowserIdentity()
	real := BrowserVersionInfo{Browser: "Chrome/159.0.8154.13", Revision: "@4d790f9eb4c8abe65b8aaa3feba664e7c734ba56", ProtocolVersion: "1.3",
		UserAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.8154.13 Safari/537.36"}
	if err := verify(real); err != nil {
		t.Fatalf("live pinned response rejected: %v", err)
	}
	for name, v := range map[string]BrowserVersionInfo{
		"old fixture":    {Browser: "HeadlessChrome/159.0.8154.13", Revision: real.Revision, ProtocolVersion: "1.3"},
		"other build":    {Browser: "Chrome/159.0.8154.14", Revision: real.Revision, ProtocolVersion: "1.3"},
		"other revision": {Browser: real.Browser, Revision: "@4d790f9eb4c8", ProtocolVersion: "1.3"},
		"no revision":    {Browser: real.Browser, ProtocolVersion: "1.3"},
		"other protocol": {Browser: real.Browser, Revision: real.Revision, ProtocolVersion: "1.4"},
		"desktop chrome": {Browser: "Chrome/131.0.6778.85", Revision: "@x", ProtocolVersion: "1.3"},
	} {
		if err := verify(v); !errors.Is(err, ErrBrokerUpstreamIdentity) {
			t.Fatalf("%s accepted: %v", name, err)
		}
	}
	// End to end: a Manager reconcile against the real response shape becomes ready.
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	st, err := m.Reconcile(context.Background(), testToolsIntent("ident", false, false, true), backend.ApplyOptions{})
	if err != nil || !st.BrowserReady {
		t.Fatalf("reconcile with pinned identity: %+v %v", st, err)
	}
}

// Item 2: the sbx tunnel must keep stdin open (-i); --no-input alone never forwards stdin.
func TestRev4Item2TunnelKeepsStdinOpen(t *testing.T) {
	sock := "UNIX-CONNECT:" + BrowserCDPSocketPath(testNonce)
	inner := []string{"docker", "exec", "-i", testContainerID, "socat", "STDIO", sock}
	ok := dockerruntime.CommandSpec{Bin: "sbx", Args: append([]string{"exec", "-i", "--no-input", "kubeclaw-app"}, inner...)}
	if err := AuditBrowserTunnelSpec(ok, "sbx", "docker", testContainerID, testNonce); err != nil {
		t.Fatalf("pinned tunnel rejected: %v", err)
	}
	for name, pre := range map[string][]string{
		"no -i":         {"exec", "--no-input", "kubeclaw-app"},
		"tty":           {"exec", "-it", "--no-input", "kubeclaw-app"},
		"long form":     {"exec", "--interactive", "--no-input", "kubeclaw-app"},
		"reordered":     {"exec", "--no-input", "-i", "kubeclaw-app"},
		"root user":     {"exec", "-i", "--no-input", "-u", "root", "kubeclaw-app"},
		"missing flags": {"exec", "kubeclaw-app"},
	} {
		spec := dockerruntime.CommandSpec{Bin: "sbx", Args: append(append([]string{}, pre...), inner...)}
		if err := AuditBrowserTunnelSpec(spec, "sbx", "docker", testContainerID, testNonce); err == nil {
			t.Fatalf("tunnel variant %q accepted", name)
		}
	}
	// Inner docker exec without -i is rejected too.
	noI := dockerruntime.CommandSpec{Bin: "sbx", Args: []string{"exec", "-i", "--no-input", "kubeclaw-app", "docker", "exec", testContainerID, "socat", "STDIO", sock}}
	if err := AuditBrowserTunnelSpec(noI, "sbx", "docker", testContainerID, testNonce); err == nil {
		t.Fatal("inner docker exec without -i accepted")
	}
}

// Item 3: header values (where the sbx proxy puts the real token) are never echoed back.
func TestRev4Item3TokenNeverEchoed(t *testing.T) {
	token, err := NewBrokerToken()
	if err != nil {
		t.Fatal(err)
	}
	up := newRev2Upstream(t)
	b, err := NewCDPBroker(BrokerUpstream{
		Dial:           func(context.Context) (net.Conn, error) { return up.Dial() },
		VerifyIdentity: ExpectBrowserIdentity(),
	}, BrokerPolicy{BearerToken: token, AllowedHosts: []string{"127.0.0.1:9443"}, AllowedOrigins: []string{"http://127.0.0.1:18789"}, ProvisionBrowserContext: true})
	if err != nil {
		t.Fatal(err)
	}
	ln := newPipeListener("127.0.0.1:9443")
	srv := &http.Server{Handler: b}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close(); _ = srv.Close() })

	auth := "Authorization: Bearer " + token + "\r\n"
	key := newWSKey()
	cases := map[string]string{
		"origin":        "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "Origin: http://" + token + "\r\n\r\n",
		"origin wild":   "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "Origin: http://*" + token + "\r\n\r\n",
		"origin bad":    "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "Origin: " + token + "\r\n\r\n",
		"host":          "GET /json/version HTTP/1.1\r\nHost: " + token + "\r\n" + auth + "\r\n",
		"auth scheme":   "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Basic " + token + "\r\n\r\n",
		"upgrade h2c":   "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "Upgrade: " + token + "\r\nConnection: Upgrade\r\n\r\n",
		"ws key":        "GET /devtools/browser/x HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + token + "\r\n\r\n",
		"ws origin":     "GET /devtools/browser/x HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "Origin: http://" + token + ":1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\n\r\n",
		"ws connection": "GET /devtools/browser/x HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "Upgrade: websocket\r\nConnection: " + token + "\r\nSec-WebSocket-Key: " + key + "\r\n\r\n",
		"other header":  "GET /json/list HTTP/1.1\r\nHost: 127.0.0.1:9443\r\n" + auth + "X-Debug: " + token + "\r\n\r\n",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			resp, _, conn := rawRoundTrip(t, ln, raw)
			defer func() { _ = conn.Close() }()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
			_ = resp.Body.Close()
			dump := fmt.Sprintf("%v %s", resp.Header, body)
			if resp.StatusCode < 400 {
				t.Fatalf("expected rejection, got %d", resp.StatusCode)
			}
			if strings.Contains(dump, token) || strings.Contains(dump, token[len("kc-cdp-"):]) {
				t.Fatalf("token echoed in response: %s", dump)
			}
		})
	}

	// CDP error frames: a token smuggled into a method name or URL is redacted too.
	resp, rd, conn := rawRoundTrip(t, ln, wsHandshake2(token, newWSKey()))
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws: %d", resp.StatusCode)
	}
	for _, msg := range []string{
		`{"id":1,"method":"` + token + `"}`,
		`{"id":2,"method":"Page.navigate","params":{"url":"http://` + token + `/"}}`,
	} {
		_ = writeWSFrame(conn, nil, 0x1, true, []byte(msg))
		f, err := readWSFrame(rd, MaxCDPMessageBytes)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(f.payload), `"error"`) || strings.Contains(string(f.payload), token[len("kc-cdp-"):]) {
			t.Fatalf("CDP error frame leaked token: %s", f.payload)
		}
	}
}

func wsHandshake2(token, key string) string {
	return "GET /devtools/browser/x HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Bearer " + token +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"
}

func httpGet(t *testing.T, url string) (int, error) {
	t.Helper()
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// Item 4: broker lifetime belongs to the Manager, survives re-reconcile and ctx cancel, gets a
// per-workload port, and status turns not-ready when the listener stops.
func TestRev4Item4BrokerLifetime(t *testing.T) {
	runner := &fakeToolsRunner{}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	in := testToolsIntent("life", false, false, true)
	ref := backend.WorkloadRefFromIntent(in)

	ctx, cancel := context.WithCancel(context.Background())
	st1, err := m.Reconcile(ctx, in, backend.ApplyOptions{})
	if err != nil || !st1.BrowserReady {
		t.Fatalf("first reconcile: %+v %v", st1, err)
	}
	cancel() // the listener must not be tied to the Reconcile context

	st2, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
	if err != nil || !st2.BrowserReady {
		t.Fatalf("second reconcile (previously 'address already in use'): %+v %v", st2, err)
	}
	if st2.BrowserBrokerEndpoint != st1.BrowserBrokerEndpoint || st2.BrowserBrokerTokenPlaceholder != st1.BrowserBrokerTokenPlaceholder {
		t.Fatalf("endpoint or placeholder changed across re-reconcile: %+v vs %+v", st1, st2)
	}
	if !runner.browserRunning {
		t.Fatal("second reconcile removed the running container")
	}
	binds := 0
	for _, c := range runner.calls {
		if len(c.Args) > 1 && c.Args[0] == "secret" && c.Args[1] == "set-custom" {
			binds++
		}
	}
	if binds != 1 {
		t.Fatalf("token bound %d times, want 1 (no placeholder rotation without a binding change)", binds)
	}
	if code, err := httpGet(t, st2.BrowserBrokerEndpoint+"/healthz"); err == nil && code != http.StatusForbidden && code != http.StatusOK {
		t.Fatalf("healthz: %d", code)
	} else if err != nil {
		t.Fatalf("listener dead after ctx cancel: %v", err)
	}

	// A second workload gets its own port and is ready at the same time.
	in2 := testToolsIntent("life2", false, false, true)
	st3, err := m.Reconcile(context.Background(), in2, backend.ApplyOptions{})
	if err != nil || !st3.BrowserReady || st3.BrowserBrokerEndpoint == st2.BrowserBrokerEndpoint {
		t.Fatalf("second workload: %+v %v", st3, err)
	}

	// The listener stopping underneath a ready workload flips Status to not-ready.
	m.mu.Lock()
	host := m.tracked[ref.Key()].host
	m.mu.Unlock()
	_ = host.ln.Close()
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, _ := m.Status(context.Background(), ref)
		if !got.BrowserReady {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Status still ready after listener stopped: %+v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// And the next reconcile recovers with a fresh listener.
	st4, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{})
	if err != nil || !st4.BrowserReady {
		t.Fatalf("recovery reconcile: %+v %v", st4, err)
	}
}

// Non-blocking: replacing or closing a broker force-closes hijacked WebSocket sessions.
func TestRev4BrokerCloseKillsHijackedSessions(t *testing.T) {
	up := newRev2Upstream(t)
	b, ln := newRev2Broker(t, up, nil)
	resp, rd, conn := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/x", newWSKey(), "Upgrade: websocket\r\n"))
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws: %d", resp.StatusCode)
	}
	_ = b.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := readWSFrame(bufio.NewReader(rd), 16); err == nil {
		t.Fatal("hijacked session survived broker Close")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("hijacked session still open after broker Close (timed out instead of EOF)")
	}
	resp2, _, conn2 := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/x", newWSKey(), "Upgrade: websocket\r\n"))
	_ = conn2.Close()
	if resp2.StatusCode == http.StatusSwitchingProtocols {
		t.Fatal("closed broker accepted a new session")
	}
}

// Non-blocking: token bind failure removes the container and resets status; a failed launch
// removes the -bnet network.
func TestRev4FailureCleanup(t *testing.T) {
	runner := &fakeToolsRunner{failSecret: true}
	m := NewManager(Config{BaseDir: t.TempDir(), Runner: runner, StreamStarter: &fakeBrowserStreams{runner: runner}})
	defer m.Close()
	in := testToolsIntent("bindfail", false, false, true)
	if _, err := m.Reconcile(context.Background(), in, backend.ApplyOptions{}); err == nil {
		t.Fatal("expected bind failure")
	}
	if runner.browserRunning {
		t.Fatal("container left running after token bind failure")
	}
	if st, _ := m.Status(context.Background(), backend.WorkloadRefFromIntent(in)); st.BrowserReady || st.BrowserSandboxVerified {
		t.Fatalf("status ready after bind failure: %+v", st)
	}

	failing := &fakeToolsRunner{failDockerRun: true}
	m2 := NewManager(Config{BaseDir: t.TempDir(), Runner: failing, StreamStarter: &fakeBrowserStreams{runner: failing}})
	defer m2.Close()
	if _, err := m2.Reconcile(context.Background(), testToolsIntent("runfail", false, false, true), backend.ApplyOptions{}); err == nil {
		t.Fatal("expected launch failure")
	}
	sawNetRm := false
	for _, c := range failing.calls {
		if strings.Contains(strings.Join(c.Args, " "), "docker network rm kubeclaw-default-runfail-bnet") {
			sawNetRm = true
		}
	}
	if !sawNetRm {
		t.Fatal("failed launch did not remove the browser network")
	}
}
