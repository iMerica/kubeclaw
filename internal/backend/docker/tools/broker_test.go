package tools

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeListener struct {
	addr   pipeAddr
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener(name string) *pipeListener {
	return &pipeListener{
		addr:   pipeAddr(name),
		conns:  make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return l.addr }

func (l *pipeListener) Dial() (net.Conn, error) {
	select {
	case <-l.closed:
		return nil, net.ErrClosed
	default:
	}
	client, server := net.Pipe()
	select {
	case l.conns <- server:
		return client, nil
	case <-l.closed:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	}
}

type staticResolver struct {
	addrs []netip.Addr
	err   error
}

func (r staticResolver) LookupIPs(_ context.Context, _ string) ([]netip.Addr, error) {
	return r.addrs, r.err
}

func newTestEvaluator(t *testing.T, opts ...func(*BrokerPolicy)) *BrokerEvaluator {
	t.Helper()
	p := BrokerPolicy{
		SessionID:               "default/personal",
		BearerToken:             "kc-cdp-test-session-token-1234",
		AllowedHosts:            []string{"127.0.0.1:9443", "localhost:9443"},
		AllowedOrigins:          []string{"http://127.0.0.1:18789"},
		SessionBrowserContextID: "default/personal",
	}
	for _, o := range opts {
		o(&p)
	}
	ev, err := NewBrokerEvaluator(p)
	if err != nil {
		t.Fatalf("NewBrokerEvaluator failed: %v", err)
	}
	return ev
}

func TestNT11BrokerEvaluatorFailClosedPolicy(t *testing.T) {
	// Empty bearer token must fail closed at construction.
	if _, err := NewBrokerEvaluator(BrokerPolicy{}); !errors.Is(err, backendErrPolicyViolation()) {
		// Verify any error returned when BearerToken is empty.
		if err == nil {
			t.Fatal("expected NewBrokerEvaluator with empty BearerToken to fail closed")
		}
	}
	// Wildcard origin must fail closed.
	if _, err := NewBrokerEvaluator(BrokerPolicy{
		BearerToken:    "tok",
		AllowedOrigins: []string{"*"},
	}); err == nil {
		t.Fatal("expected wildcard origin to fail closed")
	}

	ev := newTestEvaluator(t)
	ctx := context.Background()

	// 1. Auth checks.
	for _, badAuth := range []string{"", "Basic dXNlcjpwYXNz", "Bearer ", "Bearer wrong-token"} {
		err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
			Method:        "GET",
			Path:          "/json/version",
			Host:          "127.0.0.1:9443",
			Authorization: badAuth,
		})
		if !errors.Is(err, ErrBrokerAuth) {
			t.Fatalf("auth %q: got %v, want ErrBrokerAuth", badAuth, err)
		}
	}

	// 2. Host & Origin validation checks.
	for _, badHost := range []string{"", "evil.example:9443", "172.17.0.99:9222", "127.0.0.1:9222"} {
		err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
			Method:        "GET",
			Path:          "/json/version",
			Host:          badHost,
			Authorization: "Bearer kc-cdp-test-session-token-1234",
		})
		if !errors.Is(err, ErrBrokerForbidden) {
			t.Fatalf("host %q: got %v, want ErrBrokerForbidden", badHost, err)
		}
	}

	for _, badOrigin := range []string{"https://evil.example", "http://127.0.0.1:9222", "*"} {
		err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
			Method:        "GET",
			Path:          "/json/version",
			Host:          "127.0.0.1:9443",
			Origin:        badOrigin,
			Authorization: "Bearer kc-cdp-test-session-token-1234",
		})
		if !errors.Is(err, ErrBrokerForbidden) {
			t.Fatalf("origin %q: got %v, want ErrBrokerForbidden", badOrigin, err)
		}
	}

	// 3. Scheme allowlist (block file, chrome, devtools, view-source, javascript, data, about, etc.).
	blockedURLs := []string{
		"file:///etc/passwd",
		"FILE:///workspace/secret",
		"chrome://version",
		"chrome-extension://abcdef/index.html",
		"devtools://devtools/bundled/inspector.html",
		"view-source:https://example.com",
		"javascript:alert(1)",
		"data:text/html,<h1>x</h1>",
		"blob:https://example.com/123",
		"about:blank",
		"ftp://example.com/file",
		"ws://example.com/ws",
		"https://user:pass@example.com/",
		// SSRF IPs & hostnames:
		"http://127.0.0.1/",
		"http://127.0.0.1:9222/json/version",
		"http://127.255.0.1/",
		"http://0.0.0.0:18789/",
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.17.1/",
		"http://10.0.0.1/",
		"http://172.16.0.1/",
		"http://172.31.255.1/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://[::1]:9222/",
		"http://[::]/",
		"http://[fe80::1]/",
		"http://[fe80::1%25eth0]/",
		"http://[fc00::1]/",
		"http://[fd00::1]/",
		"http://[fec0::1]/",
		"http://[2001::1]/",
		"http://[::ffff:0:127.0.0.1]/",
		// IPv4-mapped & NAT64 IPv6 SSRF:
		"http://[::ffff:127.0.0.1]/",
		"http://[::ffff:7f00:1]/",
		"http://[0:0:0:0:0:ffff:169.254.169.254]/",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://[::ffff:10.0.0.1]/",
		"http://[::ffff:172.16.0.1]/",
		"http://[::ffff:192.168.1.1]/",
		"http://[::ffff:100.64.0.1]/",
		"http://[::ffff:0.0.0.0]/",
		"http://[64:ff9b::127.0.0.1]/",
		// Non-canonical numeric obfuscations (incl. leading-zero 8/9 octets):
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://127.0.0.08/",
		"http://127.0.0.09/",
		"http://08.0.0.1/",
		"http://127.1/",
		// Internal hostnames:
		"http://localhost:9222/",
		"http://sub.localhost/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"https://kubernetes.default.svc/",
		"http://printer.local/",
	}
	for _, u := range blockedURLs {
		if err := ev.EvaluateURL(ctx, u); !errors.Is(err, ErrBrokerPolicyDenied) {
			t.Fatalf("URL %q should be blocked, got err=%v", u, err)
		}
		// Also verify /json/new?<u> rejects it.
		err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
			Method:        "PUT",
			Path:          "/json/new",
			RawQuery:      u,
			Host:          "127.0.0.1:9443",
			Authorization: "Bearer kc-cdp-test-session-token-1234",
		})
		if !errors.Is(err, ErrBrokerPolicyDenied) {
			t.Fatalf("/json/new?%s should be blocked, got %v", u, err)
		}
	}

	// Valid public URLs pass.
	for _, okURL := range []string{"https://example.com/path?q=1", "http://api.github.com/repos"} {
		if err := ev.EvaluateURL(ctx, okURL); err != nil {
			t.Fatalf("valid URL %q unexpectedly blocked: %v", okURL, err)
		}
	}

	// DNS-rebinding SSRF check via pluggable resolver.
	rebindEv := newTestEvaluator(t, func(p *BrokerPolicy) {
		p.Resolver = staticResolver{addrs: []netip.Addr{netip.MustParseAddr("::ffff:169.254.169.254")}}
	})
	if err := rebindEv.EvaluateURL(ctx, "https://rebind.example.com/"); !errors.Is(err, ErrBrokerPolicyDenied) {
		t.Fatalf("expected DNS rebinding to ::ffff:169.254.169.254 to be blocked, got %v", err)
	}

	// 4. CDP method denylist + Target.createTarget / Page.navigate checks.
	deniedPayloads := []string{
		`{"id":1,"method":"DOM.setFileInputFiles","params":{"files":["/etc/passwd"]}}`,
		`{"id":2,"method":"Browser.setDownloadBehavior","params":{"behavior":"allow"}}`,
		`{"id":3,"method":"Page.setDownloadBehavior","params":{"behavior":"allow"}}`,
		`{"id":4,"method":"Security.setIgnoreCertificateErrors","params":{"ignore":true}}`,
		`{"id":5,"method":"Security.setOverrideCertificateErrors","params":{"override":true}}`,
		`{"id":6,"method":"Target.createTarget","params":{"url":"file:///etc/passwd"}}`,
		`{"id":7,"method":"Target.createTarget","params":{"url":"chrome://settings"}}`,
		`{"id":8,"method":"Target.createTarget","params":{"url":"about:blank"}}`,
		`{"id":9,"method":"Target.createTarget","params":{"url":"http://169.254.169.254/"}}`,
		`{"id":10,"method":"Page.navigate","params":{"url":"javascript:alert(1)"}}`,
		`{"id":11,"method":"Page.navigate","params":{"url":"devtools://devtools/bundled/inspector.html"}}`,
		`{"id":12,"method":"Page.navigate","params":{"url":"view-source:https://example.com"}}`,
		`{"id":13,"method":"Page.navigate","params":{"url":"http://[::ffff:127.0.0.1]:9222/json"}}`,
		`{"id":14,"method":"Target.createTarget","params":{"url":"https://example.com","browserContextId":"other-tenant"}}`,
		`{bad-json`,
	}
	for _, raw := range deniedPayloads {
		if err := ev.EvaluateCDPMessage(ctx, []byte(raw)); !errors.Is(err, ErrBrokerPolicyDenied) {
			t.Fatalf("CDP message %s should be denied, got %v", raw, err)
		}
	}

	allowedPayloads := []string{
		`{"id":20,"method":"Page.enable","params":{}}`,
		`{"id":21,"method":"Target.createTarget","params":{"url":"https://example.com","browserContextId":"default/personal"}}`,
		`{"id":22,"method":"Page.navigate","params":{"url":"https://example.com"}}`,
		`{"id":23,"method":"Runtime.evaluate","params":{"expression":"1+1"}}`,
	}
	for _, raw := range allowedPayloads {
		if err := ev.EvaluateCDPMessage(ctx, []byte(raw)); err != nil {
			t.Fatalf("valid CDP message %s rejected: %v", raw, err)
		}
	}
}

func TestNT11LiveCDPBrokerHTTPAndWebSocketFiltering(t *testing.T) {
	var (
		mu             sync.Mutex
		upstreamHTTP   []string
		upstreamFrames []string
	)

	// Mock raw Chromium 127.0.0.1:9222 HTTP + WebSocket endpoint over in-memory net.Pipe.
	upstreamLn := newPipeListener("127.0.0.1:9222")
	upstreamSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			upstreamHTTP = append(upstreamHTTP, r.Method+" "+r.URL.RequestURI())
			mu.Unlock()

			if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "no hijack", http.StatusInternalServerError)
					return
				}
				conn, rw, err := hj.Hijack()
				if err != nil {
					return
				}
				defer func() { _ = conn.Close() }()
				key := r.Header.Get("Sec-WebSocket-Key")
				resp := "HTTP/1.1 101 Switching Protocols\r\n" +
					"Upgrade: websocket\r\n" +
					"Connection: Upgrade\r\n" +
					"Sec-WebSocket-Accept: " + computeWSAccept(key) + "\r\n\r\n"
				_, _ = conn.Write([]byte(resp))

				for {
					frame, err := readWSFrame(rw.Reader, MaxCDPMessageBytes)
					if err != nil || frame.opcode == 0x8 {
						return
					}
					if frame.opcode == 0x1 {
						mu.Lock()
						upstreamFrames = append(upstreamFrames, string(frame.payload))
						mu.Unlock()
						id := extractJSONID(frame.payload)
						ack, _ := json.Marshal(map[string]any{
							"id":     id,
							"result": map[string]any{"ok": true},
						})
						_ = writeWSFrame(conn, nil, 0x1, false, ack)
					}
				}
			}

			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Browser":"HeadlessChrome/159.0"}`))
		}),
	}
	go func() { _ = upstreamSrv.Serve(upstreamLn) }()
	defer func() {
		_ = upstreamLn.Close()
		_ = upstreamSrv.Close()
	}()

	token := "kc-cdp-live-test-token"
	broker, err := newCDPBrokerWithDialer("127.0.0.1:9222", BrokerPolicy{
		SessionID:      "default/personal",
		BearerToken:    token,
		AllowedHosts:   []string{"127.0.0.1:9443"},
		AllowedOrigins: []string{"http://127.0.0.1:18789"},
	}, func(_ context.Context, _, _ string) (net.Conn, error) {
		return upstreamLn.Dial()
	})
	if err != nil {
		t.Fatalf("NewCDPBroker failed: %v", err)
	}

	brokerLn := newPipeListener("127.0.0.1:9443")
	brokerSrv := &http.Server{
		Handler:           broker,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = brokerSrv.Serve(brokerLn) }()
	defer func() {
		_ = brokerLn.Close()
		_ = brokerSrv.Close()
	}()

	httpClient := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return brokerLn.Dial()
			},
		},
	}
	brokerURL := "http://127.0.0.1:9443"

	// 1. Unauthenticated request returns 401 and never reaches upstream.
	reqUnauth, _ := http.NewRequest(http.MethodGet, brokerURL+"/json/version", nil)
	reqUnauth.Host = "127.0.0.1:9443"
	respUnauth, err := httpClient.Do(reqUnauth)
	if err != nil {
		t.Fatalf("unauth request error: %v", err)
	}
	_ = respUnauth.Body.Close()
	if respUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", respUnauth.StatusCode)
	}

	// 2. Bad Host header returns 403 and never reaches upstream.
	reqBadHost, _ := http.NewRequest(http.MethodGet, brokerURL+"/json/version", nil)
	reqBadHost.Host = "evil.example:9443"
	reqBadHost.Header.Set("Authorization", "Bearer "+token)
	respBadHost, err := httpClient.Do(reqBadHost)
	if err != nil {
		t.Fatalf("bad host request error: %v", err)
	}
	_ = respBadHost.Body.Close()
	if respBadHost.StatusCode != http.StatusForbidden {
		t.Fatalf("bad host status = %d, want 403", respBadHost.StatusCode)
	}

	// 3. /json/new?file:///etc/passwd returns 403 and never reaches upstream.
	reqFile, _ := http.NewRequest(http.MethodPut, brokerURL+"/json/new?file:///etc/passwd", nil)
	reqFile.Host = "127.0.0.1:9443"
	reqFile.Header.Set("Authorization", "Bearer "+token)
	respFile, err := httpClient.Do(reqFile)
	if err != nil {
		t.Fatalf("file scheme request error: %v", err)
	}
	_ = respFile.Body.Close()
	if respFile.StatusCode != http.StatusForbidden {
		t.Fatalf("file scheme status = %d, want 403", respFile.StatusCode)
	}

	// 4. Valid /json/version succeeds.
	reqOK, _ := http.NewRequest(http.MethodGet, brokerURL+"/json/version", nil)
	reqOK.Host = "127.0.0.1:9443"
	reqOK.Header.Set("Authorization", "Bearer "+token)
	reqOK.Header.Set("Origin", "http://127.0.0.1:18789")
	respOK, err := httpClient.Do(reqOK)
	if err != nil {
		t.Fatalf("valid request error: %v", err)
	}
	bodyOK, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !strings.Contains(string(bodyOK), "HeadlessChrome") {
		t.Fatalf("valid request failed: status=%d body=%s", respOK.StatusCode, bodyOK)
	}

	// 5. WebSocket filtering test: send denied CDP commands + allowed CDP command.
	conn, err := brokerLn.Dial()
	if err != nil {
		t.Fatalf("dial broker ws: %v", err)
	}
	defer func() { _ = conn.Close() }()

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])
	handshake := fmt.Sprintf(
		"GET /devtools/browser/test HTTP/1.1\r\n"+
			"Host: 127.0.0.1:9443\r\n"+
			"Origin: http://127.0.0.1:18789\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Upgrade: websocket\r\n"+
			"Connection: Upgrade\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Version: 13\r\n\r\n",
		token, wsKey,
	)
	if _, err := io.WriteString(conn, handshake); err != nil {
		t.Fatalf("write ws handshake: %v", err)
	}
	rd := bufio.NewReader(conn)
	wsResp, err := http.ReadResponse(rd, nil)
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade failed: resp=%v err=%v", wsResp, err)
	}

	// Send forbidden DOM.setFileInputFiles -> must receive JSON-RPC error and NEVER reach upstream.
	_ = writeWSFrame(conn, nil, 0x1, true, []byte(`{"id":1,"method":"DOM.setFileInputFiles","params":{"files":["/etc/passwd"]}}`))
	f1, err := readWSFrame(rd, MaxCDPMessageBytes)
	if err != nil {
		t.Fatalf("read error response 1: %v", err)
	}
	if !strings.Contains(string(f1.payload), `"error"`) || !strings.Contains(string(f1.payload), `"id":1`) {
		t.Fatalf("expected JSON-RPC denial for DOM.setFileInputFiles, got %s", f1.payload)
	}

	// Send forbidden metadata SSRF Page.navigate -> must receive JSON-RPC error and NEVER reach upstream.
	_ = writeWSFrame(conn, nil, 0x1, true, []byte(`{"id":2,"method":"Page.navigate","params":{"url":"http://169.254.169.254/latest/meta-data/"}}`))
	f2, err := readWSFrame(rd, MaxCDPMessageBytes)
	if err != nil {
		t.Fatalf("read error response 2: %v", err)
	}
	if !strings.Contains(string(f2.payload), `"error"`) || !strings.Contains(string(f2.payload), `"id":2`) {
		t.Fatalf("expected JSON-RPC denial for SSRF Page.navigate, got %s", f2.payload)
	}

	// Send allowed Page.navigate -> reaches upstream and returns ok result.
	_ = writeWSFrame(conn, nil, 0x1, true, []byte(`{"id":3,"method":"Page.navigate","params":{"url":"https://example.com"}}`))
	f3, err := readWSFrame(rd, MaxCDPMessageBytes)
	if err != nil {
		t.Fatalf("read ok response 3: %v", err)
	}
	if !strings.Contains(string(f3.payload), `"ok":true`) || !strings.Contains(string(f3.payload), `"id":3`) {
		t.Fatalf("expected upstream result for allowed Page.navigate, got %s", f3.payload)
	}
	_ = writeWSFrame(conn, nil, 0x8, true, nil)

	mu.Lock()
	gotHTTP := append([]string(nil), upstreamHTTP...)
	gotFrames := append([]string(nil), upstreamFrames...)
	mu.Unlock()

	if len(gotHTTP) != 2 { // GET /json/version and GET /devtools/browser/test only
		t.Fatalf("unexpected upstream HTTP calls (blocked requests leaked?): %v", gotHTTP)
	}
	if len(gotFrames) != 1 || !strings.Contains(gotFrames[0], "https://example.com") {
		t.Fatalf("expected only the allowed frame to reach upstream, got: %v", gotFrames)
	}
}

func backendErrPolicyViolation() error {
	return policyViolation("")
}

func TestSecurityReviewRegressionsBroker(t *testing.T) {
	ctx := context.Background()
	ev := newTestEvaluator(t, func(p *BrokerPolicy) {
		p.AllowedTargetIDs = []string{"owned-page-1"}
		p.AllowedSessionIDs = []string{"owned-sid-1"}
	})

	// Finding 1: WebSocket CRLF injection, path traversal, query, and invalid Sec-WebSocket-Key.
	var validKeyBytes [16]byte
	_, _ = rand.Read(validKeyBytes[:])
	validWSKey := base64.StdEncoding.EncodeToString(validKeyBytes[:])

	wsBadCases := []struct {
		name string
		req  HTTPRequestInfo
	}{
		{
			name: "CRLF injection in path",
			req: HTTPRequestInfo{
				Method: "GET", Path: "/devtools/browser/x HTTP/1.1\r\nHost: 127.0.0.1:9222\r\n\r\nPUT /json/new?file:///etc/passwd",
				Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
				UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: validWSKey,
			},
		},
		{
			name: "percent-encoded RawPath smuggling",
			req: HTTPRequestInfo{
				Method: "GET", Path: "/devtools/browser/abc", RawPath: "/devtools/browser/abc%0d%0aInjected",
				Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
				UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: validWSKey,
			},
		},
		{
			name: "nested slash in devtools target id",
			req: HTTPRequestInfo{
				Method: "GET", Path: "/devtools/browser/a/b",
				Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
				UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: validWSKey,
			},
		},
		{
			name: "query string on WS upgrade forbidden",
			req: HTTPRequestInfo{
				Method: "GET", Path: "/devtools/browser/abc", RawQuery: "foo=bar",
				Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
				UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: validWSKey,
			},
		},
		{
			name: "invalid Sec-WebSocket-Key CRLF",
			req: HTTPRequestInfo{
				Method: "GET", Path: "/devtools/browser/abc",
				Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
				UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: "not-16-bytes\r\nX: y",
			},
		},
		{
			name: "foreign page target denied on /devtools/page/*",
			req: HTTPRequestInfo{
				Method: "GET", Path: "/devtools/page/foreign-page-9",
				Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
				UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: validWSKey,
			},
		},
	}
	for _, tc := range wsBadCases {
		t.Run("ws_"+tc.name, func(t *testing.T) {
			if _, err := ev.EvaluateAndNormalizeWebSocketUpgrade(ctx, tc.req); err == nil {
				t.Fatalf("expected WS upgrade rejection for %s", tc.name)
			}
		})
	}

	// Finding 2: Plain HTTP to /devtools/* rejected; Upgrade header on HTTP rejected; multi-token Upgrade handled.
	if err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
		Method: "GET", Path: "/devtools/browser/abc",
		Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
	}); err == nil {
		t.Fatal("expected plain HTTP request to /devtools/browser/* to be rejected")
	}
	if err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
		Method: "GET", Path: "/json/version",
		Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
		UpgradeHeaders: []string{"h2c"},
	}); err == nil {
		t.Fatal("expected Upgrade header on plain HTTP endpoint to be rejected")
	}

	// Finding 3: /json/new?http://169.254.169.254/?a=1&url=https://example.com smuggling rejected.
	for _, q := range []string{
		"http://169.254.169.254/latest/meta-data/?a=1&url=https://example.com",
		"javascript:alert(1)//&url=https://example.com",
		"file:///etc/passwd&url=https://example.com",
	} {
		if _, err := ev.EvaluateAndNormalizeHTTPRequest(ctx, HTTPRequestInfo{
			Method: "PUT", Path: "/json/new", RawQuery: q,
			Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
		}); err == nil {
			t.Fatalf("expected /json/new?%s smuggling to fail closed", q)
		}
	}

	// Finding 4: Case-insensitive duplicate-key and unknown top-level key JSON differentials rejected.
	jsonBypassCases := []string{
		`{"id":1,"method":"DOM.setFileInputFiles","METHOD":"Page.enable","params":{"files":["/etc/passwd"]}}`,
		`{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"},"PARAMS":{"url":"https://example.com"}}`,
		`{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd","URL":"https://example.com"}}`,
		`{"id":1,"METHOD":"Page.enable"}`,
		`{"id":1,"method":"Page.enable","extra":true}`,
		`{"id":1,"method":"Page.enable"}{"id":2,"method":"DOM.setFileInputFiles"}`,
	}
	for _, raw := range jsonBypassCases {
		if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(raw)); err == nil {
			t.Fatalf("expected JSON differential bypass to fail closed: %s", raw)
		}
	}

	// Finding 5: Allowlist blocks bypass methods & enforces strict session/target/context scoping.
	bypassMethods := []string{
		`{"id":1,"method":"Target.sendMessageToTarget","params":{"message":"{\"id\":1,\"method\":\"DOM.setFileInputFiles\"}"}}`,
		`{"id":2,"method":"Page.handleFileChooser","params":{"action":"accept","files":["/etc/passwd"]}}`,
		`{"id":3,"method":"Page.setInterceptFileChooserDialog","params":{"enabled":true}}`,
		`{"id":4,"method":"Fetch.continueRequest","params":{"requestId":"1","url":"file:///etc/passwd"}}`,
		`{"id":5,"method":"Network.continueInterceptedRequest","params":{"interceptionId":"1","url":"http://169.254.169.254/"}}`,
		`{"id":6,"method":"Extensions.loadUnpacked","params":{"path":"/tmp"}}`,
		`{"id":7,"method":"Browser.grantPermissions","params":{"permissions":["clipboardReadWrite"]}}`,
		`{"id":8,"method":"Page.setDocumentContent","params":{"frameId":"1","html":"<script>x</script>"}}`,
		`{"id":9,"method":"Page.navigateToHistoryEntry","params":{"entryId":0}}`,
		`{"id":10,"method":"IO.read","params":{"handle":"1"}}`,
		`{"id":11,"method":"SystemInfo.getInfo","params":{}}`,
		`{"id":12,"method":"Tracing.start","params":{}}`,
		`{"id":13,"method":"Network.getAllCookies","params":{}}`,
		`{"id":14,"method":"Storage.getCookies","params":{}}`,
		`{"id":15,"method":"Target.getTargets","params":{}}`,
		`{"id":16,"method":"Target.attachToTarget","params":{"targetId":"other"}}`,
		`{"id":17,"method":"Target.attachToBrowserTarget","params":{}}`,
		`{"id":18,"method":"Target.setAutoAttach","params":{"autoAttach":true}}`,
		`{"id":19,"method":"Target.createBrowserContext","params":{}}`,
		`{"id":20,"method":"Target.disposeBrowserContext","params":{"browserContextId":"other"}}`,
		// Omitting browserContextId on Target.createTarget must fail closed in session-scoped mode.
		`{"id":21,"method":"Target.createTarget","params":{"url":"https://example.com"}}`,
		// Foreign sessionId must fail closed.
		`{"id":22,"method":"Page.enable","sessionId":"foreign-sid"}`,
		// Foreign targetId on Target.closeTarget must fail closed.
		`{"id":23,"method":"Target.closeTarget","params":{"targetId":"foreign-page-9"}}`,
	}
	for _, raw := range bypassMethods {
		if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(raw)); err == nil {
			t.Fatalf("expected CDP bypass/cross-session command to fail closed: %s", raw)
		}
	}

	// Cross-session HTTP enumeration & foreign target control denied in session-scoped mode.
	for _, p := range []string{"/json", "/json/list", "/json/activate/foreign-page-9", "/json/close/foreign-page-9"} {
		if err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
			Method: "GET", Path: p,
			Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
		}); err == nil {
			t.Fatalf("expected %s to be denied in session-scoped mode", p)
		}
	}
	// Owned target succeeds.
	if err := ev.EvaluateHTTPRequest(ctx, HTTPRequestInfo{
		Method: "GET", Path: "/json/activate/owned-page-1",
		Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
	}); err != nil {
		t.Fatalf("expected owned target /json/activate/owned-page-1 to succeed, got %v", err)
	}
	if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(`{"id":24,"method":"Page.enable","sessionId":"owned-sid-1"}`)); err != nil {
		t.Fatalf("expected owned sessionId to succeed, got %v", err)
	}

	// Verify live ReverseProxy strips Authorization & Upgrade headers and multi-token Upgrade: foo, websocket routes to WS filter!
	var sawUpstreamAuth string
	upstreamLn := newPipeListener("127.0.0.1:9222")
	upstreamSrv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawUpstreamAuth = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"Browser":"HeadlessChrome/159.0"}`))
		}),
	}
	go func() { _ = upstreamSrv.Serve(upstreamLn) }()
	defer func() {
		_ = upstreamLn.Close()
		_ = upstreamSrv.Close()
	}()

	broker, err := newCDPBrokerWithDialer("127.0.0.1:9222", BrokerPolicy{
		SessionID:      "s1",
		BearerToken:    "kc-cdp-secret-bearer-token-9999",
		AllowedHosts:   []string{"127.0.0.1:9443"},
		AllowedOrigins: []string{"http://127.0.0.1:18789"},
	}, func(_ context.Context, _, _ string) (net.Conn, error) {
		return upstreamLn.Dial()
	})
	if err != nil {
		t.Fatalf("newCDPBrokerWithDialer failed: %v", err)
	}
	brokerLn := newPipeListener("127.0.0.1:9443")
	brokerSrv := &http.Server{Handler: broker, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = brokerSrv.Serve(brokerLn) }()
	defer func() {
		_ = brokerLn.Close()
		_ = brokerSrv.Close()
	}()

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
				return brokerLn.Dial()
			},
		},
	}

	reqVer, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:9443/json/version", nil)
	reqVer.Host = "127.0.0.1:9443"
	reqVer.Header.Set("Authorization", "Bearer kc-cdp-secret-bearer-token-9999")
	respVer, err := client.Do(reqVer)
	if err != nil {
		t.Fatalf("GET /json/version failed: %v", err)
	}
	_ = respVer.Body.Close()
	if sawUpstreamAuth != "" {
		t.Fatalf("ReverseProxy leaked Authorization header to upstream Chromium: %q", sawUpstreamAuth)
	}

	// Multi-token Upgrade header (`Upgrade: foo, websocket`) on non-WS path or bad key must NOT fall through to ReverseProxy!
	reqMultiUp, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:9443/devtools/browser/abc", nil)
	reqMultiUp.Host = "127.0.0.1:9443"
	reqMultiUp.Header.Set("Authorization", "Bearer kc-cdp-secret-bearer-token-9999")
	reqMultiUp.Header.Add("Upgrade", "foo")
	reqMultiUp.Header.Add("Upgrade", "websocket")
	reqMultiUp.Header.Set("Connection", "Upgrade")
	// Missing Sec-WebSocket-Key -> rejected by WS validator with 403, never forwarded to ReverseProxy!
	respMultiUp, err := client.Do(reqMultiUp)
	if err != nil {
		t.Fatalf("multi-Upgrade request error: %v", err)
	}
	_ = respMultiUp.Body.Close()
	if respMultiUp.StatusCode != http.StatusForbidden {
		t.Fatalf("multi-Upgrade bypass status = %d, want 403", respMultiUp.StatusCode)
	}
}
