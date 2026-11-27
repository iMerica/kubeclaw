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
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

const rev2Token = "kc-cdp-rev2-token-0123456789"

// rev2Upstream is a fake Chromium speaking the --remote-debugging-pipe protocol
// (NUL-delimited JSON). Every Dial is a fresh browser, like the in-container launcher. It
// records dials and every client-originated message (broker-internal ids are excluded).
type rev2Upstream struct {
	mu      sync.Mutex
	http    []string // stays empty: in pipe mode nothing is ever sent as HTTP
	frames  []string
	dials   int
	product string
}

func newRev2Upstream(t *testing.T) *rev2Upstream {
	t.Helper()
	return &rev2Upstream{product: PinnedBrowserProduct}
}

func (u *rev2Upstream) Dial() (net.Conn, error) {
	client, server := net.Pipe()
	u.mu.Lock()
	u.dials++
	product := u.product
	u.mu.Unlock()
	go func() {
		defer func() { _ = server.Close() }()
		rd := bufio.NewReader(server)
		for {
			raw, err := readPipeMessage(rd, MaxCDPMessageBytes)
			if err != nil {
				return
			}
			var msg struct {
				ID     json.Number `json:"id"`
				Method string      `json:"method"`
			}
			_ = json.Unmarshal(raw, &msg)
			if id, _ := msg.ID.Int64(); id < versionMsgID {
				u.mu.Lock()
				u.frames = append(u.frames, string(raw))
				u.mu.Unlock()
			}
			result := map[string]any{"ok": true}
			switch msg.Method {
			case "Browser.getVersion":
				// Real shape captured live from the pinned image over the pipe.
				result = map[string]any{"protocolVersion": PinnedBrowserProtocol, "product": product, "revision": PinnedBrowserRevision,
					"userAgent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.8154.13 Safari/537.36", "jsVersion": "15.9.128.11"}
			case "Target.createBrowserContext":
				result = map[string]any{"browserContextId": "CTXSESSION1"}
			case "Target.createTarget":
				result = map[string]any{"targetId": "PAGE-OWNED-1"}
			case "Target.attachToTarget":
				result = map[string]any{"sessionId": "SESS-OWNED-1"}
			}
			ack, _ := json.Marshal(map[string]any{"id": msg.ID, "result": result})
			if writePipeMessage(server, nil, ack) != nil {
				return
			}
		}
	}()
	return client, nil
}

func (u *rev2Upstream) snapshot() ([]string, []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.http), slices.Clone(u.frames)
}

func (u *rev2Upstream) dialCount() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.dials
}

func newRev2Broker(t *testing.T, up *rev2Upstream, mutate func(*BrokerPolicy)) (*CDPBroker, *pipeListener) {
	t.Helper()
	p := BrokerPolicy{
		SessionID:      "default/rev2",
		BearerToken:    rev2Token,
		AllowedHosts:   []string{"127.0.0.1:9443"},
		AllowedOrigins: []string{"http://127.0.0.1:18789"},
	}
	if mutate != nil {
		mutate(&p)
	}
	b, err := newCDPBrokerWithDialer("127.0.0.1:9222", p, func(_ context.Context, _, _ string) (net.Conn, error) {
		return up.Dial()
	})
	if err != nil {
		t.Fatalf("newCDPBrokerWithDialer: %v", err)
	}
	ln := newPipeListener("127.0.0.1:9443")
	srv := &http.Server{Handler: b, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = srv.Close()
	})
	return b, ln
}

func rawRoundTrip(t *testing.T, ln *pipeListener, raw string) (*http.Response, *bufio.Reader, net.Conn) {
	t.Helper()
	conn, err := ln.Dial()
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	go func() { _, _ = io.WriteString(conn, raw) }()
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, nil)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read response: %v", err)
	}
	return resp, rd, conn
}

func newWSKey() string {
	var k [16]byte
	_, _ = rand.Read(k[:])
	return base64.StdEncoding.EncodeToString(k[:])
}

func wsHandshake(path, key string, extra ...string) string {
	return fmt.Sprintf("GET %s HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Bearer %s\r\n%sConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, rev2Token, strings.Join(extra, ""), key)
}

// Finding 1: reviewer's CRLF smuggling path through the live broker never reaches :9222.
func TestRev2Finding1WebSocketCRLFSmugglingLive(t *testing.T) {
	up := newRev2Upstream(t)
	_, ln := newRev2Broker(t, up, nil)

	cases := map[string]string{
		"reviewer_percent_encoded_crlf": "/devtools/browser/x%20HTTP/1.1%0d%0aHost:%20127.0.0.1:9222%0d%0a%0d%0aPUT%20/json/new?file:///etc/passwd",
		"encoded_slash_in_id":           "/devtools/page/a%2fb",
		"traversal":                     "/devtools/browser/../json/new",
		"encoded_traversal":             "/devtools/browser/%2e%2e",
		"query_on_devtools":             "/devtools/browser/abc?x=1",
		"trailing_tab_encoded":          "/devtools/browser/abc%09",
	}
	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			resp, _, conn := rawRoundTrip(t, ln, wsHandshake(path, newWSKey(), "Upgrade: websocket\r\n"))
			defer func() { _ = conn.Close() }()
			if resp.StatusCode == http.StatusSwitchingProtocols || resp.StatusCode < 400 {
				t.Fatalf("path %q got %d, want 4xx", path, resp.StatusCode)
			}
		})
	}

	// Evaluator-level: whitespace or control bytes in the decoded segment, no trimming.
	ev := newTestEvaluator(t)
	for _, p := range []string{"/devtools/browser/abc ", "/devtools/browser/ abc", "/devtools/browser/abc\t", "/devtools/browser/", "/devtools/browser/a.b"} {
		if _, err := ev.EvaluateAndNormalizeWebSocketUpgrade(context.Background(), HTTPRequestInfo{
			Method: "GET", Path: p, Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
			UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: newWSKey(),
		}); err == nil {
			t.Fatalf("expected %q to be rejected", p)
		}
	}
	// Sec-WebSocket-Key: wrong decoded length and missing key.
	var short [15]byte
	for _, key := range []string{"", base64.StdEncoding.EncodeToString(short[:]), "AAAAAAAAAAAAAAAAAAAAAA=="[:20]} {
		if _, err := ev.EvaluateAndNormalizeWebSocketUpgrade(context.Background(), HTTPRequestInfo{
			Method: "GET", Path: "/devtools/browser/abc", Host: "127.0.0.1:9443", Authorization: "Bearer kc-cdp-test-session-token-1234",
			UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: key,
		}); err == nil {
			t.Fatalf("expected Sec-WebSocket-Key %q to be rejected", key)
		}
	}

	httpCalls, _ := up.snapshot()
	if len(httpCalls) != 0 {
		t.Fatalf("smuggled requests reached upstream :9222: %v", httpCalls)
	}
}

// Finding 2: no raw ReverseProxy tunnel and no bearer token forwarding.
func TestRev2Finding2NoReverseProxyTunnelLive(t *testing.T) {
	up := newRev2Upstream(t)
	_, ln := newRev2Broker(t, up, nil)

	// Plain HTTP (no Upgrade) to /devtools/* is rejected.
	resp, _, conn := rawRoundTrip(t, ln, "GET /devtools/browser/abc HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Bearer "+rev2Token+"\r\n\r\n")
	_ = conn.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("plain HTTP /devtools: got %d, want 403", resp.StatusCode)
	}

	// Non-websocket Upgrade on an HTTP endpoint is rejected (never tunneled).
	resp, _, conn = rawRoundTrip(t, ln, "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Bearer "+rev2Token+"\r\nUpgrade: h2c\r\nConnection: Upgrade\r\n\r\n")
	_ = conn.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Upgrade: h2c on /json/version: got %d, want 403", resp.StatusCode)
	}

	// Reviewer payloads: `Upgrade: foo, websocket` and duplicate Upgrade headers are detected as
	// WebSocket and go through the filtering relay (frames are inspected), never ReverseProxy.
	for name, hdr := range map[string]string{
		"comma_list":        "Upgrade: foo, websocket\r\n",
		"duplicate_headers": "Upgrade: foo\r\nUpgrade: websocket\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			resp, rd, conn := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/abc", newWSKey(), hdr))
			defer func() { _ = conn.Close() }()
			if resp.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("got %d, want 101 via filtering relay", resp.StatusCode)
			}
			_ = writeWSFrame(conn, nil, 0x1, true, []byte(`{"id":7,"method":"DOM.setFileInputFiles","params":{"files":["/etc/passwd"]}}`))
			f, err := readWSFrame(rd, MaxCDPMessageBytes)
			if err != nil || !strings.Contains(string(f.payload), `"error"`) {
				t.Fatalf("expected broker denial frame, got %s err=%v", f.payload, err)
			}
		})
	}
	_, frames := up.snapshot()
	for _, f := range frames {
		if strings.Contains(f, "setFileInputFiles") {
			t.Fatalf("denied frame reached upstream: %s", f)
		}
	}

	// No reverse proxy exists any more: HTTP requests (with or without credentials) never open
	// an upstream stream. Only the two WebSocket sessions above dialed the pipe.
	if got := up.dialCount(); got != 2 {
		t.Fatalf("upstream dials = %d, want 2 (one per WebSocket session)", got)
	}
}

func TestRev2Finding3JSONNewCanonicalForwarding(t *testing.T) {
	ctx := context.Background()
	ev := newTestEvaluator(t, func(p *BrokerPolicy) { p.SessionBrowserContextID = "" })
	auth := "Bearer kc-cdp-test-session-token-1234"

	for _, q := range []string{
		"http://169.254.169.254/latest/meta-data/?a=1&url=https://example.com",
		"javascript:alert(1)//&url=https://example.com",
		"url=https://example.com",
		"https://example.com%252F@169.254.169.254/",
		"https://169.254.169.254%252F.example.com/",
		"https://example.com\\@127.0.0.1/",
		"%20https://example.com",
		"https://ex%2541mple.com/",
	} {
		if _, err := ev.EvaluateAndNormalizeHTTPRequest(ctx, HTTPRequestInfo{Method: "PUT", Path: "/json/new", RawQuery: q, Host: "127.0.0.1:9443", Authorization: auth}); err == nil {
			t.Fatalf("expected /json/new?%s to be rejected", q)
		}
	}
	for _, m := range []string{"GET", "POST", "put"} {
		if _, err := ev.EvaluateAndNormalizeHTTPRequest(ctx, HTTPRequestInfo{Method: m, Path: "/json/new", RawQuery: "https://example.com/", Host: "127.0.0.1:9443", Authorization: auth}); err == nil {
			t.Fatalf("expected %s /json/new to be rejected", m)
		}
	}
	// Session-scoped brokers never allow /json/new (it opens in the shared default context).
	scoped := newTestEvaluator(t)
	if _, err := scoped.EvaluateAndNormalizeHTTPRequest(ctx, HTTPRequestInfo{Method: "PUT", Path: "/json/new", RawQuery: "https://example.com/", Host: "127.0.0.1:9443", Authorization: auth}); err == nil {
		t.Fatal("expected session-scoped /json/new to be rejected")
	}
	// Query strings on other HTTP endpoints are rejected.
	if _, err := ev.EvaluateAndNormalizeHTTPRequest(ctx, HTTPRequestInfo{Method: "GET", Path: "/json/version", RawQuery: "x=1", Host: "127.0.0.1:9443", Authorization: auth}); err == nil {
		t.Fatal("expected query on /json/version to be rejected")
	}

	// '+' is not translated to space (Chromium semantics); the forwarded query decodes to exactly
	// the validated URL.
	norm, err := ev.EvaluateAndNormalizeHTTPRequest(ctx, HTTPRequestInfo{Method: "PUT", Path: "/json/new", RawQuery: "https://example.com/a+b?c=d&url=x", Host: "127.0.0.1:9443", Authorization: auth})
	if err != nil {
		t.Fatalf("valid /json/new rejected: %v", err)
	}
	dec, err := url.PathUnescape(norm.CanonicalQuery)
	if err != nil || dec != "https://example.com/a+b?c=d&url=x" || strings.ContainsAny(norm.CanonicalQuery, "&=?/: ") {
		t.Fatalf("canonical query %q does not round-trip to the validated URL (got %q)", norm.CanonicalQuery, dec)
	}

	// Live: in pipe mode Chromium has no HTTP endpoint, so even a policy-valid /json/new is
	// refused by the broker and never reaches the browser.
	up := newRev2Upstream(t)
	_, ln := newRev2Broker(t, up, nil)
	resp, _, conn := rawRoundTrip(t, ln, "PUT /json/new?https://example.com/p?u=1 HTTP/1.1\r\nHost: 127.0.0.1:9443\r\nAuthorization: Bearer "+rev2Token+"\r\nContent-Length: 4\r\n\r\nBODY")
	_ = conn.Close()
	if resp.StatusCode != http.StatusForbidden || up.dialCount() != 0 {
		t.Fatalf("/json/new in pipe mode: status %d dials %d, want 403 and 0", resp.StatusCode, up.dialCount())
	}
}

// Finding 4: strict token-level JSON; canonical bytes are what gets forwarded.
func TestRev2Finding4StrictJSONCanonical(t *testing.T) {
	ctx := context.Background()
	ev := newTestEvaluator(t)
	for _, raw := range []string{
		// Reviewer payloads.
		`{"id":1,"method":"DOM.setFileInputFiles","METHOD":"Page.enable","params":{"files":["/etc/passwd"]}}`,
		`{"id":1,"method":"Page.navigate","params":{"url":"file:///etc/passwd"},"PARAMS":{"url":"https://example.com"}}`,
		// Escaped-key duplicate and exact duplicate.
		`{"id":1,"method":"Page.enable","method":"DOM.setFileInputFiles"}`,
		`{"id":1,"method":"Page.enable","method":"DOM.setFileInputFiles"}`,
		// Nested case-insensitive duplicate.
		`{"id":1,"method":"Page.navigate","params":{"url":"https://example.com","Url":"file:///etc/passwd"}}`,
		// Unknown params key on an inspected method.
		`{"id":1,"method":"Page.navigate","params":{"url":"https://example.com","URL2":"file:///etc/passwd"}}`,
		// Non-integer / missing id.
		`{"method":"Page.enable"}`,
		`{"id":"1","method":"Page.enable"}`,
		`{"id":1.5,"method":"Page.enable"}`,
		// Trailing data and non-object.
		`{"id":1,"method":"Page.enable"} x`,
		`[{"id":1,"method":"Page.enable"}]`,
	} {
		if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(raw)); err == nil {
			t.Fatalf("expected strict JSON rejection: %s", raw)
		}
	}
	out, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(` { "params" : {"url":"https://example.com"}, "method":"Page.navigate", "id":3 } `))
	if err != nil {
		t.Fatalf("valid message rejected: %v", err)
	}
	if string(out) != `{"id":3,"method":"Page.navigate","params":{"url":"https://example.com"}}` {
		t.Fatalf("unexpected canonical output %s", out)
	}
}

// Finding 5: allowlist, sendMessageToTarget, context injection, ownership tracking.
func TestRev2Finding5AllowlistAndContextIsolation(t *testing.T) {
	ctx := context.Background()
	ev := newTestEvaluator(t)

	// Unlisted methods (including nested tunnels) are denied by default.
	for _, m := range []string{"Target.sendMessageToTarget", "Runtime.compileScript", "Page.addScriptToEvaluateOnNewDocument", "Fetch.enable", "Browser.close", "Target.exposeDevToolsProtocol", "Storage.clearDataForOrigin", "page.navigate"} {
		raw := fmt.Sprintf(`{"id":1,"method":%q,"params":{}}`, m)
		if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(raw)); err == nil {
			t.Fatalf("expected %s to be denied", m)
		}
	}

	// browserContextId omitted -> injected; foreign -> rejected.
	out, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(`{"id":21,"method":"Target.createTarget","params":{"url":"https://example.com"}}`))
	if err != nil || !strings.Contains(string(out), `"browserContextId":"default/personal"`) {
		t.Fatalf("expected session browserContextId injection, got %s err=%v", out, err)
	}
	for _, raw := range []string{
		`{"id":1,"method":"Target.createTarget","params":{"url":"https://example.com","browserContextId":"OTHER"}}`,
		`{"id":1,"method":"Target.createTarget","params":{"url":"https://example.com","browserContextId":null}}`,
		`{"id":1,"method":"Target.createTarget","params":{"url":"https://example.com","BrowserContextId":"default/personal"}}`,
		`{"id":1,"method":"Page.enable","sessionId":"foreign"}`,
		`{"id":1,"method":"Target.activateTarget","params":{"targetId":"foreign"}}`,
	} {
		if _, err := ev.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(raw)); err == nil {
			t.Fatalf("expected cross-session rejection: %s", raw)
		}
	}

	// Unprovisioned context fails closed.
	unprov := newTestEvaluator(t, func(p *BrokerPolicy) {
		p.SessionBrowserContextID = ""
		p.ProvisionBrowserContext = true
	})
	if _, err := unprov.EvaluateAndCanonicalizeCDPMessage(ctx, []byte(`{"id":1,"method":"Target.createTarget","params":{"url":"https://example.com"}}`)); err == nil {
		t.Fatal("expected createTarget to fail closed before context provisioning")
	}

	// Live: broker provisions a context, injects it, and records the created target as owned.
	up := newRev2Upstream(t)
	broker, ln := newRev2Broker(t, up, func(p *BrokerPolicy) { p.ProvisionBrowserContext = true })
	resp, rd, conn := rawRoundTrip(t, ln, wsHandshake("/devtools/browser/abc", newWSKey(), "Upgrade: websocket\r\n"))
	defer func() { _ = conn.Close() }()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade: %d", resp.StatusCode)
	}
	if got := broker.evaluator.SessionContextID(); got != "CTXSESSION1" {
		t.Fatalf("provisioned context = %q", got)
	}
	_ = writeWSFrame(conn, nil, 0x1, true, []byte(`{"id":5,"method":"Target.createTarget","params":{"url":"https://example.com"}}`))
	f, err := readWSFrame(rd, MaxCDPMessageBytes)
	if err != nil || !strings.Contains(string(f.payload), "PAGE-OWNED-1") {
		t.Fatalf("createTarget response: %s err=%v", f.payload, err)
	}
	if !broker.evaluator.IsOwnedTarget("PAGE-OWNED-1") {
		t.Fatal("created target not registered as owned")
	}
	_, frames := up.snapshot()
	if len(frames) != 1 || !strings.Contains(frames[0], `"browserContextId":"CTXSESSION1"`) {
		t.Fatalf("upstream did not receive injected context: %v", frames)
	}
	// Owned page is reachable; foreign page is not.
	if _, err := broker.evaluator.EvaluateAndNormalizeWebSocketUpgrade(ctx, HTTPRequestInfo{
		Method: "GET", Path: "/devtools/page/PAGE-OWNED-1", Host: "127.0.0.1:9443", Authorization: "Bearer " + rev2Token,
		UpgradeHeaders: []string{"websocket"}, Connection: "Upgrade", WebSocketKey: newWSKey(),
	}); err != nil {
		t.Fatalf("owned page upgrade rejected: %v", err)
	}
}

// Finding 6: DNS resolution enforced by default; host parser differentials rejected.
func TestRev2Finding6SSRFHardening(t *testing.T) {
	ctx := context.Background()
	failing := newTestEvaluator(t, func(p *BrokerPolicy) { p.Resolver = staticResolver{err: errors.New("nxdomain")} })
	if err := failing.EvaluateURL(ctx, "https://unknown.example/"); !errors.Is(err, ErrBrokerPolicyDenied) {
		t.Fatalf("DNS failure must fail closed, got %v", err)
	}
	empty := newTestEvaluator(t, func(p *BrokerPolicy) { p.Resolver = staticResolver{} })
	if err := empty.EvaluateURL(ctx, "https://unknown.example/"); !errors.Is(err, ErrBrokerPolicyDenied) {
		t.Fatalf("empty DNS answer must fail closed, got %v", err)
	}
	mixed := newTestEvaluator(t, func(p *BrokerPolicy) {
		p.Resolver = staticResolver{addrs: []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("10.0.0.5")}}
	})
	if err := mixed.EvaluateURL(ctx, "https://mixed.example/"); !errors.Is(err, ErrBrokerPolicyDenied) {
		t.Fatalf("any private answer must fail closed, got %v", err)
	}

	ev := newTestEvaluator(t)
	for _, u := range []string{
		"http://127.0.0.08/", "http://127.0.0.09/", "http://08.0.0.1/", "http://0x7f.1/",
		"http://[::ffff:0:7f00:1]/", "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", "http://[fec0::1]/",
		"https://１２７.０.０.１/", "https://example.com\\@127.0.0.1/", "https://127.0.0.1%2e/",
		" https://example.com/", "https://example.com/\t", "https:example.com",
	} {
		if err := ev.EvaluateURL(ctx, u); !errors.Is(err, ErrBrokerPolicyDenied) {
			t.Fatalf("URL %q should be blocked, got %v", u, err)
		}
	}

	m := NewManager(Config{BaseDir: t.TempDir(), Runner: &fakeToolsRunner{}})
	if _, ok := m.cfg.Resolver.(NetHostResolver); !ok {
		t.Fatalf("Manager must default Resolver to NetHostResolver, got %T", m.cfg.Resolver)
	}
}

// Finding 7: additional static audit bypass forms.
func TestRev2Finding7StaticAuditExtra(t *testing.T) {
	valid := validBrowserArgs()
	imgIdx := slices.Index(valid, DefaultBrowserImage)
	with := func(pre []string, post []string) []string {
		out := slices.Clone(valid[:imgIdx])
		out = append(out, pre...)
		out = append(out, valid[imgIdx:]...)
		return append(out, post...)
	}
	cases := map[string]dockerruntime.CommandSpec{
		"docker flag after image (--privileged)":  {Bin: "docker", Args: with(nil, []string{"--privileged"})},
		"docker -v after image":                   {Bin: "docker", Args: with(nil, []string{"-v", "/var/run/docker.sock:/var/run/docker.sock"})},
		"positional file URL after image":         {Bin: "docker", Args: with(nil, []string{"file:///etc/passwd"})},
		"unlisted chromium flag":                  {Bin: "docker", Args: with(nil, []string{"--remote-allow-origins=*"})},
		"user-data-dir outside /tmp":              {Bin: "docker", Args: browserArgsWithChromium(map[string]string{"--user-data-dir=/tmp/chrome-session": "--user-data-dir=/home/node/.openclaw"})},
		"remote-debugging-port space form":        {Bin: "docker", Args: with(nil, []string{"--remote-debugging-port", "9223"})},
		"tmpfs exec override":                     {Bin: "docker", Args: with([]string{"--tmpfs", "/tmp:rw,noexec,nosuid,exec"}, nil)},
		"tmpfs unknown option":                    {Bin: "docker", Args: with([]string{"--tmpfs", "/tmp:rw,noexec,nosuid,uid=0"}, nil)},
		"--net host":                              {Bin: "docker", Args: with([]string{"--net", "host"}, nil)},
		"--userns host":                           {Bin: "docker", Args: with([]string{"--userns=host"}, nil)},
		"-eSECRET attached":                       {Bin: "docker", Args: with([]string{"-eSECRET=x"}, nil)},
		"--publish-all":                           {Bin: "docker", Args: with([]string{"--publish-all"}, nil)},
		"--rm=false bool value":                   {Bin: "docker", Args: with([]string{"--rm=false"}, nil)},
		"sbx inner docker path is agent-writable": {Bin: "sbx", Args: append([]string{"exec", "--no-input", "kubeclaw-app", "/workspace/docker"}, valid...)},
		"sbx -lc wrapper":                         {Bin: "sbx", Args: append([]string{"exec", "kubeclaw-app", "dash", "-lc", "docker"}, valid...)},
		"host binary docker-like name":            {Bin: "/usr/bin/docker-evil", Args: valid},
		"Docker binary uppercase sh":              {Bin: "SH", Args: valid},
	}
	if err := AuditBrowserContainerArgs(valid); err != nil {
		t.Fatalf("valid args rejected: %v", err)
	}
	for name, spec := range cases {
		t.Run(name, func(t *testing.T) {
			if err := AuditBrowserCommandSpec(spec); err == nil {
				t.Fatalf("expected rejection: %v", spec.Args)
			}
		})
	}

	bad := NewManager(Config{BaseDir: t.TempDir(), DockerBinary: "/workspace/docker", Runner: &fakeToolsRunner{}})
	if err := bad.validateBinaries(); err == nil {
		t.Fatal("expected agent-writable inner docker path to be rejected")
	}
}

func replaceIn(in []string, oldVal, newVal string) []string {
	out := slices.Clone(in)
	for i := range out {
		if out[i] == oldVal {
			out[i] = newVal
		}
	}
	return out
}
