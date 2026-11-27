package browser

// Revision 2 negative tests: one subtest per W4-P05 reviewer bypass (Board #77, findings 1-7),
// using the reviewer's concrete payloads.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/substrate"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const r2BrokerHost = "kc-browser.ns.svc.cluster.local:9443"

// recordingUpstream wraps FakeCDPUpstream and records every command actually forwarded upstream.
type recordingUpstream struct {
	*FakeCDPUpstream
	mu        sync.Mutex
	forwarded []CDPCommandRequest
	failNew   error
}

func (r *recordingUpstream) ExecuteCDP(ctx context.Context, bc string, req CDPCommandRequest) (CDPCommandResponse, error) {
	r.mu.Lock()
	r.forwarded = append(r.forwarded, req)
	r.mu.Unlock()
	return r.FakeCDPUpstream.ExecuteCDP(ctx, bc, req)
}

func (r *recordingUpstream) CreateTarget(ctx context.Context, bc, u string) (CDPTarget, error) {
	if r.failNew != nil {
		return CDPTarget{}, r.failNew
	}
	return r.FakeCDPUpstream.CreateTarget(ctx, bc, u)
}

func (r *recordingUpstream) forwardedCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.forwarded)
}

type r2Fixture struct {
	t        *testing.T
	broker   *CDPBroker
	up       *recordingUpstream
	targetA  string
	targetB  string
	resolver *fakeHostResolver
}

func newR2Fixture(t *testing.T) *r2Fixture {
	t.Helper()
	resolver := &fakeHostResolver{records: map[string][]netip.Addr{
		"example.com":           {netip.MustParseAddr("93.184.216.34")},
		"teredo.evil":           {netip.MustParseAddr("2001:0:4136:e378:8000:63bf:3fff:fdd2")},
		"translated.evil":       {netip.MustParseAddr("::ffff:0:7f00:1")},
		"sitelocal.evil":        {netip.MustParseAddr("fec0::1")},
		"public-v6.example.com": {netip.MustParseAddr("2606:4700::1111")},
	}}
	up := &recordingUpstream{FakeCDPUpstream: NewFakeCDPUpstream()}
	broker, err := NewCDPBroker(BrokerServerConfig{
		Upstream: up,
		Sessions: []BrokerPolicy{
			{
				SessionID: "sess-a", BrowserContextID: "bc-a", UserDataDir: "/tmp/chrome-a",
				Auth:               SessionAuth{BearerToken: "tok-a"},
				AllowedHosts:       []string{r2BrokerHost},
				AllowedOrigins:     []string{"https://control.kubeclaw.local"},
				AllowedTargetHosts: []string{"example.com", "*.evil", "*.example.com"},
				Resolver:           resolver,
			},
			{
				SessionID: "sess-b", BrowserContextID: "bc-b", UserDataDir: "/tmp/chrome-b",
				Auth:               SessionAuth{BearerToken: "tok-b"},
				AllowedHosts:       []string{r2BrokerHost},
				AllowedTargetHosts: []string{"example.com"},
				Resolver:           resolver,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewCDPBroker: %v", err)
	}
	ctx := context.Background()
	ta, _ := up.FakeCDPUpstream.CreateTarget(ctx, "bc-a", "https://example.com/")
	tb, _ := up.FakeCDPUpstream.CreateTarget(ctx, "bc-b", "https://example.com/")
	return &r2Fixture{t: t, broker: broker, up: up, targetA: ta.ID, targetB: tb.ID, resolver: resolver}
}

func (f *r2Fixture) do(method, target string, hdr http.Header, body []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, "https://"+r2BrokerHost+target, bytes.NewReader(body))
	req.Host = r2BrokerHost
	if hdr == nil {
		hdr = http.Header{}
	}
	if hdr.Get("Authorization") == "" && len(hdr.Values("Authorization")) == 0 {
		hdr.Set("Authorization", "Bearer tok-a")
	}
	req.Header = hdr
	rec := httptest.NewRecorder()
	f.broker.ServeHTTP(rec, req)
	return rec
}

func (f *r2Fixture) cdp(raw string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.do(http.MethodPost, "/cdp", nil, []byte(raw))
}

func (f *r2Fixture) evaluatorA() *BrokerEvaluator {
	return f.broker.sessions["sess-a"].evaluator
}

func wsHeaders() http.Header {
	h := http.Header{}
	h.Set("Upgrade", "websocket")
	h.Set("Connection", "Upgrade")
	h.Set("Sec-WebSocket-Version", "13")
	h.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	return h
}

// --- Finding 1: CDP JSON-RPC key differential & raw params forwarding ---

func TestR2Finding1StrictCDPDecodingAndCanonicalForwarding(t *testing.T) {
	f := newR2Fixture(t)
	A := f.targetA

	denied := map[string]string{
		"params url vs URL (fake upstream differential)": fmt.Sprintf(`{"id":1,"method":"Page.navigate","targetId":%q,"params":{"url":"https://example.com","URL":"file:///etc/passwd"}}`, A),
		"method vs METHOD (DOM.setFileInputFiles first)": `{"id":1,"method":"DOM.setFileInputFiles","METHOD":"Runtime.evaluate","params":{}}`,
		"method vs METHOD (allowed method first)":        fmt.Sprintf(`{"id":1,"method":"Runtime.evaluate","METHOD":"DOM.setFileInputFiles","targetId":%q,"params":{"expression":"1"}}`, A),
		"params vs PARAMS":                                 fmt.Sprintf(`{"id":1,"method":"Page.navigate","targetId":%q,"params":{"url":"file:///etc/passwd"},"PARAMS":{"url":"https://example.com"}}`, A),
		"params.targetId vs TARGETID":                      fmt.Sprintf(`{"id":1,"method":"Target.closeTarget","params":{"targetId":%q,"TARGETID":""}}`, f.targetB),
		"top-level targetId vs TARGETID":                   fmt.Sprintf(`{"id":1,"method":"Runtime.evaluate","targetId":%q,"TARGETID":"","params":{"expression":"1"}}`, f.targetB),
		"unicode case-fold duplicate (U+017F)":             fmt.Sprintf(`{"id":1,"method":"Runtime.evaluate","targetId":%q,"params":{"expression":"1","expreſſion":"2"}}`, A),
		"wrong-case Method only":                           `{"id":1,"Method":"Runtime.evaluate"}`,
		"unknown top-level browserContextId":               fmt.Sprintf(`{"id":1,"method":"Runtime.evaluate","targetId":%q,"browserContextId":"bc-b","params":{"expression":"1"}}`, A),
		"nested duplicate inside callFunctionOn arguments": fmt.Sprintf(`{"id":1,"method":"Runtime.callFunctionOn","targetId":%q,"params":{"functionDeclaration":"x=>x","arguments":[{"value":1,"VALUE":2}]}}`, A),
		"trailing second object":                           fmt.Sprintf(`{"id":1,"method":"Runtime.evaluate","targetId":%q,"params":{"expression":"1"}}{"id":2,"method":"DOM.setFileInputFiles"}`, A),
		"invalid UTF-8":                                    "{\"id\":1,\"method\":\"Runtime.evaluate\",\"targetId\":\"" + A + "\",\"params\":{\"expression\":\"\xff\"}}",
		"params null":                                      fmt.Sprintf(`{"id":1,"method":"Page.enable","targetId":%q,"params":null}`, A),
		"string id":                                        fmt.Sprintf(`{"id":"1","method":"Page.enable","targetId":%q}`, A),
	}
	for name, payload := range denied {
		t.Run(name, func(t *testing.T) {
			before := f.up.forwardedCount()
			rec := f.cdp(payload)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403, got %d %s", rec.Code, rec.Body.String())
			}
			if f.up.forwardedCount() != before {
				t.Fatalf("denied payload must never reach upstream")
			}
		})
	}

	t.Run("upstream target still at original URL after url/URL attack", func(t *testing.T) {
		for _, tg := range f.up.TargetsInContext("bc-a") {
			if tg.ID == A && tg.URL != "https://example.com/" {
				t.Fatalf("target navigated to %q", tg.URL)
			}
		}
	})

	t.Run("only canonical re-marshaled params are forwarded", func(t *testing.T) {
		// Escaped key "url" == "url", whitespace, and a client browserContextId-free payload.
		rec := f.cdp(`{ "id" : 8 , "method" : "Target.createTarget" , "params" : { "url" : "https://example.com/x" } }`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
		}
		got := f.up.forwarded[len(f.up.forwarded)-1]
		want := `{"browserContextId":"bc-a","url":"https://example.com/x"}`
		if string(got.Params) != want {
			t.Fatalf("forwarded params %s, want canonical %s", got.Params, want)
		}
		wire, err := got.WireJSON()
		if err != nil {
			t.Fatal(err)
		}
		if string(wire) != `{"id":8,"method":"Target.createTarget","params":`+want+`}` {
			t.Fatalf("unexpected wire frame %s", wire)
		}
	})

	t.Run("fake upstream decodes strictly (no case-insensitive struct decoding)", func(t *testing.T) {
		resp, err := f.up.FakeCDPUpstream.ExecuteCDP(context.Background(), "bc-a", CDPCommandRequest{
			ID: 1, Method: "Page.navigate", TargetID: A,
			Params: json.RawMessage(`{"url":"https://example.com","URL":"file:///etc/passwd"}`),
		})
		if err != nil || resp.Error == nil || resp.Error.Code != -32700 {
			t.Fatalf("fake upstream must reject duplicate-key params, got resp=%+v err=%v", resp, err)
		}
	})
}

// --- Finding 2: CDP allowlist, nested tunnelling, BrowserContext scoping, sessionId ---

func TestR2Finding2CDPAllowlistAndContextScoping(t *testing.T) {
	f := newR2Fixture(t)
	A := f.targetA
	ev := f.evaluatorA()
	ctx := context.Background()

	nested := `{\"id\":1,\"method\":\"DOM.setFileInputFiles\",\"params\":{\"files\":[\"/etc/passwd\"]}}`
	deniedMethods := map[string]string{
		"Target.sendMessageToTarget":         fmt.Sprintf(`{"id":1,"method":"Target.sendMessageToTarget","targetId":%q,"params":{"message":"%s","targetId":%q}}`, A, nested, A),
		"Page.handleFileChooser":             fmt.Sprintf(`{"id":1,"method":"Page.handleFileChooser","targetId":%q,"params":{"action":"accept","files":["/etc/passwd"]}}`, A),
		"Page.setInterceptFileChooserDialog": fmt.Sprintf(`{"id":1,"method":"Page.setInterceptFileChooserDialog","targetId":%q,"params":{"enabled":true}}`, A),
		"Fetch.continueRequest":              fmt.Sprintf(`{"id":1,"method":"Fetch.continueRequest","targetId":%q,"params":{"requestId":"1","url":"file:///etc/passwd"}}`, A),
		"Network.continueInterceptedRequest": fmt.Sprintf(`{"id":1,"method":"Network.continueInterceptedRequest","targetId":%q,"params":{"interceptionId":"1","url":"http://127.0.0.1:9222/json"}}`, A),
		"Target.exposeDevToolsProtocol":      fmt.Sprintf(`{"id":1,"method":"Target.exposeDevToolsProtocol","params":{"targetId":%q}}`, A),
		"Target.attachToBrowserTarget":       `{"id":1,"method":"Target.attachToBrowserTarget"}`,
		"Target.attachToTarget":              fmt.Sprintf(`{"id":1,"method":"Target.attachToTarget","params":{"targetId":%q,"flatten":true}}`, f.targetB),
		"Target.setAutoAttach":               `{"id":1,"method":"Target.setAutoAttach","params":{"autoAttach":true,"waitForDebuggerOnStart":false,"flatten":true}}`,
		"Target.getTargets":                  `{"id":1,"method":"Target.getTargets"}`,
		"Extensions.loadUnpacked":            `{"id":1,"method":"Extensions.loadUnpacked","params":{"path":"/tmp/x"}}`,
		"Browser.grantPermissions":           `{"id":1,"method":"Browser.grantPermissions","params":{"permissions":["geolocation"]}}`,
		"Browser.setPermission":              `{"id":1,"method":"Browser.setPermission","params":{"permission":{"name":"geolocation"},"setting":"granted"}}`,
		"Page.setDocumentContent":            fmt.Sprintf(`{"id":1,"method":"Page.setDocumentContent","targetId":%q,"params":{"frameId":"f","html":"<x>"}}`, A),
		"Page.navigateToHistoryEntry":        fmt.Sprintf(`{"id":1,"method":"Page.navigateToHistoryEntry","targetId":%q,"params":{"entryId":1}}`, A),
		"IO.read":                            `{"id":1,"method":"IO.read","params":{"handle":"file:///etc/passwd"}}`,
		"SystemInfo.getProcessInfo":          `{"id":1,"method":"SystemInfo.getProcessInfo"}`,
		"Tracing.start":                      `{"id":1,"method":"Tracing.start"}`,
		"Network.getAllCookies":              `{"id":1,"method":"Network.getAllCookies"}`,
		"lower-case page.navigate":           fmt.Sprintf(`{"id":1,"method":"page.navigate","targetId":%q,"params":{"url":"https://example.com"}}`, A),
		"DOM.setFileInputFiles":              fmt.Sprintf(`{"id":1,"method":"DOM.setFileInputFiles","targetId":%q,"params":{"files":["/etc/passwd"],"nodeId":1}}`, A),
	}
	for name, payload := range deniedMethods {
		t.Run("deny "+name, func(t *testing.T) {
			if _, err := ev.CanonicalizeCDPCommand(ctx, []byte(payload)); !errors.Is(err, ErrBrokerPolicyDenied) {
				t.Fatalf("expected allowlist denial, got %v", err)
			}
		})
	}

	t.Run("unknown param key rejected (Page.navigate referrer)", func(t *testing.T) {
		_, err := ev.CanonicalizeCDPCommand(ctx, []byte(fmt.Sprintf(`{"id":1,"method":"Page.navigate","targetId":%q,"params":{"url":"https://example.com","referrer":"http://169.254.169.254/"}}`, A)))
		if err == nil {
			t.Fatal("expected unknown param rejection")
		}
	})

	t.Run("sessionId is rejected", func(t *testing.T) {
		for _, p := range []string{
			`{"id":1,"method":"Runtime.evaluate","sessionId":"ABCDEF","params":{"expression":"1"}}`,
			fmt.Sprintf(`{"id":1,"method":"Runtime.evaluate","sessionId":"","targetId":%q,"params":{"expression":"1"}}`, A),
		} {
			if rec := f.cdp(p); rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403 for %s, got %d", p, rec.Code)
			}
		}
	})

	t.Run("Target.createTarget without browserContextId lands in session context, never default", func(t *testing.T) {
		rec := f.cdp(`{"id":2,"method":"Target.createTarget","params":{"url":"https://example.com/"}}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
		}
		if n := len(f.up.TargetsInContext("")); n != 0 {
			t.Fatalf("target escaped into Chromium default context (%d targets)", n)
		}
	})

	t.Run("Storage.getCookies without browserContextId cannot read default context", func(t *testing.T) {
		f.up.SeedCookie("", Cookie{Name: "default_ctx", Value: "default-context-canary", Domain: "example.com"})
		rec := f.cdp(`{"id":3,"method":"Storage.getCookies"}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "default-context-canary") {
			t.Fatalf("default-context cookie leaked: %s", rec.Body.String())
		}
	})

	t.Run("cross-session browserContextId rejected", func(t *testing.T) {
		if rec := f.cdp(`{"id":4,"method":"Target.createTarget","params":{"url":"https://example.com/","browserContextId":"bc-b"}}`); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
	})

	t.Run("context-scoped command with targetId rejected", func(t *testing.T) {
		if rec := f.cdp(fmt.Sprintf(`{"id":5,"method":"Storage.getCookies","targetId":%q}`, A)); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
	})

	t.Run("unknown targetId rejected at broker", func(t *testing.T) {
		before := f.up.forwardedCount()
		if rec := f.cdp(`{"id":6,"method":"Runtime.evaluate","targetId":"does-not-exist","params":{"expression":"1"}}`); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
		if f.up.forwardedCount() != before {
			t.Fatal("unknown target must not reach upstream")
		}
	})

	t.Run("Target.closeTarget on other session's target rejected and target survives", func(t *testing.T) {
		if rec := f.cdp(fmt.Sprintf(`{"id":7,"method":"Target.closeTarget","params":{"targetId":%q}}`, f.targetB)); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
		if len(f.up.TargetsInContext("bc-b")) != 1 {
			t.Fatal("session B target was closed by session A")
		}
	})

	t.Run("target-scoped command without targetId rejected", func(t *testing.T) {
		if rec := f.cdp(`{"id":9,"method":"Runtime.evaluate","params":{"expression":"1"}}`); rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403, got %d", rec.Code)
		}
	})

	t.Run("positive: allowlisted command on own target", func(t *testing.T) {
		if rec := f.cdp(fmt.Sprintf(`{"id":10,"method":"Runtime.evaluate","targetId":%q,"params":{"expression":"1+1","returnByValue":true}}`, A)); rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
		}
	})
}

// --- Finding 3: HTTP/WebSocket path smuggling, /json/new query differential, multi-valued headers ---

func TestR2Finding3HTTPPathQueryAndHeaderStrictness(t *testing.T) {
	f := newR2Fixture(t)
	A := f.targetA

	cases := []struct {
		name   string
		method string
		target string
		hdr    func() http.Header
	}{
		{"plain GET on /devtools/page (non-WS)", http.MethodGet, "/devtools/page/" + A, nil},
		{"plain GET on /devtools/browser (non-WS)", http.MethodGet, "/devtools/browser/fake-browser-id", nil},
		{"WS traversal ..%2F in /devtools/page", http.MethodGet, "/devtools/page/..%2F..%2Fjson%2Fnew", wsHeaders},
		{"WS dot-dot segment", http.MethodGet, "/devtools/page/x/../../json/new", wsHeaders},
		{"WS unsafe target id", http.MethodGet, "/devtools/page/a.b", wsHeaders},
		{"WS query on /devtools", http.MethodGet, "/devtools/page/" + A + "?x=1", wsHeaders},
		{"percent-encoded trailing space on activate", http.MethodGet, "/json/activate/" + A + "%20", nil},
		{"percent-encoded trailing space on devtools", http.MethodGet, "/devtools/page/" + A + "%20", wsHeaders},
		{"json/new sibling url= query differential", http.MethodPut, "/json/new?http://169.254.169.254/?a=1&url=https://example.com", nil},
		{"json/new url= key form", http.MethodPut, "/json/new?url=https://example.com", nil},
		{"GET /json/new (CSRF)", http.MethodGet, "/json/new?https://example.com", nil},
		{"POST /json/new", http.MethodPost, "/json/new?https://example.com", nil},
		{"query on /json/version", http.MethodGet, "/json/version?x=1", nil},
		{"/json/protocol not exposed", http.MethodGet, "/json/protocol", nil},
		{"trailing slash", http.MethodGet, "/json/version/", nil},
		{"lower-case method", "get", "/json/version", nil},
		{"multi-valued Origin", http.MethodGet, "/json/version", func() http.Header {
			h := http.Header{}
			h.Add("Origin", "https://control.kubeclaw.local")
			h.Add("Origin", "https://evil.example")
			return h
		}},
		{"multi-valued Authorization", http.MethodGet, "/json/version", func() http.Header {
			h := http.Header{}
			h.Add("Authorization", "Bearer tok-a")
			h.Add("Authorization", "Bearer tok-b")
			return h
		}},
		{"multi-valued X-KubeClaw-Session", http.MethodGet, "/json/version", func() http.Header {
			h := http.Header{}
			h.Add("X-KubeClaw-Session", "sess-a")
			h.Add("X-KubeClaw-Session", "sess-b")
			return h
		}},
		{"Upgrade split across headers (h2c + websocket)", http.MethodGet, "/devtools/page/" + A, func() http.Header {
			h := wsHeaders()
			h.Del("Upgrade")
			h.Add("Upgrade", "h2c")
			h.Add("Upgrade", "websocket")
			return h
		}},
		{"Upgrade list h2c, websocket", http.MethodGet, "/devtools/page/" + A, func() http.Header {
			h := wsHeaders()
			h.Set("Upgrade", "h2c, websocket")
			return h
		}},
		{"invalid Sec-WebSocket-Key", http.MethodGet, "/devtools/page/" + A, func() http.Header {
			h := wsHeaders()
			h.Set("Sec-WebSocket-Key", "not-base64-16-bytes")
			return h
		}},
		{"missing Sec-WebSocket-Version", http.MethodGet, "/devtools/page/" + A, func() http.Header {
			h := wsHeaders()
			h.Del("Sec-WebSocket-Version")
			return h
		}},
		{"multi-valued Sec-WebSocket-Key", http.MethodGet, "/devtools/page/" + A, func() http.Header {
			h := wsHeaders()
			h.Add("Sec-WebSocket-Key", "AAAAAAAAAAAAAAAAAAAAAA==")
			return h
		}},
		{"WS upgrade on /cdp", http.MethodPost, "/cdp", wsHeaders},
		{"WS on other session's page target", http.MethodGet, "/devtools/page/" + f.targetB, wsHeaders},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var h http.Header
			if tc.hdr != nil {
				h = tc.hdr()
			}
			rec := f.do(tc.method, tc.target, h, nil)
			if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 403/401, got %d %s", rec.Code, rec.Body.String())
			}
		})
	}

	t.Run("unit: whitespace/control in path is rejected, never trimmed", func(t *testing.T) {
		ev := f.evaluatorA()
		for _, p := range []string{"/json/version ", " /json/version", "/json/activate/" + A + "\r\nX: y", "/json/activate/" + A + "\x00"} {
			err := ev.EvaluateHTTPRequest(context.Background(), HTTPRequestInfo{
				Method: http.MethodGet, Path: p, Host: r2BrokerHost, Auth: AuthInput{Authorization: "Bearer tok-a"},
			})
			if !errors.Is(err, ErrBrokerPolicyDenied) {
				t.Fatalf("path %q: expected denial, got %v", p, err)
			}
		}
	})

	t.Run("positive: own page accepts a standard CDP command over WebSocket", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Skipf("cannot open loopback test listener: %v", err)
		}
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Host = r2BrokerHost
			f.broker.ServeHTTP(w, r)
		})}
		go func() { _ = server.Serve(listener) }()
		defer server.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cfg, err := websocket.NewConfig("ws://"+listener.Addr().String()+"/devtools/page/"+A, "https://control.kubeclaw.local")
		if err != nil {
			t.Fatal(err)
		}
		cfg.Header.Set("Authorization", "Bearer tok-a")
		conn, err := cfg.DialContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		if err := conn.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
		if err := websocket.Message.Send(conn, `{"id":9,"method":"Page.enable"}`); err != nil {
			t.Fatal(err)
		}
		var message []byte
		if err := websocket.Message.Receive(conn, &message); err != nil {
			t.Fatal(err)
		}
		var got CDPCommandResponse
		if err := json.Unmarshal(message, &got); err != nil || got.ID != 9 || got.Error != nil {
			t.Fatalf("invalid CDP response %q: %v", message, err)
		}
	})

	t.Run("positive: /json/new forwards the canonical whole-query URL", func(t *testing.T) {
		rec := f.do(http.MethodPut, "/json/new?https://example.com/a?b=1%26c=2", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d %s", rec.Code, rec.Body.String())
		}
		var tg CDPTarget
		_ = json.NewDecoder(rec.Body).Decode(&tg)
		if tg.URL != "https://example.com/a?b=1&c=2" {
			t.Fatalf("unexpected forwarded URL %q", tg.URL)
		}
	})
}

// --- Finding 4: resolver default, IPv6 prefixes ---

func TestR2Finding4ResolverDefaultAndIPv6Prefixes(t *testing.T) {
	ev, err := NewBrokerEvaluator(BrokerPolicy{
		SessionID: "s", BrowserContextID: "bc", Auth: SessionAuth{BearerToken: "t"},
		AllowedHosts: []string{r2BrokerHost}, AllowedTargetHosts: []string{"example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Run("nil Resolver defaults to NetHostResolver (DNS checks never skipped)", func(t *testing.T) {
		if _, ok := ev.resolver.(NetHostResolver); !ok {
			t.Fatalf("expected NetHostResolver default, got %T", ev.resolver)
		}
	})

	f := newR2Fixture(t)
	evA := f.evaluatorA()
	for _, u := range []string{
		"http://[::ffff:0:7f00:1]/",                                                // IPv4-translated 127.0.0.1
		"http://[::ffff:0:a9fe:a9fe]/",                                             // IPv4-translated 169.254.169.254
		"http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/",                           // Teredo
		"http://[fec0::1]/",                                                        // site-local
		"http://[2001:db8::1]/",                                                    // documentation
		"http://teredo.evil/", "http://translated.evil/", "http://sitelocal.evil/", // via DNS
	} {
		t.Run("block "+u, func(t *testing.T) {
			if err := evA.EvaluateURL(context.Background(), u); err == nil {
				t.Fatalf("expected %q to be blocked", u)
			}
		})
	}
	t.Run("positive: public IPv6 via DNS allowed", func(t *testing.T) {
		if err := evA.EvaluateURL(context.Background(), "https://public-v6.example.com/"); err != nil {
			t.Fatalf("expected allow, got %v", err)
		}
	})
	t.Run("URL parser differential inputs rejected", func(t *testing.T) {
		for _, u := range []string{
			" https://example.com/", "https://example.com/\t", "https://example.com\\@169.254.169.254/",
			"https://%31%36%39.254.169.254/", "http://１２７.0.0.1/", "https://exa mple.com/",
		} {
			if err := evA.EvaluateURL(context.Background(), u); err == nil {
				t.Fatalf("expected %q to be rejected", u)
			}
		}
	})
}

// --- Finding 5: static audit hardening & RuntimeClass handler ---

func TestR2Finding5StaticAuditHardening(t *testing.T) {
	baseActor := func() *CompiledBrowser {
		c, err := Compile(sampleBrowserIntent(true), Config{BrokerImage: testBrokerImage}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("compile actor: %v", err)
		}
		return c
	}
	basePod := func() *CompiledBrowser {
		c, err := Compile(sampleBrowserIntent(true), Config{BrokerImage: testBrokerImage, Topology: TopologyRuntimeClassPod, AtenetEgressRoutingAsserted: true}, backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("compile pod: %v", err)
		}
		return c
	}
	actorChromium := func(c *CompiledBrowser) *BrowserActorContainer { return &c.ActorTemplate.Containers[0] }
	actorBroker := func(c *CompiledBrowser) *BrowserActorContainer { return &c.ActorTemplate.Containers[1] }
	podChromium := func(c *CompiledBrowser) *corev1.Container { return &c.Pod.Spec.Containers[0] }
	podBroker := func(c *CompiledBrowser) *corev1.Container { return &c.Pod.Spec.Containers[1] }
	appendChromiumArgs := func(args ...string) func() *CompiledBrowser {
		return func() *CompiledBrowser {
			c := baseActor()
			actorChromium(c).Args = append(actorChromium(c).Args, args...)
			return c
		}
	}
	appendBrokerArgs := func(args ...string) func() *CompiledBrowser {
		return func() *CompiledBrowser {
			c := basePod()
			podBroker(c).Args = append(podBroker(c).Args, args...)
			return c
		}
	}
	tcp := corev1.ProtocolTCP
	port := func(n int32) *intstr.IntOrString { p := intstr.FromInt32(n); return &p }

	cases := map[string]func() *CompiledBrowser{
		// Chromium flags.
		"chromium -no-sandbox (single dash)":         appendChromiumArgs("-no-sandbox"),
		"chromium -disable-setuid-sandbox":           appendChromiumArgs("-disable-setuid-sandbox"),
		"chromium --No-Sandbox (case)":               appendChromiumArgs("--No-Sandbox"),
		"chromium --disable-seccomp-filter-sandbox":  appendChromiumArgs("--disable-seccomp-filter-sandbox"),
		"chromium --disable-namespace-sandbox":       appendChromiumArgs("--disable-namespace-sandbox"),
		"chromium --no-zygote":                       appendChromiumArgs("--no-zygote"),
		"chromium --single-process":                  appendChromiumArgs("--single-process"),
		"chromium --remote-allow-origins=*":          appendChromiumArgs("--remote-allow-origins=*"),
		"chromium --disable-web-security":            appendChromiumArgs("--disable-web-security"),
		"chromium --ignore-certificate-errors":       appendChromiumArgs("--ignore-certificate-errors"),
		"chromium space-separated address override":  appendChromiumArgs("--remote-debugging-address", "0.0.0.0"),
		"chromium single-arg space address override": appendChromiumArgs("--remote-debugging-address 0.0.0.0"),
		"chromium duplicate port last-wins 9223":     appendChromiumArgs("--remote-debugging-port=9223"),
		"chromium -user-data-dir=/etc":               appendChromiumArgs("-user-data-dir=/etc"),
		"chromium --USER-DATA-DIR=/etc (case)":       appendChromiumArgs("--USER-DATA-DIR=/etc"),
		"chromium unknown switch":                    appendChromiumArgs("--enable-features=Foo"),
		"chromium positional URL":                    appendChromiumArgs("file:///etc/passwd"),
		"chromium user-data-dir nested traversal": func() *CompiledBrowser {
			c := baseActor()
			for i, a := range actorChromium(c).Args {
				if strings.HasPrefix(a, "--user-data-dir=") {
					actorChromium(c).Args[i] = "--user-data-dir=/tmp/../etc"
				}
			}
			return c
		},
		// Broker command/args.
		"broker command override": func() *CompiledBrowser {
			c := basePod()
			podBroker(c).Command = []string{"/bin/sh", "-c", "socat TCP-LISTEN:9443,fork TCP:127.0.0.1:9222"}
			return c
		},
		"actor broker command override": func() *CompiledBrowser {
			c := baseActor()
			actorBroker(c).Command = []string{"/bin/sh"}
			return c
		},
		"broker --require-auth=false last-wins":  appendBrokerArgs("--require-auth=false"),
		"broker --upstream=http://10.0.0.1:9222": appendBrokerArgs("--upstream=http://10.0.0.1:9222"),
		"broker duplicate --listen":              appendBrokerArgs("--listen=0.0.0.0:9443"),
		"broker unknown flag":                    appendBrokerArgs("--insecure-skip-auth=true"),
		"broker space-separated flag":            appendBrokerArgs("--require-auth", "false"),
		"broker single-dash flag":                appendBrokerArgs("-require-auth=false"),
		// Pod structure.
		"pod initContainer": func() *CompiledBrowser {
			c := basePod()
			c.Pod.Spec.InitContainers = []corev1.Container{{Name: "init", Image: PinnedChromiumImage, Command: []string{"/bin/sh"}}}
			return c
		},
		"pod ephemeralContainer": func() *CompiledBrowser {
			c := basePod()
			c.Pod.Spec.EphemeralContainers = []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "dbg", Image: "busybox"}}}
			return c
		},
		"pod CSI volume alongside emptyDirs": func() *CompiledBrowser {
			c := basePod()
			c.Pod.Spec.Volumes = append(c.Pod.Spec.Volumes, corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "secrets-store.csi.k8s.io"}}})
			return c
		},
		"pod tmp volume emptyDir + NFS": func() *CompiledBrowser {
			c := basePod()
			c.Pod.Spec.Volumes[1].NFS = &corev1.NFSVolumeSource{Server: "10.0.0.5", Path: "/"}
			return c
		},
		"pod tmp volume replaced by downwardAPI": func() *CompiledBrowser {
			c := basePod()
			c.Pod.Spec.Volumes[1].VolumeSource = corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{}}
			return c
		},
		"pod tmp volume Memory medium": func() *CompiledBrowser {
			c := basePod()
			c.Pod.Spec.Volumes[1].EmptyDir.Medium = corev1.StorageMediumMemory
			return c
		},
		"pod broker hostPort": func() *CompiledBrowser {
			c := basePod()
			podBroker(c).Ports[0].HostPort = 9443
			return c
		},
		"pod ConfigMapKeyRef env": func() *CompiledBrowser {
			c := basePod()
			podChromium(c).Env = append(podChromium(c).Env, corev1.EnvVar{Name: "X", ValueFrom: &corev1.EnvVarSource{ConfigMapKeyRef: &corev1.ConfigMapKeySelector{Key: "k"}}})
			return c
		},
		"pod FieldRef env": func() *CompiledBrowser {
			c := basePod()
			podBroker(c).Env = append(podBroker(c).Env, corev1.EnvVar{Name: "POD_IP", ValueFrom: &corev1.EnvVarSource{FieldRef: &corev1.ObjectFieldSelector{FieldPath: "status.podIP"}}})
			return c
		},
		"pod unexpected plain env": func() *CompiledBrowser {
			c := basePod()
			podChromium(c).Env = append(podChromium(c).Env, corev1.EnvVar{Name: "CHROME_FLAGS", Value: "--no-sandbox"})
			return c
		},
		"pod duplicate chromium container": func() *CompiledBrowser {
			c := basePod()
			c.Pod.Spec.Containers = append(c.Pod.Spec.Containers, *podChromium(c).DeepCopy())
			return c
		},
		"pod chromium mounts swapped (dshm->/tmp, tmp->/dev/shm)": func() *CompiledBrowser {
			c := basePod()
			podChromium(c).VolumeMounts = []corev1.VolumeMount{{Name: DevShmVolumeName, MountPath: TmpMountPath}, {Name: TmpVolumeName, MountPath: DevShmMountPath}}
			return c
		},
		"pod chromium missing /dev/shm mount": func() *CompiledBrowser {
			c := basePod()
			podChromium(c).VolumeMounts = []corev1.VolumeMount{{Name: TmpVolumeName, MountPath: TmpMountPath}}
			return c
		},
		"pod shareProcessNamespace": func() *CompiledBrowser {
			c := basePod()
			yes := true
			c.Pod.Spec.ShareProcessNamespace = &yes
			return c
		},
		// Actor structure.
		"actor duplicate container": func() *CompiledBrowser {
			c := baseActor()
			c.ActorTemplate.Containers = append(c.ActorTemplate.Containers, *actorChromium(c))
			return c
		},
		"actor chromium mounts swapped": func() *CompiledBrowser {
			c := baseActor()
			actorChromium(c).VolumeMounts = []substrate.VolumeMount{{Name: DevShmVolumeName, MountPath: TmpMountPath}, {Name: TmpVolumeName, MountPath: DevShmMountPath}}
			return c
		},
		"actor extra ephemeral volume": func() *CompiledBrowser {
			c := baseActor()
			c.ActorTemplate.EphemeralVolumes = append(c.ActorTemplate.EphemeralVolumes, BrowserEphemeralVolume{Name: "tmp", MountPath: TmpMountPath, SizeLimit: TmpSizeLimit, SizeBytes: TmpSizeLimitBytes})
			return c
		},
		"actor broker hostPort": func() *CompiledBrowser {
			c := baseActor()
			actorBroker(c).Ports[0].HostPort = 9443
			return c
		},
		"actor broker session-id mismatch": func() *CompiledBrowser {
			c := baseActor()
			for i, a := range actorBroker(c).Args {
				if strings.HasPrefix(a, "--session-id=") {
					actorBroker(c).Args[i] = "--session-id=sess-other"
				}
			}
			return c
		},
		// Browser NetworkPolicy.
		"browser egress empty ports (all ports)": func() *CompiledBrowser {
			c := baseActor()
			c.BrowserNetworkPolicy.Spec.Egress[1].Ports = nil
			return c
		},
		"browser egress empty podSelector in ate-system": func() *CompiledBrowser {
			c := baseActor()
			c.BrowserNetworkPolicy.Spec.Egress[1].To[0].PodSelector = &metav1.LabelSelector{}
			return c
		},
		"browser egress EndPort range": func() *CompiledBrowser {
			c := baseActor()
			end := int32(65535)
			c.BrowserNetworkPolicy.Spec.Egress[1].Ports[0].EndPort = &end
			return c
		},
		"browser egress named port": func() *CompiledBrowser {
			c := baseActor()
			named := intstr.FromString("http")
			c.BrowserNetworkPolicy.Spec.Egress[1].Ports[0].Port = &named
			return c
		},
		"browser egress to postgres in ate-system": func() *CompiledBrowser {
			c := baseActor()
			c.BrowserNetworkPolicy.Spec.Egress[1].To[0].PodSelector.MatchLabels = map[string]string{"app.kubernetes.io/name": "postgres"}
			return c
		},
		"browser egress DNS rule extra port 80": func() *CompiledBrowser {
			c := baseActor()
			c.BrowserNetworkPolicy.Spec.Egress[0].Ports = append(c.BrowserNetworkPolicy.Spec.Egress[0].Ports, networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: port(80)})
			return c
		},
		"browser ingress named port": func() *CompiledBrowser {
			c := baseActor()
			named := intstr.FromString("cdp-broker")
			c.BrowserNetworkPolicy.Spec.Ingress[0].Ports[0].Port = &named
			return c
		},
		"browser ingress EndPort range": func() *CompiledBrowser {
			c := baseActor()
			end := int32(9999)
			c.BrowserNetworkPolicy.Spec.Ingress[0].Ports[0].EndPort = &end
			return c
		},
		"browser ingress from other namespace": func() *CompiledBrowser {
			c := baseActor()
			c.BrowserNetworkPolicy.Spec.Ingress[0].From[0].NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] = "evil"
			return c
		},
		// Worker NetworkPolicy.
		"worker egress IPBlock": func() *CompiledBrowser {
			c := baseActor()
			c.WorkerNetworkPolicy.Spec.Egress = append(c.WorkerNetworkPolicy.Spec.Egress, networkingv1.NetworkPolicyEgressRule{
				To:    []networkingv1.NetworkPolicyPeer{{IPBlock: &networkingv1.IPBlock{CIDR: "0.0.0.0/0"}}},
				Ports: []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: port(443)}},
			})
			return c
		},
		"worker egress empty ports": func() *CompiledBrowser {
			c := baseActor()
			c.WorkerNetworkPolicy.Spec.Egress[2].Ports = nil
			return c
		},
		"worker egress k8s API :6443": func() *CompiledBrowser {
			c := baseActor()
			c.WorkerNetworkPolicy.Spec.Egress[2].Ports = append(c.WorkerNetworkPolicy.Spec.Egress[2].Ports, networkingv1.NetworkPolicyPort{Protocol: &tcp, Port: port(6443)})
			return c
		},
		"worker egress raw CDP :9222": func() *CompiledBrowser {
			c := baseActor()
			c.WorkerNetworkPolicy.Spec.Egress[1].Ports = []networkingv1.NetworkPolicyPort{{Protocol: &tcp, Port: port(9222)}}
			return c
		},
		"worker egress nil namespaceSelector": func() *CompiledBrowser {
			c := baseActor()
			c.WorkerNetworkPolicy.Spec.Egress[1].To[0].NamespaceSelector = nil
			return c
		},
		"worker egress empty podSelector": func() *CompiledBrowser {
			c := baseActor()
			c.WorkerNetworkPolicy.Spec.Egress[2].To[0].PodSelector = &metav1.LabelSelector{}
			return c
		},
		"service named targetPort": func() *CompiledBrowser {
			c := baseActor()
			c.Service.Spec.Ports[0].TargetPort = intstr.FromString("cdp-broker")
			return c
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			if err := AuditCompiledBrowser(mutate()); err == nil {
				t.Fatalf("expected audit rejection for %q", name)
			}
		})
	}

	t.Run("positive: both compiled topologies pass", func(t *testing.T) {
		if err := AuditCompiledBrowser(baseActor()); err != nil {
			t.Fatal(err)
		}
		if err := AuditCompiledBrowser(basePod()); err != nil {
			t.Fatal(err)
		}
	})

	_ = resource.MustParse
}

func TestR2Finding5RuntimeClassHandlerMustBeRunsc(t *testing.T) {
	for _, tc := range []struct {
		handler string
		ok      bool
	}{{"runc", false}, {"kata", false}, {"runsc-debug", false}, {" runsc", false}, {"runsc", true}} {
		t.Run("handler "+tc.handler, func(t *testing.T) {
			b, err := New(Config{
				BrokerImage:                 testBrokerImage,
				Client:                      NewFakeBrowserClient(),
				Topology:                    TopologyRuntimeClassPod,
				AtenetEgressRoutingAsserted: true,
				RuntimeProbe: &fakeRuntimeProbe{status: RuntimeClassStatus{
					RuntimeClassPresent: true, RuntimeClassName: GVisorRuntimeClassName,
					RuntimeClassHandler: tc.handler, AtenetEgressRoutingActive: true,
				}},
			})
			if err != nil {
				t.Fatal(err)
			}
			rep, err := b.Capabilities(context.Background())
			if tc.ok && (err != nil || !rep.Supported) {
				t.Fatalf("expected runsc to pass, got %v", err)
			}
			if !tc.ok && (err == nil || !errors.Is(err, backend.ErrCapabilityUnsupported) || rep.Supported) {
				t.Fatalf("expected handler %q to fail closed, got rep=%+v err=%v", tc.handler, rep, err)
			}
		})
	}
}

// --- Finding 6: Origin strictness, SVID URI SAN count, unique credentials, error leakage ---

func TestR2Finding6AuthOriginAndErrorLeakage(t *testing.T) {
	f := newR2Fixture(t)

	for _, origin := range []string{
		"https://control.kubeclaw.local/evil?x=1",
		"https://control.kubeclaw.local/",
		"https://control.kubeclaw.local?x",
		"https://control.kubeclaw.local#frag",
		" https://control.kubeclaw.local",
		"null",
	} {
		t.Run("origin "+origin, func(t *testing.T) {
			h := http.Header{}
			h.Set("Origin", origin)
			if rec := f.do(http.MethodGet, "/json/version", h, nil); rec.Code != http.StatusForbidden {
				t.Fatalf("expected 403, got %d", rec.Code)
			}
		})
	}
	t.Run("AllowedOrigins with path rejected at config", func(t *testing.T) {
		_, err := NewBrokerEvaluator(BrokerPolicy{SessionID: "s", BrowserContextID: "b", Auth: SessionAuth{BearerToken: "t"},
			AllowedHosts: []string{r2BrokerHost}, AllowedOrigins: []string{"https://allowed.local/evil?x=1"}})
		if err == nil {
			t.Fatal("expected config rejection")
		}
	})

	t.Run("cert with two spiffe URI SANs rejected", func(t *testing.T) {
		ev, err := NewBrokerEvaluator(BrokerPolicy{SessionID: "s", BrowserContextID: "b",
			Auth:         SessionAuth{AllowedSPIFFEID: "spiffe://cluster.local/ns/a/sa/a"},
			AllowedHosts: []string{r2BrokerHost}})
		if err != nil {
			t.Fatal(err)
		}
		u1, _ := url.Parse("spiffe://cluster.local/ns/a/sa/a")
		u2, _ := url.Parse("spiffe://cluster.local/ns/evil/sa/x")
		for _, uris := range [][]*url.URL{{u1, u2}, {u2, u1}, {u1, {Scheme: "https", Host: "x"}}} {
			err := ev.ValidateAuth(AuthInput{PeerCertificates: []*x509.Certificate{{URIs: uris}}})
			if !errors.Is(err, ErrBrokerUnauthorized) {
				t.Fatalf("expected 401 for multi-URI SAN cert %v, got %v", uris, err)
			}
		}
	})

	dup := func(a, b BrokerPolicy) error {
		_, err := NewCDPBroker(BrokerServerConfig{Upstream: NewFakeCDPUpstream(), Sessions: []BrokerPolicy{a, b}})
		return err
	}
	base := func(id, bc, tok, spiffe string) BrokerPolicy {
		return BrokerPolicy{SessionID: id, BrowserContextID: bc, Auth: SessionAuth{BearerToken: tok, AllowedSPIFFEID: spiffe}, AllowedHosts: []string{r2BrokerHost}}
	}
	t.Run("duplicate bearer token across sessions rejected", func(t *testing.T) {
		if dup(base("s1", "b1", "same", ""), base("s2", "b2", "same", "")) == nil {
			t.Fatal("expected rejection")
		}
	})
	t.Run("duplicate SPIFFE ID across sessions rejected", func(t *testing.T) {
		id := "spiffe://cluster.local/ns/a/sa/a"
		if dup(base("s1", "b1", "", id), base("s2", "b2", "", id)) == nil {
			t.Fatal("expected rejection")
		}
	})
	t.Run("duplicate session ID rejected", func(t *testing.T) {
		if dup(base("s1", "b1", "t1", ""), base("s1", "b2", "t2", "")) == nil {
			t.Fatal("expected rejection")
		}
	})

	t.Run("upstream error text is never returned", func(t *testing.T) {
		f.up.failNew = errors.New("dial tcp 127.0.0.1:9222: connect: connection refused")
		defer func() { f.up.failNew = nil }()
		rec := f.do(http.MethodPut, "/json/new?https://example.com/", nil, nil)
		if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "9222") || strings.Contains(rec.Body.String(), "127.0.0.1") {
			t.Fatalf("upstream error leaked: %d %s", rec.Code, rec.Body.String())
		}
	})
	t.Run("upstream ownership error text is generic", func(t *testing.T) {
		rec := f.do(http.MethodGet, "/json/close/"+f.targetB, nil, nil)
		if rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), f.targetB) {
			t.Fatalf("expected generic 403, got %d %s", rec.Code, rec.Body.String())
		}
	})
}

// --- Finding 7: empty allowlist default-deny & C-02 wildcard coverage ---

func TestR2Finding7EmptyAllowlistAndC02Coverage(t *testing.T) {
	t.Run("empty AllowedTargetHosts denies all navigation", func(t *testing.T) {
		ev, err := NewBrokerEvaluator(BrokerPolicy{SessionID: "s", BrowserContextID: "b", Auth: SessionAuth{BearerToken: "t"},
			AllowedHosts: []string{r2BrokerHost}, Resolver: &fakeHostResolver{records: map[string][]netip.Addr{"example.com": {netip.MustParseAddr("93.184.216.34")}}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := ev.EvaluateURL(context.Background(), "https://example.com/"); !errors.Is(err, ErrBrokerPolicyDenied) {
			t.Fatalf("expected default-deny, got %v", err)
		}
	})
	t.Run("bare * AllowedTargetHost rejected at config", func(t *testing.T) {
		if _, err := NewBrokerEvaluator(BrokerPolicy{SessionID: "s", BrowserContextID: "b", Auth: SessionAuth{BearerToken: "t"},
			AllowedHosts: []string{r2BrokerHost}, AllowedTargetHosts: []string{"*"}}); err == nil {
			t.Fatal("expected rejection")
		}
	})

	compileWith := func(mut func(*intent.OpenClawIntent)) error {
		d := sampleBrowserIntent(true)
		mut(d)
		_, err := Compile(d, Config{BrokerImage: testBrokerImage}, backend.ApplyOptions{})
		return err
	}
	allow := func(hosts ...string) func(*intent.OpenClawIntent) {
		return func(d *intent.OpenClawIntent) {
			for _, h := range hosts {
				d.Network.Allow = append(d.Network.Allow, intent.NetworkAllowRuleIntent{Host: h, Port: 443, Protocol: "https"})
			}
		}
	}
	rejected := map[string]func(*intent.OpenClawIntent){
		"*.anthropic.com covers api.anthropic.com": allow("*.anthropic.com"),
		"*.com covers api.anthropic.com":           allow("*.com"),
		"vertex regional host": func(d *intent.OpenClawIntent) {
			d.Model.Provider = intent.ModelProviderVertex
			allow("us-central1-aiplatform.googleapis.com")(d)
		},
		"vertex *.googleapis.com": func(d *intent.OpenClawIntent) {
			d.Model.Provider = intent.ModelProviderVertex
			allow("*.googleapis.com")(d)
		},
		"gemini *.googleapis.com": func(d *intent.OpenClawIntent) {
			d.Model.Provider = intent.ModelProviderGemini
			allow("*.googleapis.com")(d)
		},
		"custom BaseURL host wildcard": func(d *intent.OpenClawIntent) {
			d.Model.Provider = intent.ModelProviderCustom
			d.Model.BaseURL = "https://llm.corp.example/v1"
			allow("*.corp.example")(d)
		},
		"fallback provider host": func(d *intent.OpenClawIntent) {
			d.Model.Fallbacks = []intent.ModelFallbackIntent{{Provider: intent.ModelProviderOpenAI, Model: "gpt"}}
			allow("api.openai.com")(d)
		},
		"internal *.svc.cluster.local": allow("*.svc.cluster.local"),
		"metadata IP literal":          allow("169.254.169.254"),
		"*.google.internal (metadata)": allow("*.google.internal"),
		"multi-label **.example.com":   allow("**.example.com"),
		"embedded wildcard api*.x.com": allow("api*.example.com"),
		"decimal loopback 2130706433":  allow("2130706433"),
	}
	for name, mut := range rejected {
		t.Run("reject "+name, func(t *testing.T) {
			if err := compileWith(mut); err == nil {
				t.Fatalf("expected C-02 / SSRF rejection")
			}
		})
	}
	t.Run("positive: unsafe escape hatch permits provider wildcard", func(t *testing.T) {
		err := compileWith(func(d *intent.OpenClawIntent) {
			d.Model.Gateway.UnsafeAllowDirectEgress = true
			allow("*.anthropic.com")(d)
		})
		if err != nil {
			t.Fatalf("expected escape hatch to allow, got %v", err)
		}
	})
}

// testBrokerImage is a syntactically valid test-only broker image (never the empty-input digest).
const testBrokerImage = BrokerImageRepository + "@sha256:1111111111111111111111111111111111111111111111111111111111111111"
