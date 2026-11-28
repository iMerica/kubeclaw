package tools

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// versionMsgID and provisionContextMsgID are reserved CDP ids for the broker's own calls on
	// a fresh pipe; both complete before any client message is relayed.
	versionMsgID          = 2147480000
	provisionContextMsgID = 2147480001

	// maxProvisionFrames bounds how many upstream messages are skipped while waiting for a
	// broker-internal response.
	maxProvisionFrames = 256

	// brokerBrowserPath is the only WebSocket path the broker serves in pipe mode.
	brokerBrowserPath = "/devtools/browser/kubeclaw"
)

// NewBrokerToken generates a cryptographically random per-session bearer token
// for the :9443 CDP Broker.
func NewBrokerToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate cdp broker session token: %w", err)
	}
	return "kc-cdp-" + hex.EncodeToString(raw[:]), nil
}

// CapabilityPathPrefix starts every broker URL in capability mode: /s/<capability>/...
const CapabilityPathPrefix = "/s/"

// capabilityRegex is the only accepted capability shape: 32 random bytes, hex, in the kc-ph-
// form the launcher accepts in cdpUrl. sbx placeholders are short mixed-case values, so the
// 64-hex form is distinct and RedactToolSecrets redacts it.
var capabilityRegex = regexp.MustCompile(`^kc-ph-[0-9a-f]{64}$`)

// NewBrokerCapability mints a per-workload URL capability (ADR-015). It is a bearer secret:
// never log it; RedactToolSecrets removes it.
func NewBrokerCapability() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate cdp broker capability: %w", err)
	}
	return "kc-ph-" + hex.EncodeToString(raw[:]), nil
}

// splitCapabilityPath splits an escaped request path of the form /s/<capability>/<rest> into
// the presented capability and the escaped remainder (always starting with "/"). ok is false
// when the prefix is absent or malformed.
func splitCapabilityPath(escaped string) (capability, rest string, ok bool) {
	if !strings.HasPrefix(escaped, CapabilityPathPrefix) {
		return "", "", false
	}
	tail := escaped[len(CapabilityPathPrefix):]
	i := strings.IndexByte(tail, '/')
	if i <= 0 {
		return "", "", false
	}
	return tail[:i], tail[i:], true
}

// BrowserVersionInfo is the subset of Browser.getVersion used for upstream identity checks.
type BrowserVersionInfo struct {
	Browser         string `json:"product"`
	Revision        string `json:"revision"`
	UserAgent       string `json:"userAgent"`
	ProtocolVersion string `json:"protocolVersion"`
}

// BrokerUpstream describes how the broker reaches the managed Chromium. There is no default:
// Chromium runs with --remote-debugging-pipe and has no TCP DevTools listener at all, and Dial
// must open a stream to the pipe of the container the Manager launched (a NUL-delimited CDP
// message stream, Chromium's pipe framing).
type BrokerUpstream struct {
	// Dial opens one stream to a fresh Chromium pipe session. The Manager binds it to
	// `docker exec -i <containerID> socat STDIO UNIX-CONNECT:/tmp/kubeclaw-<nonce>.sock`.
	Dial func(ctx context.Context) (net.Conn, error)

	// VerifyIdentity checks Browser.getVersion on every new pipe before anything is relayed.
	VerifyIdentity func(BrowserVersionInfo) error
}

// ExpectBrowserIdentity accepts only the browser build shipped in the pinned image digest
// (product, revision and protocol version as returned by Browser.getVersion over the pipe,
// captured live from DefaultBrowserImage). The stronger binding is the transport itself: a unix
// socket named by the launch nonce inside the container addressed by its immutable ID.
func ExpectBrowserIdentity() func(BrowserVersionInfo) error {
	return func(v BrowserVersionInfo) error {
		if v.Browser != PinnedBrowserProduct || v.Revision != PinnedBrowserRevision || v.ProtocolVersion != PinnedBrowserProtocol {
			return fmt.Errorf("%w: upstream build does not match the pinned headless-shell", ErrBrokerUpstreamIdentity)
		}
		return nil
	}
}

// ErrBrokerUpstreamIdentity is returned when the upstream is not the managed Chromium.
var ErrBrokerUpstreamIdentity = errors.New("cdp broker upstream identity mismatch")

// CDPBroker is an authenticated, policy-filtering WebSocket front for the managed Chromium's
// CDP pipe (ADR-012 / C-08). Each client WebSocket gets its own pipe, which the in-container
// launcher maps to a fresh Chromium process; only one client is served at a time.
type CDPBroker struct {
	evaluator    *BrokerEvaluator
	dialUpstream func(ctx context.Context) (net.Conn, error)
	verifyFn     func(BrowserVersionInfo) error

	mu       sync.Mutex
	listener net.Listener
	server   *http.Server

	clientMu sync.Mutex

	sessMu   sync.Mutex
	sessions map[net.Conn]struct{}
	closed   bool
}

// NewCDPBroker constructs a fail-closed CDPBroker. Both upstream.Dial and
// upstream.VerifyIdentity are required.
func NewCDPBroker(upstream BrokerUpstream, policy BrokerPolicy) (*CDPBroker, error) {
	if upstream.Dial == nil || upstream.VerifyIdentity == nil {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"cdp broker requires a container-bound pipe dialer and verifier (there is no TCP DevTools upstream)",
			"construct the broker through tools.Manager so it is bound to the managed browser container",
			backend.ErrPolicyViolation,
		)
	}
	eval, err := NewBrokerEvaluator(policy)
	if err != nil {
		return nil, err
	}
	return &CDPBroker{
		evaluator:    eval,
		dialUpstream: upstream.Dial,
		verifyFn:     upstream.VerifyIdentity,
	}, nil
}

// Start binds the CDPBroker strictly to 127.0.0.1:<port> (port 0 picks an ephemeral loopback port)
// and begins serving in the background.
func (b *CDPBroker) Start(ctx context.Context, port int) (string, error) {
	if port < 0 || port > 65535 || port == DefaultCDPRawPort {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid CDP broker port %d (raw CDP port %d is forbidden)", port, DefaultCDPRawPort),
			"use port 9443 or 0 for ephemeral loopback listener",
			backend.ErrPolicyViolation,
		)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", DefaultHostBindIP, port))
	if err != nil {
		return "", err
	}
	srv := &http.Server{
		Handler:           b,
		ReadHeaderTimeout: 5 * time.Second,
	}

	b.mu.Lock()
	b.listener = ln
	b.server = srv
	b.mu.Unlock()

	go func() {
		<-ctx.Done()
		_ = b.Close()
	}()
	go func() {
		_ = srv.Serve(ln)
	}()

	return "http://" + ln.Addr().String(), nil
}

// Close stops the broker: new sessions are refused and every live WebSocket session (client and
// pipe conns, which http.Server.Shutdown would leave running after hijack) is force-closed.
func (b *CDPBroker) Close() error {
	b.sessMu.Lock()
	b.closed = true
	conns := make([]net.Conn, 0, len(b.sessions))
	for c := range b.sessions {
		conns = append(conns, c)
	}
	b.sessions = nil
	b.sessMu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}

	b.mu.Lock()
	srv := b.server
	b.server = nil
	b.listener = nil
	b.mu.Unlock()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

// ServeHTTP enforces auth, Host/Origin validation and policy, then serves the broker's own
// /json/version or a filtered WebSocket over the Chromium pipe. No HTTP request is ever
// forwarded to Chromium: in pipe mode Chromium has no HTTP endpoint.
func (b *CDPBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, rawPath := r.URL.Path, r.URL.RawPath
	presentedCap := ""
	if b.evaluator.policy.Capability != "" {
		// Capability mode (ADR-015): every request, /healthz included, must carry
		// /s/<capability>/. It is checked and stripped here; nothing downstream sees it.
		c, rest, ok := splitCapabilityPath(r.URL.EscapedPath())
		if !ok {
			b.writeError(w, http.StatusUnauthorized, ErrBrokerAuth.Error()+": missing capability")
			return
		}
		if err := b.evaluator.ValidateCapability(c); err != nil {
			b.writeError(w, http.StatusUnauthorized, err.Error())
			return
		}
		decoded, err := url.PathUnescape(rest)
		if err != nil {
			b.writeError(w, http.StatusBadRequest, "malformed request path")
			return
		}
		presentedCap, path, rawPath = c, decoded, ""
		if decoded != rest {
			rawPath = rest
		}
	}
	upgradeValues := r.Header.Values("Upgrade")
	reqInfo := HTTPRequestInfo{
		Method:         r.Method,
		Path:           path,
		RawPath:        rawPath,
		Capability:     presentedCap,
		RawQuery:       r.URL.RawQuery,
		Host:           r.Host,
		Origin:         r.Header.Get("Origin"),
		Authorization:  r.Header.Get("Authorization"),
		Upgrade:        r.Header.Get("Upgrade"),
		UpgradeHeaders: upgradeValues,
		Connection:     strings.Join(r.Header.Values("Connection"), ", "),
		WebSocketKey:   r.Header.Get("Sec-WebSocket-Key"),
	}

	if path == "/healthz" && r.Method == http.MethodGet {
		if err := b.evaluator.ValidateHostHeader(reqInfo.Host); err != nil {
			b.writeError(w, http.StatusForbidden, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
		return
	}

	// Detect websocket across ALL Upgrade header values & comma-separated tokens.
	if hasUpgradeToken(upgradeValues, "websocket") {
		canonicalPath, err := b.evaluator.EvaluateAndNormalizeWebSocketUpgrade(r.Context(), reqInfo)
		if err != nil {
			b.writePolicyError(w, err)
			return
		}
		if !strings.HasPrefix(canonicalPath, "/devtools/browser/") {
			b.writeError(w, http.StatusForbidden, "per-page DevTools endpoints do not exist in pipe mode; use Target.attachToTarget with flatten=true")
			return
		}
		b.handleWebSocket(w, r, reqInfo.WebSocketKey)
		return
	}

	norm, err := b.evaluator.EvaluateAndNormalizeHTTPRequest(r.Context(), reqInfo)
	if err != nil {
		b.writePolicyError(w, err)
		return
	}
	if norm.CanonicalPath != "/json/version" {
		b.writeError(w, http.StatusForbidden, "only /json/version is served; Chromium has no HTTP DevTools endpoint in pipe mode")
		return
	}
	wsHost, wsPrefix := reqInfo.Host, ""
	if p := b.evaluator.policy.PublicHostPort; p != "" {
		wsHost = p
	}
	if c := b.evaluator.policy.Capability; c != "" {
		wsPrefix = CapabilityPathPrefix + c
	}
	body, _ := json.Marshal(map[string]string{
		"Browser":              "HeadlessChrome (KubeClaw CDP broker)",
		"Protocol-Version":     "1.3",
		"webSocketDebuggerUrl": "ws://" + wsHost + wsPrefix + brokerBrowserPath,
	})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// track registers a live session conn; it returns false once the broker is closed.
func (b *CDPBroker) track(c net.Conn) bool {
	b.sessMu.Lock()
	defer b.sessMu.Unlock()
	if b.closed {
		return false
	}
	if b.sessions == nil {
		b.sessions = make(map[net.Conn]struct{})
	}
	b.sessions[c] = struct{}{}
	return true
}

func (b *CDPBroker) untrack(c net.Conn) {
	b.sessMu.Lock()
	delete(b.sessions, c)
	b.sessMu.Unlock()
}

func (b *CDPBroker) isClosed() bool {
	b.sessMu.Lock()
	defer b.sessMu.Unlock()
	return b.closed
}

// redact strips this broker's bearer token and any other secret-like literal from text that
// is about to leave the broker (error bodies, CDP error frames, logs). Request header values
// can carry the real token, because the sbx proxy substitutes the placeholder in every header
// bound for the broker host.
func (b *CDPBroker) redact(msg string) string {
	if tok := b.evaluator.policy.BearerToken; tok != "" {
		msg = strings.ReplaceAll(msg, tok, "[REDACTED]")
	}
	if c := b.evaluator.policy.Capability; c != "" {
		msg = strings.ReplaceAll(msg, c, "[REDACTED]")
	}
	return RedactToolSecrets(msg)
}

func (b *CDPBroker) writeError(w http.ResponseWriter, status int, msg string) {
	writeBrokerError(w, status, b.redact(msg))
}

func (b *CDPBroker) writePolicyError(w http.ResponseWriter, err error) {
	if errors.Is(err, ErrBrokerAuth) {
		b.writeError(w, http.StatusUnauthorized, err.Error())
		return
	}
	b.writeError(w, http.StatusForbidden, err.Error())
}

func (b *CDPBroker) handleWebSocket(w http.ResponseWriter, r *http.Request, clientKey string) {
	if b.isClosed() {
		b.writeError(w, http.StatusServiceUnavailable, "CDP broker is closed")
		return
	}
	if !b.clientMu.TryLock() {
		b.writeError(w, http.StatusConflict, "another CDP client is connected; the broker serves one session at a time")
		return
	}
	defer b.clientMu.Unlock()

	upstreamConn, upReader, err := b.openVerifiedPipe(r.Context())
	if err != nil {
		b.writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	defer func() { _ = upstreamConn.Close() }()
	if !b.track(upstreamConn) {
		b.writeError(w, http.StatusServiceUnavailable, "CDP broker is closed")
		return
	}
	defer b.untrack(upstreamConn)

	if err := b.provisionBrowserContext(upReader, upstreamConn); err != nil {
		b.writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		b.writeError(w, http.StatusInternalServerError, "HTTP server does not support WebSocket hijacking")
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		return
	}
	defer func() { _ = clientConn.Close() }()
	if !b.track(clientConn) {
		return
	}
	defer b.untrack(clientConn)

	respHeaders := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + computeWSAccept(clientKey) + "\r\n\r\n"
	if _, err := clientConn.Write([]byte(respHeaders)); err != nil {
		return
	}

	var clientWriteMu, upstreamWriteMu sync.Mutex
	errCh := make(chan error, 2)
	pending := newPendingCreates()
	go func() {
		errCh <- b.relayUpstreamMessages(upReader, clientConn, &clientWriteMu, pending)
	}()
	go func() {
		errCh <- b.relayAndFilterClientFrames(r.Context(), clientRW.Reader, upstreamConn, &upstreamWriteMu, clientConn, &clientWriteMu, pending)
	}()
	<-errCh
}

// openVerifiedPipe dials a fresh Chromium pipe, resets per-browser session state (the launcher
// starts a new Chromium for every connection) and verifies identity before returning.
func (b *CDPBroker) openVerifiedPipe(ctx context.Context) (net.Conn, *bufio.Reader, error) {
	conn, err := b.dialUpstream(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrBrokerUpstreamIdentity, err)
	}
	reader := bufio.NewReader(conn)
	b.evaluator.resetForNewBrowser()
	raw, err := callPipe(conn, reader, versionMsgID, "Browser.getVersion", nil)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("%w: %v", ErrBrokerUpstreamIdentity, err)
	}
	var info BrowserVersionInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("%w: invalid Browser.getVersion result", ErrBrokerUpstreamIdentity)
	}
	if err := b.verifyFn(info); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, reader, nil
}

// VerifyUpstream opens a pipe session, checks identity and closes it. The Manager calls it
// after launch so readiness is only reported for a reachable, verified browser.
func (b *CDPBroker) VerifyUpstream(ctx context.Context) error {
	if !b.clientMu.TryLock() {
		return nil // a verified client session is active right now
	}
	defer b.clientMu.Unlock()
	conn, _, err := b.openVerifiedPipe(ctx)
	if err != nil {
		return err
	}
	return conn.Close()
}

// provisionBrowserContext creates the session's dedicated BrowserContext on a fresh pipe when
// ProvisionBrowserContext is set.
func (b *CDPBroker) provisionBrowserContext(reader *bufio.Reader, conn net.Conn) error {
	if !b.evaluator.NeedsBrowserContextProvisioning() {
		return nil
	}
	raw, err := callPipe(conn, reader, provisionContextMsgID, "Target.createBrowserContext", map[string]any{"disposeOnDetach": false})
	if err != nil {
		return fmt.Errorf("provision session browser context: %w", err)
	}
	var res struct {
		BrowserContextID string `json:"browserContextId"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return errors.New("provision session browser context: invalid response")
	}
	return b.evaluator.SetProvisionedBrowserContext(res.BrowserContextID)
}

// callPipe sends one broker-internal CDP call and waits (bounded) for its response.
func callPipe(conn net.Conn, reader *bufio.Reader, id int64, method string, params map[string]any) (json.RawMessage, error) {
	// Stream conns (docker exec) may not support deadlines; close the conn on timeout instead.
	timer := time.AfterFunc(10*time.Second, func() { _ = conn.Close() })
	defer timer.Stop()

	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	payload, _ := json.Marshal(msg)
	if err := writePipeMessage(conn, nil, payload); err != nil {
		return nil, err
	}
	for i := 0; i < maxProvisionFrames; i++ {
		raw, err := readPipeMessage(reader, MaxCDPMessageBytes)
		if err != nil {
			return nil, err
		}
		var resp struct {
			ID     *int64          `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &resp) != nil || resp.ID == nil || *resp.ID != id {
			continue
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("upstream refused %s", method)
		}
		return resp.Result, nil
	}
	return nil, fmt.Errorf("no response to %s", method)
}

// readPipeMessage reads one NUL-terminated CDP message (Chromium --remote-debugging-pipe framing).
func readPipeMessage(r *bufio.Reader, maxLen int) ([]byte, error) {
	var out []byte
	for {
		chunk, err := r.ReadSlice(0)
		if len(out)+len(chunk) > maxLen+1 {
			return nil, fmt.Errorf("pipe CDP message exceeds %d bytes", maxLen)
		}
		out = append(out, chunk...)
		switch {
		case err == nil:
			return out[:len(out)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

// writePipeMessage writes payload plus the NUL terminator. Payloads are broker-generated
// canonical JSON, which encodes any NUL as \u0000, so a client cannot inject framing.
func writePipeMessage(w io.Writer, mu *sync.Mutex, payload []byte) error {
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	buf := make([]byte, 0, len(payload)+1)
	buf = append(buf, payload...)
	buf = append(buf, 0)
	_, err := w.Write(buf)
	return err
}

func (b *CDPBroker) relayAndFilterClientFrames(
	ctx context.Context,
	clientReader *bufio.Reader,
	upstreamConn net.Conn,
	upstreamWriteMu *sync.Mutex,
	clientConn net.Conn,
	clientWriteMu *sync.Mutex,
	pending *pendingCreates,
) error {
	var msgBuf []byte
	var msgOpcode byte

	for {
		frame, err := readWSFrame(clientReader, MaxCDPMessageBytes)
		if err != nil {
			return err
		}

		switch frame.opcode {
		case 0x8: // Close: end the session; closing the pipe stops this Chromium.
			_ = writeWSFrame(clientConn, clientWriteMu, 0x8, false, nil)
			return io.EOF
		case 0x9: // Ping: answered by the broker (the pipe has no control frames).
			if err := writeWSFrame(clientConn, clientWriteMu, 0xA, false, frame.payload); err != nil {
				return err
			}
		case 0xA: // Pong: ignored.
		case 0x1, 0x2, 0x0: // Text, Binary, Continuation
			if frame.opcode != 0x0 {
				msgOpcode = frame.opcode
				msgBuf = append(msgBuf[:0], frame.payload...)
			} else {
				if len(msgBuf)+len(frame.payload) > MaxCDPMessageBytes {
					return errors.New("fragmented WebSocket CDP message exceeds limit")
				}
				msgBuf = append(msgBuf, frame.payload...)
			}
			if !frame.fin {
				continue
			}

			if msgOpcode == 0x2 {
				resp := buildCDPErrorJSON(nil, "binary CDP frames are forbidden by KubeClaw CDP broker")
				_ = writeWSFrame(clientConn, clientWriteMu, 0x1, false, resp)
				msgBuf = msgBuf[:0]
				continue
			}

			canonicalJSON, evalErr := b.evaluator.EvaluateAndCanonicalizeCDPMessage(ctx, msgBuf)
			if evalErr != nil {
				msgID := extractJSONID(msgBuf)
				resp := buildCDPErrorJSON(msgID, b.redact(evalErr.Error()))
				if werr := writeWSFrame(clientConn, clientWriteMu, 0x1, false, resp); werr != nil {
					return werr
				}
				msgBuf = msgBuf[:0]
				continue
			}

			pending.trackIfCreateTarget(canonicalJSON)
			// Forward ONLY canonical re-marshaled JSON (never raw client bytes).
			if err := writePipeMessage(upstreamConn, upstreamWriteMu, canonicalJSON); err != nil {
				return err
			}
			msgBuf = msgBuf[:0]
		}
	}
}

func (b *CDPBroker) relayUpstreamMessages(upReader *bufio.Reader, clientConn net.Conn, clientWriteMu *sync.Mutex, pending *pendingCreates) error {
	for {
		msg, err := readPipeMessage(upReader, MaxCDPMessageBytes)
		if err != nil {
			return err
		}
		switch method, id := pending.resolve(msg); method {
		case "Target.createTarget":
			// Created inside this session's BrowserContext: Target.* on it is allowed.
			b.evaluator.RegisterOwnedTarget(id)
		case "Target.attachToTarget":
			// Flat session on an owned target: commands carrying this sessionId are allowed.
			b.evaluator.RegisterOwnedSession(id)
		}
		if err := writeWSFrame(clientConn, clientWriteMu, 0x1, false, msg); err != nil {
			return err
		}
	}
}

type wsFrame struct {
	fin     bool
	opcode  byte
	payload []byte
}

func readWSFrame(r *bufio.Reader, maxLen int) (wsFrame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return wsFrame{}, err
	}
	fin := (hdr[0] & 0x80) != 0
	opcode := hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return wsFrame{}, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return wsFrame{}, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > uint64(maxLen) {
		return wsFrame{}, fmt.Errorf("websocket frame length %d exceeds max %d", length, maxLen)
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(r, maskKey[:]); err != nil {
			return wsFrame{}, err
		}
	}

	payload := make([]byte, int(length))
	if _, err := io.ReadFull(r, payload); err != nil {
		return wsFrame{}, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= maskKey[i%4]
		}
	}
	return wsFrame{fin: fin, opcode: opcode, payload: payload}, nil
}

func writeWSFrame(w io.Writer, mu *sync.Mutex, opcode byte, mask bool, payload []byte) error {
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0F)
	n := len(payload)
	idx := 2
	maskBit := byte(0)
	if mask {
		maskBit = 0x80
	}
	switch {
	case n < 126:
		hdr[1] = maskBit | byte(n)
	case n <= 65535:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		idx = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		idx = 10
	}

	var outPayload []byte
	if mask {
		var maskKey [4]byte
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		copy(hdr[idx:idx+4], maskKey[:])
		idx += 4
		outPayload = make([]byte, n)
		for i := 0; i < n; i++ {
			outPayload[i] = payload[i] ^ maskKey[i%4]
		}
	} else {
		outPayload = payload
	}

	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	if _, err := w.Write(hdr[:idx]); err != nil {
		return err
	}
	if len(outPayload) > 0 {
		if _, err := w.Write(outPayload); err != nil {
			return err
		}
	}
	return nil
}

func computeWSAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, key)
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func extractJSONID(raw []byte) any {
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	return doc["id"]
}

func buildCDPErrorJSON(id any, message string) []byte {
	payload := map[string]any{
		"error": map[string]any{
			"code":    -32000,
			"message": message,
		},
	}
	if id != nil {
		payload["id"] = id
	}
	b, _ := json.Marshal(payload)
	return b
}

func writeBrokerError(w http.ResponseWriter, statusCode int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	b, _ := json.Marshal(map[string]string{"error": RedactToolSecrets(message)})
	_, _ = w.Write(b)
}

// pendingCreates tracks in-flight Target.createTarget / Target.attachToTarget request ids on
// one WebSocket so the matching upstream responses register the created target or flat
// session as owned by this session.
type pendingCreates struct {
	mu  sync.Mutex
	ids map[int64]string
}

func newPendingCreates() *pendingCreates {
	return &pendingCreates{ids: make(map[int64]string)}
}

func (p *pendingCreates) trackIfCreateTarget(canonical []byte) {
	var msg struct {
		ID     int64  `json:"id"`
		Method string `json:"method"`
	}
	// canonical is broker-generated JSON with unique exact-case keys.
	if json.Unmarshal(canonical, &msg) != nil {
		return
	}
	if msg.Method != "Target.createTarget" && msg.Method != "Target.attachToTarget" {
		return
	}
	p.mu.Lock()
	p.ids[msg.ID] = msg.Method
	p.mu.Unlock()
}

// resolve returns the method and owned id (targetId or sessionId) carried by a matching response.
func (p *pendingCreates) resolve(payload []byte) (string, string) {
	p.mu.Lock()
	empty := len(p.ids) == 0
	p.mu.Unlock()
	if empty {
		return "", ""
	}
	var resp struct {
		ID        *int64 `json:"id"`
		SessionID string `json:"sessionId"`
		Result    struct {
			TargetID  string `json:"targetId"`
			SessionID string `json:"sessionId"`
		} `json:"result"`
	}
	// Responses on a flat child session carry a top-level sessionId; ids are per session, so
	// only browser-level responses (no top-level sessionId) are matched.
	if json.Unmarshal(payload, &resp) != nil || resp.ID == nil || resp.SessionID != "" {
		return "", ""
	}
	p.mu.Lock()
	method, ok := p.ids[*resp.ID]
	delete(p.ids, *resp.ID)
	p.mu.Unlock()
	if !ok {
		return "", ""
	}
	switch method {
	case "Target.createTarget":
		if isSafeTargetID(resp.Result.TargetID) {
			return method, resp.Result.TargetID
		}
	case "Target.attachToTarget":
		if isSafeTargetID(resp.Result.SessionID) {
			return method, resp.Result.SessionID
		}
	}
	return "", ""
}
