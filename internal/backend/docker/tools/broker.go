package tools

import (
	"bufio"
	"bytes"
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
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// NewBrokerToken generates a cryptographically random per-session bearer token
// for the :9443 CDP Broker.
func NewBrokerToken() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate cdp broker session token: %w", err)
	}
	return "kc-cdp-" + hex.EncodeToString(raw[:]), nil
}

// CDPBroker implements an authenticated, policy-filtering HTTP and WebSocket proxy
// in front of Chromium's loopback-only raw CDP endpoint (127.0.0.1:9222) (ADR-012 / C-08).
type CDPBroker struct {
	upstreamAddr string
	evaluator    *BrokerEvaluator
	reverseProxy *httputil.ReverseProxy
	dialContext  func(ctx context.Context, network, addr string) (net.Conn, error)

	mu       sync.Mutex
	listener net.Listener
	server   *http.Server
}

// NewCDPBroker constructs a fail-closed CDPBroker targeting upstreamAddr (e.g. "127.0.0.1:9222").
func NewCDPBroker(upstreamAddr string, policy BrokerPolicy) (*CDPBroker, error) {
	return newCDPBrokerWithDialer(upstreamAddr, policy, nil)
}

func newCDPBrokerWithDialer(
	upstreamAddr string,
	policy BrokerPolicy,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (*CDPBroker, error) {
	addr := strings.TrimSpace(upstreamAddr)
	if addr == "" {
		addr = fmt.Sprintf("%s:%d", DefaultHostBindIP, DefaultCDPRawPort)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil || (host != DefaultHostBindIP && host != "localhost") || port == "" {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("cdp broker upstream %q must be loopback (127.0.0.1:<port>)", addr),
			"bind raw Chromium CDP strictly to 127.0.0.1:9222",
			backend.ErrPolicyViolation,
		)
	}

	eval, err := NewBrokerEvaluator(policy)
	if err != nil {
		return nil, err
	}

	if dialFn == nil {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		dialFn = dialer.DialContext
	}

	targetURL := &url.URL{Scheme: "http", Host: addr}
	proxy := httputil.NewSingleHostReverseProxy(targetURL)
	proxy.Transport = &http.Transport{
		DialContext: dialFn,
	}
	origDirector := proxy.Director
	proxy.Director = func(req *http.Request) {
		origDirector(req)
		// Rewrite Host only after BrokerEvaluator has validated client Host/Origin/Bearer auth.
		req.Host = addr
		// Strip hop-by-hop upgrade and credential headers so ReverseProxy can NEVER tunnel
		// WebSockets or leak the broker bearer token to upstream Chromium :9222.
		req.Header.Del("Authorization")
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Cookie")
		req.Header.Del("Upgrade")
		req.Header.Del("Connection")
		req.Header.Del("Sec-WebSocket-Key")
		req.Header.Del("Sec-WebSocket-Version")
		req.Header.Del("Sec-WebSocket-Extensions")
		req.Header.Del("Sec-WebSocket-Protocol")
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		// When /json/new succeeds, record the created target ID as owned by this session.
		if resp.StatusCode >= 200 && resp.StatusCode < 300 && resp.Request != nil && resp.Request.URL.Path == "/json/new" {
			body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if err != nil {
				return err
			}
			var created struct {
				ID string `json:"id"`
			}
			if json.Unmarshal(body, &created) == nil && created.ID != "" {
				eval.RegisterOwnedTarget(created.ID)
			}
			resp.Body = io.NopCloser(bytes.NewReader(body))
			resp.ContentLength = int64(len(body))
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, proxyErr error) {
		writeBrokerError(w, http.StatusBadGateway, fmt.Sprintf("upstream CDP unavailable: %v", proxyErr))
	}

	return &CDPBroker{
		upstreamAddr: addr,
		evaluator:    eval,
		reverseProxy: proxy,
		dialContext:  dialFn,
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

// Close shuts down the CDPBroker HTTP server if started.
func (b *CDPBroker) Close() error {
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

// ServeHTTP enforces auth, Host/Origin validation, URL/scheme/SSRF checks, and WebSocket CDP filtering.
func (b *CDPBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	upgradeValues := r.Header.Values("Upgrade")
	reqInfo := HTTPRequestInfo{
		Method:         r.Method,
		Path:           r.URL.Path,
		RawPath:        r.URL.RawPath,
		RawQuery:       r.URL.RawQuery,
		Host:           r.Host,
		Origin:         r.Header.Get("Origin"),
		Authorization:  r.Header.Get("Authorization"),
		Upgrade:        r.Header.Get("Upgrade"),
		UpgradeHeaders: upgradeValues,
		Connection:     strings.Join(r.Header.Values("Connection"), ", "),
		WebSocketKey:   r.Header.Get("Sec-WebSocket-Key"),
	}

	if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
		if err := b.evaluator.ValidateHostHeader(reqInfo.Host); err != nil {
			writeBrokerError(w, http.StatusForbidden, err.Error())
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
			writePolicyStatus(w, err)
			return
		}
		b.handleWebSocket(w, r, canonicalPath, reqInfo.WebSocketKey)
		return
	}

	norm, err := b.evaluator.EvaluateAndNormalizeHTTPRequest(r.Context(), reqInfo)
	if err != nil {
		writePolicyStatus(w, err)
		return
	}

	// Clone request with strictly canonical validated Path and RawQuery (eliminates /json/new differential).
	outReq := r.Clone(r.Context())
	outReq.URL.Path = norm.CanonicalPath
	outReq.URL.RawPath = ""
	outReq.URL.RawQuery = norm.CanonicalQuery
	b.reverseProxy.ServeHTTP(w, outReq)
}

func (b *CDPBroker) handleWebSocket(w http.ResponseWriter, r *http.Request, canonicalPath, clientKey string) {
	upstreamConn, err := b.dialContext(r.Context(), "tcp", b.upstreamAddr)
	if err != nil {
		writeBrokerError(w, http.StatusBadGateway, fmt.Sprintf("failed to connect to upstream CDP: %v", err))
		return
	}

	// Only validated canonicalPath (/devtools/{browser|page}/<safeID>) and validated 16-byte base64 key
	// are written to the upstream handshake (zero CRLF injection or query smuggling possible).
	var upReq strings.Builder
	fmt.Fprintf(&upReq, "GET %s HTTP/1.1\r\n", canonicalPath)
	fmt.Fprintf(&upReq, "Host: %s\r\n", b.upstreamAddr)
	upReq.WriteString("Upgrade: websocket\r\n")
	upReq.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&upReq, "Sec-WebSocket-Key: %s\r\n", clientKey)
	upReq.WriteString("Sec-WebSocket-Version: 13\r\n\r\n")

	if _, err := io.WriteString(upstreamConn, upReq.String()); err != nil {
		_ = upstreamConn.Close()
		writeBrokerError(w, http.StatusBadGateway, "failed to write upstream WebSocket handshake")
		return
	}

	upReader := bufio.NewReader(upstreamConn)
	upResp, err := http.ReadResponse(upReader, r)
	if err != nil || upResp.StatusCode != http.StatusSwitchingProtocols {
		_ = upstreamConn.Close()
		writeBrokerError(w, http.StatusBadGateway, "upstream CDP rejected WebSocket upgrade")
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upstreamConn.Close()
		writeBrokerError(w, http.StatusInternalServerError, "HTTP server does not support WebSocket hijacking")
		return
	}
	clientConn, clientRW, err := hj.Hijack()
	if err != nil {
		_ = upstreamConn.Close()
		return
	}

	accept := computeWSAccept(clientKey)
	respHeaders := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := clientConn.Write([]byte(respHeaders)); err != nil {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
		return
	}

	defer func() {
		_ = clientConn.Close()
		_ = upstreamConn.Close()
	}()

	var clientWriteMu sync.Mutex
	errCh := make(chan error, 2)

	// Upstream -> Client relay (unmasked frames from upstream).
	go func() {
		errCh <- relayUpstreamFrames(upReader, clientConn, &clientWriteMu)
	}()

	// Client -> Upstream relay with strict canonical CDP JSON-RPC inspection.
	go func() {
		errCh <- b.relayAndFilterClientFrames(r.Context(), clientRW.Reader, upstreamConn, clientConn, &clientWriteMu)
	}()

	<-errCh
}

func (b *CDPBroker) relayAndFilterClientFrames(
	ctx context.Context,
	clientReader *bufio.Reader,
	upstreamConn net.Conn,
	clientConn net.Conn,
	clientWriteMu *sync.Mutex,
) error {
	var msgBuf []byte
	var msgOpcode byte

	for {
		frame, err := readWSFrame(clientReader, MaxCDPMessageBytes)
		if err != nil {
			return err
		}

		switch frame.opcode {
		case 0x8: // Close
			_ = writeWSFrame(upstreamConn, nil, 0x8, true, frame.payload)
			return io.EOF
		case 0x9: // Ping -> forward to upstream
			if err := writeWSFrame(upstreamConn, nil, 0x9, true, frame.payload); err != nil {
				return err
			}
		case 0xA: // Pong -> forward to upstream
			if err := writeWSFrame(upstreamConn, nil, 0xA, true, frame.payload); err != nil {
				return err
			}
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
				resp := buildCDPErrorJSON(msgID, evalErr.Error())
				if werr := writeWSFrame(clientConn, clientWriteMu, 0x1, false, resp); werr != nil {
					return werr
				}
				msgBuf = msgBuf[:0]
				continue
			}

			// Forward ONLY canonical re-marshaled JSON (never raw client bytes).
			if err := writeWSFrame(upstreamConn, nil, 0x1, true, canonicalJSON); err != nil {
				return err
			}
			msgBuf = msgBuf[:0]
		}
	}
}

func relayUpstreamFrames(upReader *bufio.Reader, clientConn net.Conn, clientWriteMu *sync.Mutex) error {
	for {
		frame, err := readWSFrame(upReader, MaxCDPMessageBytes)
		if err != nil {
			return err
		}
		if err := writeWSFrame(clientConn, clientWriteMu, frame.opcode, false, frame.payload); err != nil {
			return err
		}
		if frame.opcode == 0x8 {
			return io.EOF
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

func writePolicyStatus(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrBrokerAuth):
		writeBrokerError(w, http.StatusUnauthorized, err.Error())
	default:
		writeBrokerError(w, http.StatusForbidden, err.Error())
	}
}

func writeBrokerError(w http.ResponseWriter, statusCode int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	b, _ := json.Marshal(map[string]string{"error": message})
	_, _ = w.Write(b)
}
