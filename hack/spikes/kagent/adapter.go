package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	a2atype "github.com/a2aproject/a2a-go/v2/a2a"
	a2agrpc "github.com/a2aproject/a2a-go/v2/a2agrpc/v1"
	a2apb "github.com/a2aproject/a2a-go/v2/a2apb/v1"
	"github.com/a2aproject/a2a-go/v2/a2asrv"
	"github.com/coder/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	grpc_health_v1 "google.golang.org/grpc/health/grpc_health_v1"
)

// Config configures the temporary OpenClaw-to-kagent BYO A2A adapter.
type Config struct {
	A2AAddr         string
	ReadyAddr       string
	OpenClawWSURL   string
	OpenClawHTTPURL string
	GatewayToken    string
	Origin          string
	AgentName       string
	Logger          *slog.Logger
}

// Adapter bridges kagent's BYO A2A gRPC + /readyz contract to OpenClaw Gateway's
// WebSocket protocol v3 and /healthz endpoint.
type Adapter struct {
	cfg          Config
	a2aServer    *http.Server
	readyServer  *http.Server
	grpcServer   *grpc.Server
	healthServer *health.Server
	executor     *OpenClawExecutor
	a2aListener  net.Listener
	readyListen  net.Listener
}

// NewAdapter creates an Adapter listening on A2AAddr (default :80) and ReadyAddr (default :8081).
func NewAdapter(cfg Config) (*Adapter, error) {
	if cfg.A2AAddr == "" {
		cfg.A2AAddr = ":80"
	}
	if cfg.ReadyAddr == "" {
		cfg.ReadyAddr = ":8081"
	}
	if cfg.OpenClawWSURL == "" {
		cfg.OpenClawWSURL = "ws://127.0.0.1:18789"
	}
	if cfg.OpenClawHTTPURL == "" {
		cfg.OpenClawHTTPURL = "http://127.0.0.1:18789"
	}
	if cfg.Origin == "" {
		cfg.Origin = cfg.OpenClawHTTPURL
	}
	if cfg.AgentName == "" {
		cfg.AgentName = "openclaw-byo"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	exec := &OpenClawExecutor{
		wsURL:      cfg.OpenClawWSURL,
		token:      cfg.GatewayToken,
		origin:     cfg.Origin,
		logger:     cfg.Logger,
		activeRuns: make(map[a2atype.TaskID]*activeRun),
	}

	reqHandler := a2asrv.NewHandler(exec)
	jsonrpcHandler := a2asrv.NewJSONRPCHandler(reqHandler)

	card := a2atype.AgentCard{
		Name:        cfg.AgentName,
		Description: "Temporary OpenClaw-to-kagent BYO A2A adapter",
		Version:     "v1",
		SupportedInterfaces: []*a2atype.AgentInterface{
			a2atype.NewAgentInterface("http://127.0.0.1:80", a2atype.TransportProtocolGRPC),
		},
		Capabilities:       a2atype.AgentCapabilities{Streaming: true},
		DefaultInputModes:  []string{"text"},
		DefaultOutputModes: []string{"text"},
	}

	mux := http.NewServeMux()
	mux.Handle(a2asrv.WellKnownAgentCardPath, a2asrv.NewStaticAgentCardHandler(&card))
	mux.Handle("/", jsonrpcHandler)

	grpcSrv := grpc.NewServer()
	a2agrpc.NewHandler(reqHandler).RegisterWith(grpcSrv)
	healthSrv := health.NewServer()
	healthSrv.SetServingStatus(a2apb.A2AService_ServiceDesc.ServiceName, grpc_health_v1.HealthCheckResponse_SERVING)
	grpc_health_v1.RegisterHealthServer(grpcSrv, healthSrv)

	routed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcSrv.ServeHTTP(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})

	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)

	httpClient := &http.Client{Timeout: 2 * time.Second}
	readyMux := http.NewServeMux()
	readyMux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := checkOpenClawReady(ctx, httpClient, cfg.OpenClawHTTPURL); err != nil {
			http.Error(w, "openclaw not ready: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	return &Adapter{
		cfg: cfg,
		a2aServer: &http.Server{
			Addr:              cfg.A2AAddr,
			Handler:           routed,
			Protocols:         protocols,
			ReadHeaderTimeout: 10 * time.Second,
		},
		readyServer: &http.Server{
			Addr:              cfg.ReadyAddr,
			Handler:           readyMux,
			ReadHeaderTimeout: 5 * time.Second,
		},
		grpcServer:   grpcSrv,
		healthServer: healthSrv,
		executor:     exec,
	}, nil
}

// Start binds A2A first and then /readyz (matching kagent's startup ordering).
func (a *Adapter) Start() error {
	a2aLn, err := net.Listen("tcp", a.cfg.A2AAddr)
	if err != nil {
		return fmt.Errorf("listen a2a %s: %w", a.cfg.A2AAddr, err)
	}
	readyLn, err := net.Listen("tcp", a.cfg.ReadyAddr)
	if err != nil {
		_ = a2aLn.Close()
		return fmt.Errorf("listen ready %s: %w", a.cfg.ReadyAddr, err)
	}
	a.a2aListener = a2aLn
	a.readyListen = readyLn

	go func() {
		if err := a.a2aServer.Serve(a2aLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.cfg.Logger.Error("a2a server error", "error", err)
		}
	}()
	go func() {
		if err := a.readyServer.Serve(readyLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.cfg.Logger.Error("ready server error", "error", err)
		}
	}()
	return nil
}

// A2AAddr returns the bound A2A listener address.
func (a *Adapter) A2AAddr() string {
	if a.a2aListener == nil {
		return ""
	}
	return a.a2aListener.Addr().String()
}

// ReadyAddr returns the bound readiness listener address.
func (a *Adapter) ReadyAddr() string {
	if a.readyListen == nil {
		return ""
	}
	return a.readyListen.Addr().String()
}

// Shutdown gracefully stops both listeners.
func (a *Adapter) Shutdown(ctx context.Context) error {
	a.healthServer.Shutdown()
	a.grpcServer.GracefulStop()
	return errors.Join(a.a2aServer.Shutdown(ctx), a.readyServer.Shutdown(ctx))
}

func checkOpenClawReady(ctx context.Context, client *http.Client, baseURL string) error {
	target := strings.TrimRight(baseURL, "/") + "/healthz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

type activeRun struct {
	sessionKey string
	runID      string
	conn       *websocket.Conn
	mu         sync.Mutex
}

// OpenClawExecutor implements a2asrv.AgentExecutor over OpenClaw Gateway WS.
type OpenClawExecutor struct {
	wsURL      string
	token      string
	origin     string
	logger     *slog.Logger
	mu         sync.Mutex
	activeRuns map[a2atype.TaskID]*activeRun
}

type wsFrame struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  any             `json:"params,omitempty"`
	OK      bool            `json:"ok,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   *wsError        `json:"error,omitempty"`
	Event   string          `json:"event,omitempty"`
}

type wsError struct {
	Code    any    `json:"code"`
	Message string `json:"message"`
}

type chatEventPayload struct {
	RunID        string          `json:"runId"`
	SessionKey   string          `json:"sessionKey"`
	Seq          int             `json:"seq"`
	State        string          `json:"state"`
	DeltaText    string          `json:"deltaText,omitempty"`
	Replace      bool            `json:"replace,omitempty"`
	Message      json.RawMessage `json:"message,omitempty"`
	ErrorMessage string          `json:"errorMessage,omitempty"`
	ErrorKind    string          `json:"errorKind,omitempty"`
	StopReason   string          `json:"stopReason,omitempty"`
}

func (e *OpenClawExecutor) Execute(ctx context.Context, request *a2asrv.ExecutorContext) iter.Seq2[a2atype.Event, error] {
	return func(yield func(a2atype.Event, error) bool) {
		if !yield(a2atype.NewSubmittedTask(request, request.Message), nil) {
			return
		}

		prompt := extractText(request.Message)
		if prompt == "" {
			errMsg := a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart("empty message"))
			errMsg.ContextID, errMsg.TaskID = request.ContextID, request.TaskID
			yield(a2atype.NewStatusUpdateEvent(request, a2atype.TaskStateFailed, errMsg), nil)
			return
		}

		headers := http.Header{}
		if e.origin != "" {
			headers.Set("Origin", e.origin)
		}
		conn, _, err := websocket.Dial(ctx, e.wsURL, &websocket.DialOptions{HTTPHeader: headers})
		if err != nil {
			e.fail(request, yield, fmt.Errorf("dial openclaw ws: %w", err))
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "done")

		if err := e.handshake(ctx, conn); err != nil {
			e.fail(request, yield, fmt.Errorf("openclaw handshake: %w", err))
			return
		}

		sessionKey := "a2a:" + request.ContextID
		runID := string(request.TaskID)
		if runID == "" {
			runID = fmt.Sprintf("run-%d", time.Now().UnixNano())
		}

		run := &activeRun{sessionKey: sessionKey, runID: runID, conn: conn}
		e.mu.Lock()
		e.activeRuns[request.TaskID] = run
		e.mu.Unlock()
		defer func() {
			e.mu.Lock()
			delete(e.activeRuns, request.TaskID)
			e.mu.Unlock()
		}()

		sendReqID := "req-chat-send-" + runID
		sendFrame := wsFrame{
			Type:   "req",
			ID:     sendReqID,
			Method: "chat.send",
			Params: map[string]any{
				"sessionKey":     sessionKey,
				"message":        prompt,
				"idempotencyKey": runID,
			},
		}
		if err := writeWSJSON(ctx, conn, sendFrame); err != nil {
			e.fail(request, yield, fmt.Errorf("send chat.send: %w", err))
			return
		}

		var accumulated strings.Builder
		for {
			var frame wsFrame
			if err := readWSJSON(ctx, conn, &frame); err != nil {
				e.fail(request, yield, fmt.Errorf("read ws frame: %w", err))
				return
			}
			if frame.Type == "res" && frame.ID == sendReqID {
				if !frame.OK {
					msg := "chat.send rejected"
					if frame.Error != nil && frame.Error.Message != "" {
						msg = frame.Error.Message
					}
					e.fail(request, yield, errors.New(msg))
					return
				}
				var ack struct {
					RunID string `json:"runId"`
				}
				if len(frame.Payload) > 0 && json.Unmarshal(frame.Payload, &ack) == nil && ack.RunID != "" {
					run.mu.Lock()
					run.runID = ack.RunID
					run.mu.Unlock()
				}
				continue
			}
			if frame.Type != "event" || frame.Event != "chat" {
				continue
			}
			var ev chatEventPayload
			if err := json.Unmarshal(frame.Payload, &ev); err != nil {
				continue
			}
			switch ev.State {
			case "delta":
				if ev.Replace {
					accumulated.Reset()
				}
				accumulated.WriteString(ev.DeltaText)
				if ev.DeltaText != "" {
					msg := a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart(ev.DeltaText))
					msg.ContextID, msg.TaskID = request.ContextID, request.TaskID
					if !yield(a2atype.NewStatusUpdateEvent(request, a2atype.TaskStateWorking, msg), nil) {
						return
					}
				}
			case "final":
				finalText := extractChatMessageText(ev.Message)
				if finalText == "" {
					finalText = accumulated.String()
				}
				msg := a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart(finalText))
				msg.ContextID, msg.TaskID = request.ContextID, request.TaskID
				yield(a2atype.NewStatusUpdateEvent(request, a2atype.TaskStateCompleted, msg), nil)
				return
			case "aborted":
				msg := a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart("aborted"))
				msg.ContextID, msg.TaskID = request.ContextID, request.TaskID
				yield(a2atype.NewStatusUpdateEvent(request, a2atype.TaskStateCanceled, msg), nil)
				return
			case "error":
				errText := ev.ErrorMessage
				if errText == "" {
					errText = "openclaw chat error"
				}
				msg := a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart(errText))
				msg.ContextID, msg.TaskID = request.ContextID, request.TaskID
				yield(a2atype.NewStatusUpdateEvent(request, a2atype.TaskStateFailed, msg), nil)
				return
			}
		}
	}
}

func (e *OpenClawExecutor) Cancel(ctx context.Context, request *a2asrv.ExecutorContext) iter.Seq2[a2atype.Event, error] {
	return func(yield func(a2atype.Event, error) bool) {
		e.mu.Lock()
		run := e.activeRuns[request.TaskID]
		e.mu.Unlock()

		if run != nil {
			run.mu.Lock()
			sessionKey, runID, conn := run.sessionKey, run.runID, run.conn
			run.mu.Unlock()
			_ = writeWSJSON(ctx, conn, wsFrame{
				Type:   "req",
				ID:     "req-chat-abort-" + runID,
				Method: "chat.abort",
				Params: map[string]any{
					"sessionKey": sessionKey,
					"runId":      runID,
				},
			})
		}

		msg := a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart("canceled"))
		msg.ContextID, msg.TaskID = request.ContextID, request.TaskID
		yield(a2atype.NewStatusUpdateEvent(request, a2atype.TaskStateCanceled, msg), nil)
	}
}

func (e *OpenClawExecutor) handshake(ctx context.Context, conn *websocket.Conn) error {
	// Wait briefly for connect.challenge, then send connect.
	connectReqID := "req-connect-1"
	challengeCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	var firstFrame wsFrame
	err := readWSJSON(challengeCtx, conn, &firstFrame)
	cancel()
	if err == nil && !(firstFrame.Type == "event" && firstFrame.Event == "connect.challenge") {
		e.logger.Debug("unexpected pre-connect frame", "type", firstFrame.Type, "event", firstFrame.Event)
	}

	connectFrame := wsFrame{
		Type:   "req",
		ID:     connectReqID,
		Method: "connect",
		Params: map[string]any{
			"minProtocol": 3,
			"maxProtocol": 3,
			"client": map[string]any{
				"id":       "openclaw-control-ui",
				"version":  "0.0.0-kagent-byo-spike",
				"platform": "linux",
				"mode":     "webchat",
			},
			"role":   "operator",
			"scopes": []string{"operator.read", "operator.write"},
			"auth":   map[string]any{"token": e.token},
		},
	}
	if err := writeWSJSON(ctx, conn, connectFrame); err != nil {
		return err
	}
	for {
		var res wsFrame
		if err := readWSJSON(ctx, conn, &res); err != nil {
			return err
		}
		if res.Type == "res" && res.ID == connectReqID {
			if !res.OK {
				if res.Error != nil {
					return fmt.Errorf("connect failed: %s", res.Error.Message)
				}
				return errors.New("connect failed")
			}
			return nil
		}
	}
}

func (e *OpenClawExecutor) fail(request *a2asrv.ExecutorContext, yield func(a2atype.Event, error) bool, err error) {
	msg := a2atype.NewMessage(a2atype.MessageRoleAgent, a2atype.NewTextPart(err.Error()))
	msg.ContextID, msg.TaskID = request.ContextID, request.TaskID
	yield(a2atype.NewStatusUpdateEvent(request, a2atype.TaskStateFailed, msg), nil)
}

func extractText(msg *a2atype.Message) string {
	if msg == nil {
		return ""
	}
	var parts []string
	for _, p := range msg.Parts {
		if t := p.Text(); t != "" {
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, "\n")
}

func extractChatMessageText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var obj struct {
		Text    string `json:"text"`
		Content any    `json:"content"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		if obj.Text != "" {
			return obj.Text
		}
		if str, ok := obj.Content.(string); ok {
			return str
		}
	}
	return ""
}

func writeWSJSON(ctx context.Context, conn *websocket.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return conn.Write(ctx, websocket.MessageText, b)
}

func readWSJSON(ctx context.Context, conn *websocket.Conn, out any) error {
	_, data, err := conn.Read(ctx)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, out)
}

// ValidateWSURL ensures the configured OpenClaw WS URL is parseable.
func ValidateWSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "ws" && u.Scheme != "wss" {
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	return nil
}
