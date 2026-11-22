package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	a2atype "github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2aclient"
	a2agrpc "github.com/a2aproject/a2a-go/v2/a2agrpc/v1"
	"github.com/coder/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type mockOpenClawGateway struct {
	server       *httptest.Server
	expectedTok  string
	mu           sync.Mutex
	abortedRunID string
	blockRun     bool
	releaseCh    chan struct{}
	sendCh       chan struct{}
	abortCh      chan string
}

func newMockOpenClawGateway(t *testing.T, expectedTok string, blockRun bool) *mockOpenClawGateway {
	t.Helper()
	m := &mockOpenClawGateway{
		expectedTok: expectedTok,
		blockRun:    blockRun,
		releaseCh:   make(chan struct{}),
		sendCh:      make(chan struct{}, 1),
		abortCh:     make(chan string, 1),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close(websocket.StatusNormalClosure, "bye")
		ctx := r.Context()

		_ = writeWSJSON(ctx, conn, wsFrame{
			Type:    "event",
			Event:   "connect.challenge",
			Payload: json.RawMessage(`{"nonce":"spike-nonce-1"}`),
		})

		var authenticated bool
		for {
			var req wsFrame
			if err := readWSJSON(ctx, conn, &req); err != nil {
				return
			}
			switch req.Method {
			case "connect":
				rawParams, _ := json.Marshal(req.Params)
				var p struct {
					MinProtocol int `json:"minProtocol"`
					MaxProtocol int `json:"maxProtocol"`
					Auth        struct {
						Token string `json:"token"`
					} `json:"auth"`
				}
				_ = json.Unmarshal(rawParams, &p)
				if p.MinProtocol != 3 || p.MaxProtocol != 3 || p.Auth.Token != m.expectedTok {
					_ = writeWSJSON(ctx, conn, wsFrame{
						Type:  "res",
						ID:    req.ID,
						OK:    false,
						Error: &wsError{Code: "UNAUTHORIZED", Message: "bad token"},
					})
					return
				}
				authenticated = true
				_ = writeWSJSON(ctx, conn, wsFrame{
					Type:    "res",
					ID:      req.ID,
					OK:      true,
					Payload: json.RawMessage(`{"protocol":3,"server":{"version":"2026.6.10"}}`),
				})
			case "chat.send":
				if !authenticated {
					_ = writeWSJSON(ctx, conn, wsFrame{Type: "res", ID: req.ID, OK: false, Error: &wsError{Code: "UNAUTHORIZED", Message: "not connected"}})
					return
				}
				rawParams, _ := json.Marshal(req.Params)
				var p struct {
					SessionKey     string `json:"sessionKey"`
					Message        string `json:"message"`
					IdempotencyKey string `json:"idempotencyKey"`
				}
				_ = json.Unmarshal(rawParams, &p)
				runID := "oc-run-" + p.IdempotencyKey
				_ = writeWSJSON(ctx, conn, wsFrame{
					Type:    "res",
					ID:      req.ID,
					OK:      true,
					Payload: json.RawMessage(`{"runId":"` + runID + `"}`),
				})
				select {
				case m.sendCh <- struct{}{}:
				default:
				}

				if m.blockRun {
					// Leave the run active without emitting final so the WS loop
					// can receive and process chat.abort.
					continue
				}

				_ = writeWSJSON(ctx, conn, wsFrame{
					Type:  "event",
					Event: "chat",
					Payload: mustMarshal(t, chatEventPayload{
						RunID:      runID,
						SessionKey: p.SessionKey,
						Seq:        1,
						State:      "delta",
						DeltaText:  "openclaw:",
					}),
				})
				_ = writeWSJSON(ctx, conn, wsFrame{
					Type:  "event",
					Event: "chat",
					Payload: mustMarshal(t, chatEventPayload{
						RunID:      runID,
						SessionKey: p.SessionKey,
						Seq:        2,
						State:      "delta",
						DeltaText:  " " + p.Message,
					}),
				})
				_ = writeWSJSON(ctx, conn, wsFrame{
					Type:  "event",
					Event: "chat",
					Payload: mustMarshal(t, chatEventPayload{
						RunID:      runID,
						SessionKey: p.SessionKey,
						Seq:        3,
						State:      "final",
					}),
				})
			case "chat.abort":
				rawParams, _ := json.Marshal(req.Params)
				var p struct {
					SessionKey string `json:"sessionKey"`
					RunID      string `json:"runId"`
				}
				_ = json.Unmarshal(rawParams, &p)
				m.mu.Lock()
				m.abortedRunID = p.RunID
				m.mu.Unlock()
				select {
				case m.abortCh <- p.RunID:
				default:
				}
				_ = writeWSJSON(ctx, conn, wsFrame{Type: "res", ID: req.ID, OK: true})
				_ = writeWSJSON(ctx, conn, wsFrame{
					Type:  "event",
					Event: "chat",
					Payload: mustMarshal(t, chatEventPayload{
						RunID:      p.RunID,
						SessionKey: p.SessionKey,
						Seq:        1,
						State:      "aborted",
					}),
				})
			}
		}
	})
	m.server = httptest.NewServer(mux)
	t.Cleanup(m.server.Close)
	return m
}

func mustMarshal(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func startTestAdapter(t *testing.T, wsURL, httpURL, token string) *Adapter {
	t.Helper()
	a, err := NewAdapter(Config{
		A2AAddr:         "127.0.0.1:0",
		ReadyAddr:       "127.0.0.1:0",
		OpenClawWSURL:   wsURL,
		OpenClawHTTPURL: httpURL,
		GatewayToken:    token,
	})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	if err := a.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = a.Shutdown(ctx)
	})
	return a
}

func dialA2AGRPC(t *testing.T, addr string) *a2aclient.Client {
	t.Helper()
	client, err := a2aclient.NewFromEndpoints(t.Context(), []*a2atype.AgentInterface{{
		URL:             addr,
		ProtocolBinding: a2atype.TransportProtocolGRPC,
		ProtocolVersion: a2atype.Version,
	}},
		a2agrpc.WithGRPCTransport(grpc.WithTransportCredentials(insecure.NewCredentials())),
	)
	if err != nil {
		t.Fatalf("NewFromEndpoints: %v", err)
	}
	t.Cleanup(func() { _ = client.Destroy() })
	return client
}

func TestReadinessFailClosedAndReady(t *testing.T) {
	// Point to closed local port -> /readyz must fail closed (503).
	downAdapter := startTestAdapter(t, "ws://127.0.0.1:1", "http://127.0.0.1:1", "tok")
	resp, err := http.Get("http://" + downAdapter.ReadyAddr() + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (down): %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when OpenClaw is down, got %d", resp.StatusCode)
	}

	// Point to live mock OpenClaw -> /readyz must return 200.
	mock := newMockOpenClawGateway(t, "tok", false)
	wsURL := "ws" + strings.TrimPrefix(mock.server.URL, "http")
	upAdapter := startTestAdapter(t, wsURL, mock.server.URL, "tok")
	resp2, err := http.Get("http://" + upAdapter.ReadyAddr() + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz (up): %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when OpenClaw is ready, got %d", resp2.StatusCode)
	}
}

func TestA2AGRPCSendMessageCrossesBoundary(t *testing.T) {
	mock := newMockOpenClawGateway(t, "secret-token", false)
	wsURL := "ws" + strings.TrimPrefix(mock.server.URL, "http")
	adapter := startTestAdapter(t, wsURL, mock.server.URL, "secret-token")

	client := dialA2AGRPC(t, adapter.A2AAddr())
	result, err := client.SendMessage(t.Context(), &a2atype.SendMessageRequest{
		Message: a2atype.NewMessage(a2atype.MessageRoleUser, a2atype.NewTextPart("hello-from-kagent-a2a")),
	})
	if err != nil {
		t.Fatalf("SendMessage over A2A gRPC failed: %v", err)
	}
	task, ok := result.(*a2atype.Task)
	if !ok {
		t.Fatalf("expected *a2atype.Task result, got %T", result)
	}
	if task.Status.State != a2atype.TaskStateCompleted {
		t.Fatalf("expected completed task, got %s", task.Status.State)
	}
	if task.Status.Message == nil || len(task.Status.Message.Parts) == 0 {
		t.Fatalf("expected non-empty status message, got %+v", task.Status.Message)
	}
	got := task.Status.Message.Parts[0].Text()
	want := "openclaw: hello-from-kagent-a2a"
	if got != want {
		t.Fatalf("response text = %q, want %q", got, want)
	}
}

func TestA2AGRPCStreamingCrossesBoundary(t *testing.T) {
	mock := newMockOpenClawGateway(t, "stream-tok", false)
	wsURL := "ws" + strings.TrimPrefix(mock.server.URL, "http")
	adapter := startTestAdapter(t, wsURL, mock.server.URL, "stream-tok")

	client := dialA2AGRPC(t, adapter.A2AAddr())
	var states []a2atype.TaskState
	var finalText string
	for ev, err := range client.SendStreamingMessage(t.Context(), &a2atype.SendMessageRequest{
		Message: a2atype.NewMessage(a2atype.MessageRoleUser, a2atype.NewTextPart("stream-check")),
	}) {
		if err != nil {
			t.Fatalf("SendStreamingMessage error: %v", err)
		}
		switch v := ev.(type) {
		case *a2atype.Task:
			states = append(states, v.Status.State)
		case *a2atype.TaskStatusUpdateEvent:
			states = append(states, v.Status.State)
			if v.Status.State == a2atype.TaskStateCompleted && v.Status.Message != nil && len(v.Status.Message.Parts) > 0 {
				finalText = v.Status.Message.Parts[0].Text()
			}
		}
	}
	if len(states) < 3 {
		t.Fatalf("expected submitted + working + completed events, got %v", states)
	}
	if states[len(states)-1] != a2atype.TaskStateCompleted {
		t.Fatalf("expected terminal state completed, got %v", states)
	}
	if finalText != "openclaw: stream-check" {
		t.Fatalf("finalText = %q, want %q", finalText, "openclaw: stream-check")
	}
}

func TestA2AGRPCCancelTaskTriggersChatAbort(t *testing.T) {
	mock := newMockOpenClawGateway(t, "cancel-tok", true)
	wsURL := "ws" + strings.TrimPrefix(mock.server.URL, "http")
	adapter := startTestAdapter(t, wsURL, mock.server.URL, "cancel-tok")

	client := dialA2AGRPC(t, adapter.A2AAddr())

	var taskID a2atype.TaskID
	var err error
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Start streaming so we obtain the taskID while OpenClaw run is blocked.
	streamDone := make(chan struct{})
	taskReady := make(chan a2atype.TaskID, 1)
	go func() {
		defer close(streamDone)
		for ev, streamErr := range client.SendStreamingMessage(ctx, &a2atype.SendMessageRequest{
			Message: a2atype.NewMessage(a2atype.MessageRoleUser, a2atype.NewTextPart("slow-task")),
		}) {
			if streamErr != nil {
				return
			}
			if ev != nil && ev.TaskInfo().TaskID != "" {
				select {
				case taskReady <- ev.TaskInfo().TaskID:
				default:
				}
			}
		}
	}()

	select {
	case taskID = <-taskReady:
	case <-ctx.Done():
		t.Fatal("timed out waiting for taskID")
	}

	// Wait until mock OpenClaw receives chat.send and sends runId ack.
	select {
	case <-mock.sendCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for chat.send")
	}

	canceledTask, err := client.CancelTask(ctx, &a2atype.CancelTaskRequest{ID: taskID})
	if err != nil {
		t.Fatalf("CancelTask failed: %v", err)
	}
	if canceledTask.Status.State != a2atype.TaskStateCanceled {
		t.Fatalf("expected TaskStateCanceled, got %s", canceledTask.Status.State)
	}

	var aborted string
	select {
	case aborted = <-mock.abortCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for chat.abort on OpenClaw WS")
	}
	if !strings.HasPrefix(aborted, "oc-run-") {
		t.Fatalf("expected OpenClaw chat.abort with runId prefix oc-run-, got %q", aborted)
	}
	close(mock.releaseCh)
	<-streamDone
}

func TestAgentCardAdvertisesGRPC(t *testing.T) {
	adapter := startTestAdapter(t, "ws://127.0.0.1:1", "http://127.0.0.1:1", "tok")
	resp, err := http.Get("http://" + adapter.A2AAddr() + "/.well-known/agent-card.json")
	if err != nil {
		t.Fatalf("GET agent card: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var card a2atype.AgentCard
	if err := json.NewDecoder(resp.Body).Decode(&card); err != nil {
		t.Fatalf("decode agent card: %v", err)
	}
	if len(card.SupportedInterfaces) == 0 || card.SupportedInterfaces[0].ProtocolBinding != a2atype.TransportProtocolGRPC {
		t.Fatalf("expected GRPC protocol binding in agent card, got %+v", card.SupportedInterfaces)
	}
}
