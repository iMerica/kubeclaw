package main

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	a2atype "github.com/a2aproject/a2a-go/v2/a2a"
	"github.com/a2aproject/a2a-go/v2/a2aclient"
	a2agrpc "github.com/a2aproject/a2a-go/v2/a2agrpc/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

func main() {
	if len(os.Args) >= 3 && os.Args[1] == "--probe" {
		addr := os.Args[2]
		text := "hello from kagent BYO probe"
		if len(os.Args) >= 4 {
			text = os.Args[3]
		}
		if err := runProbe(addr, text); err != nil {
			fmt.Fprintf(os.Stderr, "probe failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	wsURL := cmp.Or(os.Getenv("OPENCLAW_WS_URL"), "ws://127.0.0.1:18789")
	if err := ValidateWSURL(wsURL); err != nil {
		fmt.Fprintf(os.Stderr, "invalid OPENCLAW_WS_URL: %v\n", err)
		os.Exit(1)
	}

	if bootstrap := os.Getenv("KAGENT_BOOTSTRAP_JSON"); bootstrap != "" {
		logger.Info("kagent bootstrap descriptor present (opaque BYO adapter ignores AgentTemplate config)", "bytes", len(bootstrap))
	}

	adapter, err := NewAdapter(Config{
		A2AAddr:         cmp.Or(os.Getenv("A2A_ADDR"), ":80"),
		ReadyAddr:       cmp.Or(os.Getenv("READY_ADDR"), ":8081"),
		OpenClawWSURL:   wsURL,
		OpenClawHTTPURL: cmp.Or(os.Getenv("OPENCLAW_HTTP_URL"), "http://127.0.0.1:18789"),
		GatewayToken:    os.Getenv("OPENCLAW_GATEWAY_TOKEN"),
		Origin:          cmp.Or(os.Getenv("OPENCLAW_ORIGIN"), "http://127.0.0.1:18789"),
		AgentName:       cmp.Or(os.Getenv("AGENT_NAME"), "openclaw-byo"),
		Logger:          logger,
	})
	if err != nil {
		logger.Error("failed to initialize adapter", "error", err)
		os.Exit(1)
	}

	if err := adapter.Start(); err != nil {
		logger.Error("failed to start adapter", "error", err)
		os.Exit(1)
	}
	logger.Info("openclaw-kagent BYO A2A adapter listening", "a2a", adapter.A2AAddr(), "ready", adapter.ReadyAddr())

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := adapter.Shutdown(ctx); err != nil {
		logger.Error("shutdown error", "error", err)
		os.Exit(1)
	}
}

func runProbe(addr, text string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	client, err := a2aclient.NewFromEndpoints(ctx, []*a2atype.AgentInterface{{
		URL:             addr,
		ProtocolBinding: a2atype.TransportProtocolGRPC,
		ProtocolVersion: a2atype.Version,
	}},
		a2agrpc.WithGRPCTransport(grpc.WithTransportCredentials(insecure.NewCredentials())),
	)
	if err != nil {
		return fmt.Errorf("dial a2a grpc %s: %w", addr, err)
	}
	defer client.Destroy()

	resp, err := http.Get("http://" + addr + "/.well-known/agent-card.json")
	if err != nil {
		return fmt.Errorf("get agent card: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("agent card status %d", resp.StatusCode)
	}

	res, err := client.SendMessage(ctx, &a2atype.SendMessageRequest{
		Message: a2atype.NewMessage(a2atype.MessageRoleUser, a2atype.NewTextPart(text)),
	})
	if err != nil {
		return fmt.Errorf("SendMessage: %w", err)
	}
	fmt.Printf("A2A_RESULT=%T %+v\n", res, res)
	return nil
}
