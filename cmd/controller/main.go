// Package main provides the legacy standalone kubeclaw-controller entrypoint.
//
// Deprecated (ADR-022 / W14-P01): OpenClaw Enterprise (OCE) is the canonical
// control plane and sole lifecycle owner via internal/oce ComputeDriver.
// Do not deploy this controller alongside OCE; scheduled for removal post-v1.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/iMerica/kubeclaw/internal/controller"
)

const (
	defaultHealthAddr  = ":8081"
	defaultMetricsAddr = ":8080"
	defaultWorkers     = 2
	defaultResync      = 30 * time.Second
	shutdownTimeout    = 5 * time.Second
)

// Config holds parsed CLI flags for the controller process.
type Config struct {
	Kubeconfig  string
	Namespace   string
	HealthAddr  string
	MetricsAddr string
	Workers     int
}

// Options allows tests to inject controller dependencies without a live cluster.
type Options struct {
	Stdout   io.Writer
	Stderr   io.Writer
	Logger   *slog.Logger
	Store    controller.Store
	Watcher  controller.Watcher
	Handler  controller.Handler
	Recorder controller.EventRecorder
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], Options{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "kubeclaw-controller error: %v\n", err)
		os.Exit(1)
	}
}

func parseFlags(args []string, stderr io.Writer) (Config, error) {
	cfg := Config{}
	fs := flag.NewFlagSet("kubeclaw-controller", flag.ContinueOnError)
	if stderr != nil {
		fs.SetOutput(stderr)
	}
	fs.StringVar(&cfg.Kubeconfig, "kubeconfig", "", "Path to a kubeconfig file (uses in-cluster config when empty).")
	fs.StringVar(&cfg.Namespace, "namespace", "", "Namespace to watch for OpenClaw resources (empty watches all namespaces).")
	fs.StringVar(&cfg.HealthAddr, "health-addr", defaultHealthAddr, "Address to bind healthz/readyz HTTP endpoints (empty disables).")
	fs.StringVar(&cfg.MetricsAddr, "metrics-addr", defaultMetricsAddr, "Address to bind metrics HTTP endpoint (empty disables).")
	fs.IntVar(&cfg.Workers, "workers", defaultWorkers, "Number of concurrent reconciliation workers.")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if cfg.Workers < 1 {
		return Config{}, fmt.Errorf("--workers must be >= 1, got %d", cfg.Workers)
	}
	return cfg, nil
}

func run(ctx context.Context, args []string, opts Options) error {
	cfg, err := parseFlags(args, opts.Stderr)
	if err != nil {
		return err
	}

	logger := opts.Logger
	if logger == nil {
		out := opts.Stdout
		if out == nil {
			out = os.Stdout
		}
		logger = slog.New(slog.NewTextHandler(out, nil))
	}

	store := opts.Store
	watcher := opts.Watcher
	recorder := opts.Recorder

	if store == nil || watcher == nil {
		restCfg, err := loadRESTConfig(cfg.Kubeconfig)
		if err != nil {
			return err
		}
		dynStore, err := controller.NewDynamicStoreFromConfig(restCfg, cfg.Namespace, defaultResync)
		if err != nil {
			return err
		}
		if store == nil {
			store = dynStore
		}
		if watcher == nil {
			watcher = dynStore
		}
		if recorder == nil {
			if kubeClient, clientErr := kubernetes.NewForConfig(restCfg); clientErr == nil {
				recorder = controller.NewKubeEventRecorder(kubeClient, "kubeclaw-controller")
			}
		}
	}

	handler := opts.Handler
	if handler == nil {
		handler = controller.NoopHandler{}
	}

	reconciler := &controller.Reconciler{
		Store:    store,
		Handler:  handler,
		Recorder: recorder,
	}

	ctrl, err := controller.NewController(controller.ControllerConfig{
		Workers:    cfg.Workers,
		Reconciler: reconciler,
		Watcher:    watcher,
		Logger:     logger,
	})
	if err != nil {
		return err
	}

	var ready atomic.Bool
	readyFn := func() bool {
		return ready.Load() || ctrl.Ready()
	}

	serverErrCh := make(chan error, 2)
	var servers []*http.Server

	if cfg.HealthAddr != "" {
		srv, err := startHTTPServer(cfg.HealthAddr, newHealthMux(readyFn), serverErrCh)
		if err != nil {
			return fmt.Errorf("start health server: %w", err)
		}
		servers = append(servers, srv)
	}
	if cfg.MetricsAddr != "" {
		srv, err := startHTTPServer(cfg.MetricsAddr, newMetricsMux(readyFn), serverErrCh)
		if err != nil {
			shutdownServers(servers)
			return fmt.Errorf("start metrics server: %w", err)
		}
		servers = append(servers, srv)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	ctrlErrCh := make(chan error, 1)
	go func() {
		ctrlErrCh <- ctrl.Run(runCtx)
	}()

	var exitErr error
	select {
	case <-ctx.Done():
	case err := <-serverErrCh:
		exitErr = err
		cancelRun()
	case err := <-ctrlErrCh:
		exitErr = err
		cancelRun()
		shutdownServers(servers)
		return exitErr
	}

	cancelRun()
	if err := <-ctrlErrCh; err != nil && exitErr == nil {
		exitErr = err
	}
	shutdownServers(servers)
	return exitErr
}

func loadRESTConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		cfg, err := clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, fmt.Errorf("load kubeconfig %q: %w", kubeconfig, err)
		}
		return cfg, nil
	}
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("load in-cluster config (pass --kubeconfig for out-of-cluster use): %w", err)
	}
	return cfg, nil
}

func newHealthMux(readyFn func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if readyFn != nil && readyFn() {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok\n"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready\n"))
	})
	return mux
}

func newMetricsMux(readyFn func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		readyVal := 0
		if readyFn != nil && readyFn() {
			readyVal = 1
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = fmt.Fprintf(w, "# HELP kubeclaw_controller_ready Whether the controller watch cache is synced.\n")
		_, _ = fmt.Fprintf(w, "# TYPE kubeclaw_controller_ready gauge\n")
		_, _ = fmt.Fprintf(w, "kubeclaw_controller_ready %d\n", readyVal)
	})
	return mux
}

func startHTTPServer(addr string, handler http.Handler, errCh chan<- error) (*http.Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	return srv, nil
}

func shutdownServers(servers []*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, srv := range servers {
		if srv != nil {
			_ = srv.Shutdown(ctx)
		}
	}
}
