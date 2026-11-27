package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend/kubernetes/browser"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	var policy browser.BrokerPolicy
	listen := flag.String("listen", "0.0.0.0:9443", "HTTPS broker listener")
	upstream := flag.String("upstream", "http://127.0.0.1:9222", "loopback Chromium DevTools listener")
	requireAuth := flag.Bool("require-auth", true, "require authenticated broker clients")
	flag.StringVar(&policy.SessionID, "session-id", "", "owning session")
	flag.StringVar(&policy.Auth.AllowedSPIFFEID, "allowed-spiffe-id", "", "owning client SPIFFE identity")
	flag.String("browser-context-id", "", "logical context label from the controller; Chromium assigns the runtime ID")
	flag.Func("allowed-host", "allowed broker Host header", func(value string) error {
		policy.AllowedHosts = append(policy.AllowedHosts, value)
		return nil
	})
	flag.Func("allowed-origin", "allowed broker Origin header", func(value string) error {
		policy.AllowedOrigins = append(policy.AllowedOrigins, value)
		return nil
	})
	flag.Func("allowed-target-host", "allowed browser destination", func(value string) error {
		policy.AllowedTargetHosts = append(policy.AllowedTargetHosts, value)
		return nil
	})
	cert := flag.String("tls-cert-file", "/var/run/kubeclaw/broker-tls/tls.crt", "server certificate")
	key := flag.String("tls-key-file", "/var/run/kubeclaw/broker-tls/tls.key", "server private key")
	ca := flag.String("client-ca-file", "/var/run/kubeclaw/broker-tls/ca.crt", "trusted client CA bundle")
	flag.Parse()
	if !*requireAuth || policy.Auth.AllowedSPIFFEID == "" || flag.NArg() != 0 || len(policy.AllowedHosts) == 0 || policy.SessionID == "" {
		return errors.New("broker requires an owning session, an allowed Host and a client SPIFFE identity")
	}
	certificates, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		return fmt.Errorf("load broker TLS key pair: %w", err)
	}
	trust, err := os.ReadFile(*ca)
	if err != nil {
		return fmt.Errorf("read broker client CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		return errors.New("broker client CA bundle contains no certificates")
	}
	chromium, err := browser.NewChromium(*upstream)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		policy.BrowserContextID, err = chromium.CreateBrowserContext(startup)
		if err == nil {
			break
		}
		select {
		case <-startup.Done():
			return fmt.Errorf("provision Chromium browser context: %w", err)
		case <-ticker.C:
		}
	}
	handler, err := browser.NewCDPBroker(browser.BrokerServerConfig{UpstreamAddr: *upstream, Upstream: chromium, Sessions: []browser.BrokerPolicy{policy}})
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: *listen, Handler: handler, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second,
		Protocols: new(http.Protocols),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs: roots, Certificates: []tls.Certificate{certificates},
		},
		BaseContext: nil,
	}
	server.Protocols.SetHTTP1(true)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	if err := server.ListenAndServeTLS("", ""); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
