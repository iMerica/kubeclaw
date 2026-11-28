// Command cdp-broker is the in-sandbox :9443 CDP Broker. It talks to Chromium only over the
// --remote-debugging-pipe FIFOs and serves authenticated, policy-filtered CDP. Authentication is the
// ADR-015 capability URL (/s/<capability>/, checked against --capability-sha256). With --tls-dir
// it serves TLS 1.3 and verifies a client SPIFFE certificate when one is presented.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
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
	pipeDir := flag.String("cdp-pipe-dir", browser.CDPPipeMountPath, "directory holding the Chromium DevTools FIFOs")
	requireAuth := flag.Bool("require-auth", true, "require authenticated broker clients")
	tlsDir := flag.String("tls-dir", "", "optional read-only projected broker TLS directory (empty: plain HTTP)")
	flag.StringVar(&policy.Auth.CapabilitySHA256, "capability-sha256", "", "hex SHA-256 of the cdpUrl capability")
	flag.StringVar(&policy.SessionID, "session-id", "", "owning session")
	flag.StringVar(&policy.Auth.AllowedSPIFFEID, "allowed-spiffe-id", "", "owning client SPIFFE identity")
	flag.StringVar(&policy.BrowserContextID, "browser-context-id", "", "logical BrowserContext ID assigned by the controller")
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
	flag.Parse()
	if err := validateFlags(*requireAuth, flag.NArg(), *tlsDir, policy); err != nil {
		return err
	}

	var creds *tlsReloader
	if *tlsDir != "" {
		creds = &tlsReloader{
			certFile: filepath.Join(*tlsDir, browser.BrokerTLSCertFile),
			keyFile:  filepath.Join(*tlsDir, browser.BrokerTLSKeyFile),
			caFile:   filepath.Join(*tlsDir, browser.BrokerTLSCAFile),
		}
		if _, err := creds.current(); err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	startup, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	chromium, err := browser.OpenChromiumPipe(startup, *pipeDir)
	if err != nil {
		return err
	}
	defer chromium.Close()
	if err := chromium.BindBrowserContext(startup, policy.BrowserContextID); err != nil {
		return fmt.Errorf("provision Chromium browser context: %w", err)
	}

	handler, err := browser.NewCDPBroker(browser.BrokerServerConfig{Upstream: chromium, Sessions: []browser.BrokerPolicy{policy}})
	if err != nil {
		return err
	}
	server := &http.Server{
		Addr: *listen,
		// Cap request bodies slightly above the CDP message limit (the handler enforces the exact limit).
		Handler:           http.MaxBytesHandler(handler, browser.MaxCDPMessageBytes+64<<10),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		Protocols:         new(http.Protocols),
		// Never log requests: the request path carries the capability.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	if creds != nil {
		clientAuth := tls.RequireAndVerifyClientCert
		if policy.Auth.CapabilitySHA256 != "" {
			// OpenClaw cannot present a client certificate; verify one only if presented.
			clientAuth = tls.VerifyClientCertIfGiven
		}
		server.TLSConfig = &tls.Config{
			MinVersion: tls.VersionTLS13,
			// Rotated PodCertificate material is picked up without restart.
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				m, err := creds.current()
				if err != nil {
					return nil, err
				}
				return &tls.Config{
					MinVersion:   tls.VersionTLS13,
					ClientAuth:   clientAuth,
					ClientCAs:    m.roots,
					Certificates: []tls.Certificate{m.cert},
				}, nil
			},
		}
	}
	server.Protocols.SetHTTP1(true)
	go func() {
		select {
		case <-ctx.Done():
		case <-chromium.Done(): // Chromium gone: stop serving (fail closed).
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	var serveErr error
	if creds != nil {
		serveErr = server.ListenAndServeTLS("", "")
	} else {
		serveErr = server.ListenAndServe()
	}
	if !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	select {
	case <-chromium.Done():
		return errors.New("Chromium DevTools pipe closed")
	default:
		return nil
	}
}

// validateFlags fails closed: auth is mandatory, and the capability is required unless the broker
// runs mTLS with a client SPIFFE identity. A plain HTTP listener always needs the capability.
func validateFlags(requireAuth bool, nargs int, tlsDir string, p browser.BrokerPolicy) error {
	if !requireAuth || nargs != 0 || len(p.AllowedHosts) == 0 || p.SessionID == "" || p.BrowserContextID == "" {
		return errors.New("broker requires --require-auth=true, an owning session, a browser context and an allowed Host")
	}
	if p.Auth.CapabilitySHA256 == "" && (tlsDir == "" || p.Auth.AllowedSPIFFEID == "") {
		return errors.New("broker requires --capability-sha256 (or --tls-dir with --allowed-spiffe-id)")
	}
	return nil
}

type tlsMaterial struct {
	cert  tls.Certificate
	roots *x509.CertPool
	stamp string
}

// tlsReloader re-reads the projected TLS files whenever their modification times change.
type tlsReloader struct {
	certFile, keyFile, caFile string
	mu                        sync.Mutex
	cached                    *tlsMaterial
}

func (r *tlsReloader) stamp() (string, error) {
	var s string
	for _, f := range []string{r.certFile, r.keyFile, r.caFile} {
		fi, err := os.Stat(f)
		if err != nil {
			return "", err
		}
		s += fmt.Sprintf("%d:%d;", fi.ModTime().UnixNano(), fi.Size())
	}
	return s, nil
}

func (r *tlsReloader) current() (*tlsMaterial, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	stamp, err := r.stamp()
	if err != nil {
		if r.cached != nil {
			return r.cached, nil
		}
		return nil, fmt.Errorf("read broker TLS material: %w", err)
	}
	if r.cached != nil && r.cached.stamp == stamp {
		return r.cached, nil
	}
	cert, err := tls.LoadX509KeyPair(r.certFile, r.keyFile)
	if err != nil {
		if r.cached != nil {
			return r.cached, nil // keep serving the last good pair during a partial rotation
		}
		return nil, fmt.Errorf("load broker TLS key pair: %w", err)
	}
	trust, err := os.ReadFile(r.caFile)
	if err != nil {
		return nil, fmt.Errorf("read broker client CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(trust) {
		if r.cached != nil {
			return r.cached, nil
		}
		return nil, errors.New("broker client CA bundle contains no certificates")
	}
	r.cached = &tlsMaterial{cert: cert, roots: roots, stamp: stamp}
	return r.cached, nil
}
