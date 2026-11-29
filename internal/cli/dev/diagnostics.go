package dev

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	doctordocker "github.com/iMerica/kubeclaw/internal/doctor/docker"
)

// The foreground dev process owns the observed policy, credential and tool state.
// Query that process on demand so a later CLI invocation sees the current checks.
type Diagnosis struct {
	Report doctordocker.Report
	Text   string
}

func diagnosticSocket(base string, ref backend.WorkloadRef) string {
	sum := sha256.Sum256([]byte(ref.Key()))
	return filepath.Join(base, fmt.Sprintf("diag-%x.sock", sum[:8]))
}

func (l *localStack) serveDiagnostics(ref backend.WorkloadRef) error {
	path := diagnosticSocket(l.base, ref)
	// The caller holds the workload lock. A socket here is from an exited run.
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSocket != 0 {
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	lis, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0600); err != nil {
		lis.Close()
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 5 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/doctor" {
				http.NotFound(w, r)
				return
			}
			ctx, stop := context.WithTimeout(r.Context(), 2*time.Minute)
			defer stop()
			d := l.s.Doctor(ref)
			rep := d.Diagnose(ctx, ref, doctordocker.Options{Advanced: r.URL.Query().Get("advanced") == "true"})
			var out bytes.Buffer
			_ = doctordocker.Render(&out, rep, d.Secrets...)
			_ = json.NewEncoder(w).Encode(Diagnosis{Report: rep, Text: out.String()})
		}),
	}
	l.stopDiagnostics = func() { cancel(); _ = server.Shutdown(context.Background()); _ = lis.Close() }
	go server.Serve(lis)
	return nil
}

func ReadDiagnosis(ctx context.Context, base string, ref backend.WorkloadRef, advanced bool) (Diagnosis, error) {
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", diagnosticSocket(base, ref))
	}}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://local/doctor?advanced=%t", advanced), nil)
	if err != nil {
		return Diagnosis{}, err
	}
	resp, err := (&http.Client{Transport: tr, Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return Diagnosis{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Diagnosis{}, errors.New(resp.Status)
	}
	var d Diagnosis
	err = json.NewDecoder(resp.Body).Decode(&d)
	return d, err
}
