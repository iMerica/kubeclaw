package dev

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/audit"
	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

type fakeStack struct {
	preflight backend.PreflightResult
	preErr    error
	startErr  error
	healthy   bool
	calls     []string
	started   chan struct{}
}

func (f *fakeStack) Preflight(context.Context) (backend.PreflightResult, error) {
	f.calls = append(f.calls, "preflight")
	return f.preflight, f.preErr
}
func (f *fakeStack) Start(context.Context, *intent.OpenClawIntent) (Started, error) {
	f.calls = append(f.calls, "start")
	if f.started != nil {
		close(f.started)
	}
	return Started{URL: "http://127.0.0.1:18789", Healthy: f.healthy}, f.startErr
}
func (f *fakeStack) Stop(context.Context, *intent.OpenClawIntent) error {
	f.calls = append(f.calls, "stop")
	return nil
}
func (f *fakeStack) Down(context.Context, *intent.OpenClawIntent) error {
	f.calls = append(f.calls, "down")
	return nil
}
func (f *fakeStack) Close() {}

func okStack() *fakeStack {
	return &fakeStack{preflight: backend.PreflightResult{Ready: true}, healthy: true}
}

func setup(t *testing.T, f *fakeStack) (Options, *audit.Memory) {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "openclaw.yaml")
	if err := writeInit(&bytes.Buffer{}, &bytes.Buffer{}, cfg); err != nil {
		t.Fatal(err)
	}
	sink := &audit.Memory{}
	return Options{
		File: cfg, Timeout: time.Minute, BaseDir: filepath.Join(dir, "base"), Sink: sink,
		NewStack: func(StackConfig) (Stack, error) { return f, nil },
	}, sink
}

func code(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	if err != nil {
		return -1
	}
	return 0
}

func TestStarterConfigSmokeSuccess(t *testing.T) {
	f := okStack()
	o, sink := setup(t, f)
	var out, errw bytes.Buffer
	if err := Run(context.Background(), &out, &errw, o); err != nil {
		t.Fatalf("run: %v", err)
	}
	if got := strings.Join(f.calls, ","); got != "preflight,start,stop" {
		t.Fatalf("calls = %s", got)
	}
	for _, want := range []string{"is running", "127.0.0.1:18789", "api.openai.com:443", StepSmokeOK} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("stdout missing %q:\n%s", want, out.String())
		}
	}
	if !strings.Contains(errw.String(), "unsafeAllowDirectEgress") {
		t.Errorf("no unsafe audit warning: %q", errw.String())
	}
	if len(sink.Events()) != 1 || sink.Events()[0].Kind != audit.KindEscapeHatch {
		t.Errorf("audit events = %+v", sink.Events())
	}
}

func TestForegroundStopsOnSignal(t *testing.T) {
	f := okStack()
	f.started = make(chan struct{})
	o, _ := setup(t, f)
	o.Wait = true
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-f.started; cancel() }()
	var out bytes.Buffer
	if err := Run(ctx, &out, &bytes.Buffer{}, o); err != nil {
		t.Fatal(err)
	}
	if f.calls[len(f.calls)-1] != "stop" || !strings.Contains(out.String(), StepStopped) {
		t.Fatalf("calls=%v out=%s", f.calls, out.String())
	}
}

func TestInvalidConfigExits1(t *testing.T) {
	f := okStack()
	o, _ := setup(t, f)
	os.WriteFile(o.File, []byte("apiVersion: kubeclaw.ai/v1alpha1\nkind: OpenClaw\nspec: {bogus: 1}\n"), 0o600)
	err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o)
	if code(err) != ExitFailure || len(f.calls) != 0 || !strings.Contains(err.Error(), "policy check") {
		t.Fatalf("err=%v code=%d calls=%v", err, code(err), f.calls)
	}
}

func TestMissingConfigPointsToInit(t *testing.T) {
	o, _ := setup(t, okStack())
	o.File = filepath.Join(t.TempDir(), "none.yaml")
	err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o)
	if code(err) != ExitFailure || !strings.Contains(err.Error(), "--init") {
		t.Fatalf("err=%v", err)
	}
}

func TestInitWarnsOnExistingConfig(t *testing.T) {
	o, _ := setup(t, okStack())
	o.Init = true
	orig, err := os.ReadFile(o.File)
	if err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	if err := Run(context.Background(), &out, &errw, o); err != nil {
		t.Fatalf("expected warning without error, got err=%v", err)
	}
	if !strings.Contains(errw.String(), "warning:") || !strings.Contains(errw.String(), "already exists") {
		t.Fatalf("expected warning on stderr, got %q", errw.String())
	}
	after, err := os.ReadFile(o.File)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(orig, after) {
		t.Fatalf("existing config was modified")
	}
}

func TestReadGatewayToken(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.env")
	if err := os.WriteFile(p, []byte("FOO=bar\nOPENCLAW_GATEWAY_TOKEN=tok-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readGatewayToken(p); got != "tok-123" {
		t.Fatalf("got %q, want %q", got, "tok-123")
	}
	if got := readGatewayToken(""); got != "" {
		t.Fatalf("expected empty token for empty path, got %q", got)
	}
}

func TestCapabilityErrorsExit2(t *testing.T) {
	cases := map[string]func(string) string{
		"gateway without unsafe hatch": func(s string) string {
			s = strings.Replace(s, "unsafeAllowDirectEgress: true", "unsafeAllowDirectEgress: false", 1)
			s = strings.Replace(s, "    allow:\n      - host: api.openai.com\n        port: 443\n        protocol: https\n", "    allow: []\n", 1)
			return strings.Replace(s, "expose: mediated\n      env: KUBECLAW_MODEL_GATEWAY_TOKEN\n      hosts:\n        - api.openai.com\n      inject:\n        location: header\n        header: Authorization\n        prefix: 'Bearer '", "expose: gateway", 1)
		},
		"start capability": nil,
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			f := okStack()
			o, _ := setup(t, f)
			if mut != nil {
				b, _ := os.ReadFile(o.File)
				os.WriteFile(o.File, []byte(mut(string(b))), 0o600)
			} else {
				f.startErr = fmt.Errorf("launch: %w", backend.ErrCapabilityUnsupported)
			}
			err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o)
			if code(err) != ExitCapability {
				t.Fatalf("code=%d err=%v", code(err), err)
			}
			if mut != nil && len(f.calls) != 0 {
				t.Fatalf("backend touched: %v", f.calls)
			}
		})
	}
}

func TestBackendUnavailableExits3(t *testing.T) {
	f := okStack()
	f.preflight = backend.PreflightResult{Checks: []backend.PreflightCheck{{Name: "docker-login", Required: true, Message: "sbx: not logged in"}}}
	f.preErr = backend.ErrBackendUnavailable
	o, _ := setup(t, f)
	var errw bytes.Buffer
	err := Run(context.Background(), &bytes.Buffer{}, &errw, o)
	if code(err) != ExitUnavailable || !strings.Contains(err.Error(), "not signed in to Docker") {
		t.Fatalf("code=%d err=%v", code(err), err)
	}
	if strings.Contains(err.Error()+errw.String(), "sbx") {
		t.Fatalf("backend noun without -v: %v %s", err, errw.String())
	}
	if strings.Join(f.calls, ",") != "preflight" {
		t.Fatalf("calls=%v", f.calls)
	}
}

func TestUnhealthyStopsAndExits1(t *testing.T) {
	f := okStack()
	f.healthy = false
	o, _ := setup(t, f)
	err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o)
	if code(err) != ExitFailure || f.calls[len(f.calls)-1] != "stop" {
		t.Fatalf("code=%d calls=%v", code(err), f.calls)
	}
}

func TestRerunIdempotent(t *testing.T) {
	f := okStack()
	o, _ := setup(t, f)
	for i := 0; i < 2; i++ {
		if err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o); err != nil {
			t.Fatalf("run %d: %v", i, err)
		}
	}
	if strings.Join(f.calls, ",") != "preflight,start,stop,preflight,start,stop" {
		t.Fatalf("calls=%v", f.calls)
	}
}

// TestRerunWhileRunning holds the lock from a child process (flock is per open file, so the
// holder must be another process) and expects exit 1 with the holder's pid.
func TestRerunWhileRunning(t *testing.T) {
	if os.Getenv("KUBECLAW_DEV_LOCK_HOLDER") != "" {
		o, _ := holderOptions()
		in, err := load(o.File)
		if err != nil {
			os.Exit(9)
		}
		if _, err := acquire(o.BaseDir, in); err != nil {
			os.Exit(8)
		}
		fmt.Println("locked")
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	f := okStack()
	o, _ := setup(t, f)
	cmd := exec.Command(os.Args[0], "-test.run=^TestRerunWhileRunning$")
	cmd.Env = append(os.Environ(), "KUBECLAW_DEV_LOCK_HOLDER=1", "H_FILE="+o.File, "H_BASE="+o.BaseDir)
	stdout, _ := cmd.StdoutPipe()
	os.MkdirAll(o.BaseDir, 0o700)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	buf := make([]byte, 64)
	n, _ := stdout.Read(buf)
	if !strings.Contains(string(buf[:n]), "locked") {
		t.Fatalf("holder did not lock: %q", buf[:n])
	}
	err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o)
	if code(err) != ExitFailure || !strings.Contains(err.Error(), fmt.Sprintf("pid %d", cmd.Process.Pid)) {
		t.Fatalf("err=%v", err)
	}
	if len(f.calls) != 0 {
		t.Fatalf("backend touched: %v", f.calls)
	}
	// Holder gone: the kernel drops the lock and a rerun proceeds.
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o); err != nil {
		t.Fatalf("after holder exit: %v", err)
	}
}

func holderOptions() (Options, error) {
	return Options{File: os.Getenv("H_FILE"), BaseDir: os.Getenv("H_BASE")}, nil
}

func TestDown(t *testing.T) {
	f := okStack()
	o, _ := setup(t, f)
	o.Down = true
	if err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o); err != nil || strings.Join(f.calls, ",") != "down" {
		t.Fatalf("err=%v calls=%v", err, f.calls)
	}
}

func TestNotLocalTarget(t *testing.T) {
	f := okStack()
	o, _ := setup(t, f)
	b, _ := os.ReadFile(o.File)
	os.WriteFile(o.File, []byte(strings.Replace(string(b), "target: local", "target: kubernetes", 1)), 0o600)
	err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o)
	if code(err) != ExitFailure || !strings.Contains(err.Error(), "kubeclaw deploy") {
		t.Fatalf("err=%v", err)
	}
}

func TestModelEndpointMustBeHTTPS(t *testing.T) {
	f := okStack()
	o, _ := setup(t, f)
	o.ModelEndpoint = "http://api.openai.com/v1"
	if err := Run(context.Background(), &bytes.Buffer{}, &bytes.Buffer{}, o); code(err) != ExitFailure {
		t.Fatalf("err=%v", err)
	}
}
