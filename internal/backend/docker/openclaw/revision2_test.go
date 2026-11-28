package openclaw

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
)

// Finding 8: every non-loopback or implicit-wildcard port form is parsed (never dropped) and rejected.
func TestRev2Finding8PortParsingFailClosed(t *testing.T) {
	for _, spec := range []string{
		"[::]:18789->18789/tcp",
		"18789->18789/tcp",
		":18789->18789/tcp",
		"0.0.0.0:18789:18789",
		"[::1]:18789->18789/tcp",
		"192.168.1.10:18789->18789/tcp",
	} {
		p, ok := parsePortString(spec)
		if !ok {
			t.Fatalf("%q must parse (silently dropping it would bypass validateLoopbackOnly)", spec)
		}
		info := sandboxInspectInfo{Ports: []sandboxPortInfo{p}}
		if err := info.validateLoopbackOnly(DefaultGatewayPort); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("%q (%+v) must be rejected, got %v", spec, p, err)
		}
	}
	for _, raw := range []string{
		`{"state":"running","ports":["garbage"]}`,
		`{"state":"running","ports":[42]}`,
		`{"state":"running","ports":"127.0.0.1:18789:18789"}`,
	} {
		if _, err := parseInspectJSON([]byte(raw)); err == nil {
			t.Fatalf("expected fail-closed parse error for %s", raw)
		}
	}
	// Object form without hostIP is treated as wildcard.
	info, err := parseInspectJSON([]byte(`{"state":"running","ports":[{"hostPort":18789,"sandboxPort":18789}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := info.validateLoopbackOnly(DefaultGatewayPort); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("implicit host IP must be rejected, got %v", err)
	}
}

// Finding 9: sbx binary is allowlisted (not shell-denylisted) and wrapped errors are redacted.
func TestRev2Finding9BinaryAllowlistAndRedaction(t *testing.T) {
	for _, bin := range []string{"/bin/sh", "zsh", "/usr/bin/python3", "/tmp/sbx-evil", " sbx", "sbx\t", "-sbx", "SBX", "/usr/local/bin/sbx\x00"} {
		if _, err := validateSBXBinary(bin); err == nil {
			t.Fatalf("expected sbx binary %q to be rejected", bin)
		}
	}
	for _, bin := range []string{"", "sbx", "/usr/local/bin/sbx"} {
		if _, err := validateSBXBinary(bin); err != nil {
			t.Fatalf("expected sbx binary %q to be accepted: %v", bin, err)
		}
	}
	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, SBXBinary: "/usr/bin/env", BaseDir: t.TempDir(), Runner: newHealthyFakeRunner()})
	if _, err := l.Launch(context.Background(), testLocalIntent("badbin"), backend.ApplyOptions{}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected non-sbx binary to fail closed, got %v", err)
	}

	const leaked = "ghp_abcdefghijklmnopqrstuvwxyz0123"
	secretErr := errors.New("mkdir failed near " + leaked + " and kc-cdp-0123456789abcdef0123456789abcdef")
	l = New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: t.TempDir(), Runner: newHealthyFakeRunner(), EnsureDir: func(string) error { return secretErr }})
	_, err := l.Launch(context.Background(), testLocalIntent("redact-mkdir"), backend.ApplyOptions{})
	if err == nil {
		t.Fatal("expected EnsureDir failure")
	}
	assertNoLeak(t, err, leaked, "0123456789abcdef0123456789abcdef")

	m, err := BuildSupervisingKitManifest(KitOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = MaterializeSupervisingKit(context.Background(), nil, "sbx", t.TempDir(), m, "", func(string) error { return secretErr })
	if err == nil {
		t.Fatal("expected kit ensureDir failure")
	}
	assertNoLeak(t, err, leaked, "0123456789abcdef0123456789abcdef")

	runner := newHealthyFakeRunner()
	runner.inspectErr = errors.New("inspect leaked " + leaked)
	l = New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: t.TempDir(), Runner: runner})
	_, err = l.Launch(context.Background(), testLocalIntent("redact-inspect"), backend.ApplyOptions{})
	if err == nil {
		t.Fatal("expected inspect failure")
	}
	assertNoLeak(t, err, leaked)
}

func assertNoLeak(t *testing.T, err error, needles ...string) {
	t.Helper()
	for e := err; e != nil; e = errors.Unwrap(e) {
		for _, n := range needles {
			if strings.Contains(e.Error(), n) {
				t.Fatalf("error chain leaked %q: %v", n, e)
			}
		}
	}
}

type countingHandle struct{ stopped *atomic.Int32 }

func (h countingHandle) Wait() error { return nil }
func (h countingHandle) Stop() error { h.stopped.Add(1); return nil }

type countingStarter struct{ stopped atomic.Int32 }

func (s *countingStarter) Start(context.Context, dockerruntime.CommandSpec) (ProcessHandle, error) {
	return countingHandle{stopped: &s.stopped}, nil
}

// Finding 10: startup timeout stops the spawned handle; non-default HostPort renders container port.
func TestRev2Finding10StartupTimeoutStopsHandle(t *testing.T) {
	runner := newHealthyFakeRunner()
	runner.healthErr = errors.New("connection refused")
	starter := &countingStarter{}
	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc,
		BrowserCDPURLFunc: testCDPURLFunc,
		BaseDir:           t.TempDir(),
		Runner:            runner,
		Starter:           starter,
		StartupTimeout:    30 * time.Millisecond,
		PollInterval:      5 * time.Millisecond,
	})
	defer l.Close()
	if _, err := l.Launch(context.Background(), testLocalIntent("timeout"), backend.ApplyOptions{}); err == nil {
		t.Fatal("expected startup timeout")
	}
	if got := starter.stopped.Load(); got != 1 {
		t.Fatalf("spawned gateway handle stopped %d times after timeout, want 1", got)
	}

	l2 := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: t.TempDir(), HostPort: 28789, Runner: newHealthyFakeRunner()})
	rendered, err := l2.RenderConfig(testLocalIntent("port"))
	if err != nil {
		t.Fatal(err)
	}
	if rendered.Config.Gateway.Port != DefaultGatewayPort {
		t.Fatalf("gateway.port = %d, want %d", rendered.Config.Gateway.Port, DefaultGatewayPort)
	}
}

// Revision 3 item 2, amended by ADR-015 / B3: openclaw.json carries the capability CDP URL and
// no broker bearer token or header-auth block (OpenClaw 2026.6.10 has none).
func TestRev3BrokerEndpointAndNoTokenInConfig(t *testing.T) {
	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: t.TempDir(), Runner: newHealthyFakeRunner()})
	in := testLocalIntent("brokerurl")
	in.Tools.Browser = true
	rendered, err := l.RenderConfig(in)
	if err != nil {
		t.Fatal(err)
	}
	if rendered.Config.Browser.CDPURL != testCDPURL {
		t.Fatal("cdpUrl not rendered from BrowserCDPURLFunc")
	}
	for _, bad := range []string{"kc-cdp-", "brokerAuth", "brokerEndpoint", "KUBECLAW_BROWSER_BROKER_TOKEN"} {
		if strings.Contains(string(rendered.JSON), bad) {
			t.Fatalf("openclaw.json contains %q", bad)
		}
	}
	if rendered.Config.Browser.BrokerAuth != nil {
		t.Fatal("broker auth must not be set")
	}
}
