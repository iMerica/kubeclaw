package openclaw

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

type recordedCall struct {
	Bin   string
	Args  []string
	Stdin string
}

type fakeSBXRunner struct {
	mu           sync.Mutex
	calls        []recordedCall
	sandboxState string
	ports        []sandboxPortInfo
	gatewayUp    bool
	healthOut    string
	healthErr    error
	stopErr      error
	publishErr   error
	inspectErr   error
	kitValErr    error
	kitPackErr   error
	failOnShell  bool
}

func newHealthyFakeRunner() *fakeSBXRunner {
	return &fakeSBXRunner{
		sandboxState: "running",
		ports: []sandboxPortInfo{
			{HostIP: "127.0.0.1", HostPort: 18789, ContainerPort: 18789, Protocol: "tcp4"},
		},
		healthOut:   "OpenClaw Gateway event loop: ok\n",
		failOnShell: true,
	}
}

func (f *fakeSBXRunner) Run(ctx context.Context, spec dockerruntime.CommandSpec) (dockerruntime.CommandResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, recordedCall{
		Bin:   spec.Bin,
		Args:  slices.Clone(spec.Args),
		Stdin: string(spec.Stdin),
	})
	f.mu.Unlock()

	if f.failOnShell {
		base := strings.ToLower(filepath.Base(spec.Bin))
		switch base {
		case "sh", "bash", "zsh", "dash", "ash":
			return dockerruntime.CommandResult{ExitCode: 125}, errors.New("forbidden shell invocation")
		}
		for _, a := range spec.Args {
			if a == "sh" || a == "bash" || a == "-c" {
				return dockerruntime.CommandResult{ExitCode: 125}, errors.New("forbidden shell -c argument")
			}
		}
	}

	if len(spec.Args) == 0 {
		return dockerruntime.CommandResult{ExitCode: 1}, errors.New("missing args")
	}

	switch spec.Args[0] {
	case "inspect":
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.inspectErr != nil {
			return dockerruntime.CommandResult{Stderr: []byte(f.inspectErr.Error()), ExitCode: 1}, f.inspectErr
		}
		payload, _ := json.Marshal(map[string]any{
			"name":  spec.Args[len(spec.Args)-1],
			"state": f.sandboxState,
			"ports": f.ports,
		})
		return dockerruntime.CommandResult{Stdout: payload}, nil

	case "port":
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.publishErr != nil {
			return dockerruntime.CommandResult{ExitCode: 1}, f.publishErr
		}
		if len(spec.Args) >= 5 && spec.Args[1] == "publish" {
			if p, ok := parsePortString(spec.Args[len(spec.Args)-1]); ok {
				f.ports = append(f.ports, p)
			}
		}
		return dockerruntime.CommandResult{}, nil

	case "stop":
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.stopErr != nil {
			return dockerruntime.CommandResult{ExitCode: 1}, f.stopErr
		}
		f.sandboxState = "stopped"
		f.gatewayUp = false
		return dockerruntime.CommandResult{}, nil

	case "kit":
		if len(spec.Args) >= 2 && spec.Args[1] == "validate" {
			if f.kitValErr != nil {
				return dockerruntime.CommandResult{ExitCode: 1}, f.kitValErr
			}
			return dockerruntime.CommandResult{Stdout: []byte("valid")}, nil
		}
		if len(spec.Args) >= 2 && spec.Args[1] == "pack" {
			if f.kitPackErr != nil {
				return dockerruntime.CommandResult{ExitCode: 1}, f.kitPackErr
			}
			return dockerruntime.CommandResult{Stdout: []byte("packed")}, nil
		}
		return dockerruntime.CommandResult{}, nil

	case "exec":
		// Find command after sandbox name.
		cmd := extractExecCommand(spec.Args)
		if len(cmd) == 1 && cmd[0] == "true" {
			f.mu.Lock()
			f.sandboxState = "running"
			f.mu.Unlock()
			return dockerruntime.CommandResult{}, nil
		}
		if slices.Equal(cmd, GatewayArgv()) {
			f.mu.Lock()
			f.gatewayUp = true
			f.mu.Unlock()
			<-ctx.Done()
			return dockerruntime.CommandResult{}, ctx.Err()
		}
		if slices.Equal(cmd, HealthArgv()) {
			f.mu.Lock()
			up := f.gatewayUp
			hErr := f.healthErr
			hOut := f.healthOut
			f.mu.Unlock()
			if hErr != nil {
				return dockerruntime.CommandResult{Stderr: []byte(hOut), ExitCode: 1}, hErr
			}
			if !up {
				return dockerruntime.CommandResult{Stderr: []byte("gateway not listening"), ExitCode: 1}, errors.New("exit status 1")
			}
			return dockerruntime.CommandResult{Stdout: []byte(hOut)}, nil
		}
		return dockerruntime.CommandResult{}, nil
	}
	return dockerruntime.CommandResult{}, nil
}

func extractExecCommand(args []string) []string {
	for i := 1; i < len(args); i++ {
		if args[i] == "--no-input" {
			continue
		}
		if args[i] == "--env-file" || args[i] == "-e" {
			i++
			continue
		}
		// args[i] is sandbox name; everything after is the command.
		if i+1 < len(args) {
			return args[i+1:]
		}
	}
	return nil
}

func testLocalIntent(name string) *intent.OpenClawIntent {
	return &intent.OpenClawIntent{
		Name:       name,
		Namespace:  "default",
		Generation: 7,
		Runtime: intent.RuntimeIntent{
			Target: intent.TargetLocal,
		},
		Isolation: intent.IsolationIntent{
			Level: intent.IsolationSandboxed,
		},
		Scale: intent.ScaleIntent{
			MinReady:    1,
			MaxSessions: 10,
		},
		Model: intent.ModelIntent{
			Provider: intent.ModelProviderAnthropic,
			Model:    "claude-sonnet",
			Gateway:  intent.ModelGatewayIntent{Required: true},
		},
		Persistence: intent.PersistenceIntent{
			Enabled:   true,
			Size:      "20Gi",
			Retention: intent.RetentionRetain,
		},
		Tools: intent.ToolsIntent{
			Shell:   true,
			Git:     true,
			Browser: true,
		},
		Credentials: []intent.CredentialIntent{{
			Name: "model-gateway", Expose: intent.CredentialExposeMediated,
			Env: "KUBECLAW_MODEL_GATEWAY_TOKEN", Hosts: []string{"model-gw.example.com"},
		}},
	}
}

func TestLauncherRenderConfigHardenedDefaults(t *testing.T) {
	tmp := t.TempDir()
	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc,
		BrowserCDPURLFunc: testCDPURLFunc,
		BaseDir:           tmp,
		AllowedOrigins:    []string{"http://127.0.0.1:18789"},
	})

	rendered, err := l.RenderConfig(testLocalIntent("personal"))
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}
	if err := coreopenclaw.ValidateRenderedJSON(rendered.JSON); err != nil {
		t.Fatalf("ValidateRenderedJSON failed: %v", err)
	}
	if rendered.Config.Gateway.Protocol != 4 {
		t.Fatalf("protocol = %d, want 4", rendered.Config.Gateway.Protocol)
	}
	if rendered.Config.Gateway.Auth.Mode != "token" || rendered.Config.Gateway.Auth.Token == nil ||
		rendered.Config.Gateway.Auth.Token.ID != "OPENCLAW_GATEWAY_TOKEN" {
		t.Fatalf("unexpected auth config: %+v", rendered.Config.Gateway.Auth)
	}
	if rendered.Config.Gateway.Bind != "lan" || rendered.Config.Gateway.Mode != "local" {
		t.Fatalf("unexpected gateway mode/bind: %+v", rendered.Config.Gateway)
	}
	raw := string(rendered.JSON)
	for _, forbidden := range []string{"dangerouslyDisableDeviceAuth", `"*"`, "--no-sandbox", ":9222"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("rendered openclaw.json contains forbidden token %q", forbidden)
		}
	}

	// Wildcard origin must fail closed.
	badOrigin := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc,
		BrowserCDPURLFunc: testCDPURLFunc,
		BaseDir:           tmp,
		AllowedOrigins:    []string{"*"},
	})
	if _, err := badOrigin.RenderConfig(testLocalIntent("personal")); err == nil {
		t.Fatal("expected RenderConfig to reject wildcard origin")
	}

	// Non-loopback BindIP must fail closed.
	badBind := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc,
		BrowserCDPURLFunc: testCDPURLFunc,
		BaseDir:           tmp,
		BindIP:            "0.0.0.0",
	})
	if _, err := badBind.RenderConfig(testLocalIntent("personal")); err == nil {
		t.Fatal("expected RenderConfig to reject non-127.0.0.1 BindIP")
	}
}

func TestLauncherRepresentativeWorkflowAndRestartSupervision(t *testing.T) {
	tmp := t.TempDir()
	runner := newHealthyFakeRunner()
	runner.ports = nil // Force explicit loopback port publish path.

	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc,
		BrowserCDPURLFunc: testCDPURLFunc,
		BaseDir:           tmp,
		AllowedOrigins:    []string{"http://127.0.0.1:18789"},
		SupervisingKit:    true,
		PackKitZip:        filepath.Join(tmp, "openclaw-kit.zip"),
		Runner:            runner,
		StartupTimeout:    2 * time.Second,
		PollInterval:      10 * time.Millisecond,
	})
	defer l.Close()

	desired := testLocalIntent("devbox")
	ref := backend.WorkloadRefFromIntent(desired)

	// 1. DryRun does not write config or run mutating commands.
	dryStatus, err := l.Launch(context.Background(), desired, backend.ApplyOptions{DryRun: true})
	if err != nil {
		t.Fatalf("DryRun Launch failed: %v", err)
	}
	if !dryStatus.Ready || !dryStatus.Healthy || dryStatus.BindIP != "127.0.0.1" || dryStatus.Port != 18789 {
		t.Fatalf("unexpected DryRun status: %+v", dryStatus)
	}
	if _, err := os.Stat(dryStatus.ConfigPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("DryRun must not write %s", dryStatus.ConfigPath)
	}
	if len(runner.calls) != 0 {
		t.Fatalf("DryRun must not invoke sbx commands, got %d calls", len(runner.calls))
	}

	// 2. Launch writes openclaw.json, builds/validates/packs kit, publishes 127.0.0.1:18789, launches gateway.
	st, err := l.Launch(context.Background(), desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("Launch failed: %v", err)
	}
	if !st.Ready || !st.Healthy || st.Endpoint != "http://127.0.0.1:18789" {
		t.Fatalf("unexpected Launch status: %+v", st)
	}
	if st.Protocol != 4 || st.AuthMode != "token" || !st.KitSupervised {
		t.Fatalf("unexpected protocol/auth/kit status: %+v", st)
	}

	cfgBytes, err := os.ReadFile(st.ConfigPath)
	if err != nil {
		t.Fatalf("read openclaw.json: %v", err)
	}
	if err := coreopenclaw.ValidateRenderedJSON(cfgBytes); err != nil {
		t.Fatalf("persisted openclaw.json failed validation: %v", err)
	}
	if err := dockerstorage.ScanZeroSecrets(cfgBytes); err != nil {
		t.Fatalf("persisted openclaw.json failed zero-secret scan: %v", err)
	}

	// 3. Simulate `sbx stop` followed by `sbx start` / EnsureRunning supervision recovery.
	stopStatus, err := l.Stop(context.Background(), ref)
	if err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if stopStatus.State != backend.WorkloadStateSuspended || stopStatus.Ready || stopStatus.Healthy {
		t.Fatalf("unexpected Stop status: %+v", stopStatus)
	}

	// Status while stopped reports Suspended + unhealthy without erroring.
	midStatus, err := l.Status(context.Background(), ref)
	if err != nil {
		t.Fatalf("Status while stopped failed: %v", err)
	}
	if midStatus.State != backend.WorkloadStateSuspended || midStatus.Ready || midStatus.Healthy {
		t.Fatalf("unexpected stopped status: %+v", midStatus)
	}

	// EnsureRunning restarts sandbox (`sbx exec ... true`) and re-launches `node /app/dist/index.js gateway`.
	restarted, err := l.EnsureRunning(context.Background(), desired, backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("EnsureRunning after Stop failed: %v", err)
	}
	if !restarted.Ready || !restarted.Healthy || restarted.State != backend.WorkloadStateRunning {
		t.Fatalf("unexpected EnsureRunning status: %+v", restarted)
	}

	// 4. Verify all recorded commands are strictly argv-only (no shell, no -c, no secrets).
	runner.mu.Lock()
	calls := slices.Clone(runner.calls)
	runner.mu.Unlock()

	sawGatewayLaunch := false
	sawHealthCheck := false
	sawPortPublish := false
	sawKitValidate := false
	sawKitPack := false
	for _, c := range calls {
		base := strings.ToLower(filepath.Base(c.Bin))
		if base == "sh" || base == "bash" || base == "zsh" {
			t.Fatalf("shell binary invoked: %+v", c)
		}
		if slices.Contains(c.Args, "-c") || slices.Contains(c.Args, "sh") || slices.Contains(c.Args, "bash") {
			t.Fatalf("shell -c detected in args: %+v", c)
		}
		joined := strings.Join(c.Args, " ")
		if strings.Contains(joined, "node /app/dist/index.js gateway") {
			sawGatewayLaunch = true
		}
		if strings.Contains(joined, "node /app/dist/index.js health") {
			sawHealthCheck = true
		}
		if strings.Contains(joined, "port publish --no-input") && strings.Contains(joined, "127.0.0.1:18789:18789/tcp4") {
			sawPortPublish = true
		}
		if strings.Contains(joined, "kit validate --no-input --offline") {
			sawKitValidate = true
		}
		if strings.Contains(joined, "kit pack --no-input") {
			sawKitPack = true
		}
	}
	if !sawGatewayLaunch || !sawHealthCheck || !sawPortPublish || !sawKitValidate || !sawKitPack {
		t.Fatalf("missing expected lifecycle calls: launch=%v health=%v publish=%v kitVal=%v kitPack=%v",
			sawGatewayLaunch, sawHealthCheck, sawPortPublish, sawKitValidate, sawKitPack)
	}
}

func TestLauncherFailClosedChecksAndSecretRedaction(t *testing.T) {
	tmp := t.TempDir()

	t.Run("rejects kubernetes target", func(t *testing.T) {
		l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: tmp, Runner: newHealthyFakeRunner()})
		in := testLocalIntent("k8s")
		in.Runtime.Target = intent.TargetKubernetes
		_, err := l.Launch(context.Background(), in, backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrCapabilityUnsupported) {
			t.Fatalf("got %v, want ErrCapabilityUnsupported", err)
		}
	})

	t.Run("rejects non-loopback published port", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		runner.ports = []sandboxPortInfo{
			{HostIP: "0.0.0.0", HostPort: 18789, ContainerPort: 18789, Protocol: "tcp4"},
		}
		l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: tmp, Runner: runner})
		_, err := l.Launch(context.Background(), testLocalIntent("exposed"), backend.ApplyOptions{})
		if !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("got %v, want ErrPolicyViolation", err)
		}
	})

	t.Run("redacts leaked secrets in health prober output", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		runner.gatewayUp = true
		runner.healthOut = "ok token=sk-ant-api03-supersecretvalue12345 Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.123456"
		l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: tmp, Runner: runner})
		defer l.Close()

		st, err := l.Launch(context.Background(), testLocalIntent("redact"), backend.ApplyOptions{})
		if err != nil {
			t.Fatalf("Launch failed: %v", err)
		}
		if strings.Contains(st.Message, "sk-ant-") || strings.Contains(st.Message, "eyJhbGci") {
			t.Fatalf("GatewayStatus.Message leaked secret: %q", st.Message)
		}
		if !strings.Contains(st.Message, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] marker in sanitized message, got %q", st.Message)
		}
	})

	t.Run("unhealthy gateway fails closed after startup timeout", func(t *testing.T) {
		runner := newHealthyFakeRunner()
		runner.healthErr = errors.New("connection refused")
		runner.healthOut = "gateway unreachable"
		l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc,
			BrowserCDPURLFunc: testCDPURLFunc,
			BaseDir:           tmp,
			Runner:            runner,
			StartupTimeout:    40 * time.Millisecond,
			PollInterval:      10 * time.Millisecond,
		})
		defer l.Close()

		_, err := l.Launch(context.Background(), testLocalIntent("unhealthy"), backend.ApplyOptions{})
		if err == nil {
			t.Fatal("expected Launch to fail when health probe never becomes healthy")
		}
	})

	t.Run("no docker or sbx specific public fields on GatewayStatus or HealthProbeResult", func(t *testing.T) {
		for _, typ := range []reflect.Type{reflect.TypeOf(GatewayStatus{}), reflect.TypeOf(HealthProbeResult{})} {
			for i := 0; i < typ.NumField(); i++ {
				name := strings.ToLower(typ.Field(i).Name)
				if strings.Contains(name, "docker") || strings.Contains(name, "sbx") || strings.Contains(name, "container") {
					t.Fatalf("unexpected backend-specific public field %s.%s", typ.Name(), typ.Field(i).Name)
				}
			}
		}
	})
}

func TestBuildSupervisingKitManifestValidation(t *testing.T) {
	m, err := BuildSupervisingKitManifest(KitOptions{HostPort: 18789})
	if err != nil {
		t.Fatalf("BuildSupervisingKitManifest failed: %v", err)
	}
	if !slices.Equal(m.Entrypoint, []string{"node", "/app/dist/index.js", "gateway"}) {
		t.Fatalf("unexpected kit entrypoint: %v", m.Entrypoint)
	}
	if len(m.Ports) != 1 || m.Ports[0].HostIP != "127.0.0.1" {
		t.Fatalf("unexpected kit ports: %+v", m.Ports)
	}

	// Latest tag must fail closed.
	if _, err := BuildSupervisingKitManifest(KitOptions{
		OpenClawImage: "ghcr.io/openclaw/openclaw:latest",
	}); err == nil {
		t.Fatal("expected :latest image in kit manifest to fail closed")
	}
}

func TestLauncherKitSupervisedSkipsRedundantSpawn(t *testing.T) {
	tmp := t.TempDir()
	runner := newHealthyFakeRunner()
	runner.gatewayUp = true // Already supervised by v3 kit entrypoint on sandbox start.

	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc,
		BrowserCDPURLFunc: testCDPURLFunc,
		BaseDir:           tmp,
		SupervisingKit:    true,
		Runner:            runner,
	})
	defer l.Close()

	st, err := l.EnsureRunning(context.Background(), testLocalIntent("kittest"), backend.ApplyOptions{})
	if err != nil {
		t.Fatalf("EnsureRunning failed: %v", err)
	}
	if !st.Ready || !st.Healthy || !st.KitSupervised {
		t.Fatalf("unexpected status: %+v", st)
	}

	for _, c := range runner.calls {
		if strings.Contains(strings.Join(c.Args, " "), "node /app/dist/index.js gateway") {
			t.Fatalf("expected kit-supervised healthy gateway not to spawn duplicate gateway exec, saw %+v", c)
		}
	}
}

func TestSecurityReviewRegressionsOpenClaw(t *testing.T) {
	// Finding 8: parsePortString handles IPv6 wildcard [::] and implicit host IP fail-closed.
	for _, spec := range []string{"[::]:18789->18789/tcp", "18789->18789/tcp", "0.0.0.0:18789:18789/tcp4"} {
		p, ok := parsePortString(spec)
		if !ok {
			t.Fatalf("expected parsePortString(%q) to parse", spec)
		}
		info := sandboxInspectInfo{Ports: []sandboxPortInfo{p}}
		if err := info.validateLoopbackOnly(18789); !errors.Is(err, backend.ErrPolicyViolation) {
			t.Fatalf("expected %q (parsed %+v) to fail validateLoopbackOnly, got %v", spec, p, err)
		}
	}
	// Unparseable port string in JSON fails closed.
	if _, err := parseInspectJSON([]byte(`{"name":"sb","state":"running","ports":["not-a-port"]}`)); err == nil {
		t.Fatal("expected unparseable port string in inspect JSON to fail closed")
	}

	// Finding 9: RedactSecrets redacts bare kc-cdp-* tokens; shell SBXBinary rejected in probe & kit.
	redacted := RedactSecrets("leaked kc-cdp-abcdef0123456789abcdef0123456789")
	if strings.Contains(redacted, "abcdef0123456789") || !strings.Contains(redacted, "[REDACTED]") {
		t.Fatalf("expected kc-cdp-* token redacted, got %q", redacted)
	}
	prober := &ExecHealthProber{SBXBinary: "/bin/sh", Runner: newHealthyFakeRunner()}
	if _, err := prober.Probe(context.Background(), HealthProbeRequest{SandboxName: "kubeclaw-test"}); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected shell SBXBinary in ExecHealthProber to fail closed, got %v", err)
	}
	m, err := BuildSupervisingKitManifest(KitOptions{HostPort: 18789})
	if err != nil {
		t.Fatalf("BuildSupervisingKitManifest failed: %v", err)
	}
	if _, err := MaterializeSupervisingKit(context.Background(), newHealthyFakeRunner(), "/bin/bash", t.TempDir(), m, "", func(p string) error { return os.MkdirAll(p, 0o700) }); !errors.Is(err, backend.ErrPolicyViolation) {
		t.Fatalf("expected shell SBXBinary in MaterializeSupervisingKit to fail closed, got %v", err)
	}

	// Finding 10: Non-default HostPort renders container port 18789 inside openclaw.json (matches pubSpec).
	l := New(Config{ModelGatewayEndpoint: testModelGW, GatewayPlaceholderEnvFunc: testModelEnvFunc, BrowserCDPURLFunc: testCDPURLFunc, BaseDir: t.TempDir(), HostPort: 28789, Runner: newHealthyFakeRunner()})
	rendered, err := l.RenderConfig(testLocalIntent("customport"))
	if err != nil {
		t.Fatalf("RenderConfig failed: %v", err)
	}
	if rendered.Config.Gateway.Port != DefaultGatewayPort {
		t.Fatalf("rendered openclaw.json gateway.port = %d, want container port %d", rendered.Config.Gateway.Port, DefaultGatewayPort)
	}
}
