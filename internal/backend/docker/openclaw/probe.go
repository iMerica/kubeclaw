package openclaw

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

// HealthProbeRequest identifies the OpenClaw Gateway instance to probe.
type HealthProbeRequest struct {
	Ref         backend.WorkloadRef
	SandboxName string
	HostIP      string
	HostPort    int
	ConfigSHA   string
	// EnvFile is the host-only gateway env file (OPENCLAW_GATEWAY_TOKEN) passed via --env-file.
	EnvFile string
}

// HealthProbeResult reports structured, secret-free OpenClaw Gateway health state.
type HealthProbeResult struct {
	Healthy        bool
	GatewayReady   bool
	Protocol       int
	AuthMode       string
	BindAddress    string
	Port           int
	Latency        time.Duration
	ActiveSessions int32
	EventLoopOK    bool
	Details        string
}

// HealthProber inspects OpenClaw Gateway health inside or via the local sandbox.
type HealthProber interface {
	Probe(ctx context.Context, req HealthProbeRequest) (HealthProbeResult, error)
}

// ExecHealthProber probes OpenClaw Gateway health using argv-only
// `sbx exec --no-input <sandbox> node /app/dist/index.js health` and an optional
// loopback HTTP readiness check against 127.0.0.1:<port>.
type ExecHealthProber struct {
	SBXBinary         string
	Runner            dockerruntime.CommandRunner
	CheckLoopbackHTTP bool
	HTTPClient        *http.Client
	Now               func() time.Time
}

// Probe executes the OpenClaw Gateway health check and returns sanitized status.
func (p *ExecHealthProber) Probe(ctx context.Context, req HealthProbeRequest) (HealthProbeResult, error) {
	if err := dockerruntime.ValidateSandboxName(req.SandboxName); err != nil {
		return HealthProbeResult{}, err
	}
	hostIP := strings.TrimSpace(req.HostIP)
	if hostIP == "" {
		hostIP = DefaultHostBindIP
	}
	if hostIP != DefaultHostBindIP {
		return HealthProbeResult{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("health probe host IP %q is forbidden; must bind strictly to %q", hostIP, DefaultHostBindIP),
			"bind OpenClaw Gateway strictly to 127.0.0.1",
			backend.ErrPolicyViolation,
		)
	}
	port := req.HostPort
	if port == 0 {
		port = DefaultGatewayPort
	}
	if port < 1 || port > 65535 {
		return HealthProbeResult{}, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("invalid gateway port %d", port),
			"specify a port in 1..65535",
			intent.ErrValidation,
		)
	}

	nowFn := p.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	start := nowFn()

	runner := p.Runner
	if runner == nil {
		runner = &dockerruntime.ExecCommandRunner{}
	}
	bin, err := validateSBXBinary(p.SBXBinary)
	if err != nil {
		return HealthProbeResult{}, err
	}

	args := []string{"exec", "--no-input"}
	if req.EnvFile != "" {
		args = append(args, "--env-file", req.EnvFile)
	}
	args = append(append(args, req.SandboxName), HealthArgv()...)
	cmdRes, cmdErr := runner.Run(ctx, dockerruntime.CommandSpec{
		Bin:  bin,
		Args: args,
	})

	combined := RedactSecrets(strings.TrimSpace(joinOutput(cmdRes.Stdout, cmdRes.Stderr)))
	outRes := HealthProbeResult{
		Protocol:    coreopenclaw.RequiredGatewayProtocol,
		AuthMode:    coreopenclaw.RequiredGatewayAuthMode,
		BindAddress: hostIP,
		Port:        port,
		Latency:     nowFn().Sub(start),
		Details:     combined,
	}

	if cmdErr != nil {
		outRes.Healthy = false
		outRes.GatewayReady = false
		return outRes, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodeTransient,
			fmt.Sprintf("openclaw gateway health probe failed: %s", firstNonEmpty(combined, RedactSecrets(cmdErr.Error()))),
			"verify OpenClaw Gateway process is running inside the sandbox",
			sanitizeError(cmdErr),
		)
	}

	lower := strings.ToLower(combined)
	eventLoopOK := strings.Contains(lower, "event loop: ok") || !strings.Contains(lower, "event loop: fail")
	if p.CheckLoopbackHTTP {
		httpURL := fmt.Sprintf("http://%s:%d/", DefaultHostBindIP, port)
		client := p.HTTPClient
		if client == nil {
			client = &http.Client{Timeout: 3 * time.Second}
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
		if err != nil {
			return outRes, sanitizeError(err)
		}
		resp, err := client.Do(httpReq)
		if err != nil {
			outRes.Healthy = false
			outRes.GatewayReady = false
			return outRes, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("loopback HTTP health check failed on %s: %s", httpURL, RedactSecrets(err.Error())),
				"ensure port 18789 is published on 127.0.0.1 and gateway HTTP server is listening",
				sanitizeError(err),
			)
		}
		_ = resp.Body.Close()
		// 200 or 401 (device-ed25519 auth enforced) proves the gateway HTTP server is up.
		if resp.StatusCode >= 500 {
			outRes.Healthy = false
			outRes.GatewayReady = false
			return outRes, backend.NewError(
				intent.TargetLocal,
				backend.ComponentRuntime,
				backend.ErrorCodeTransient,
				fmt.Sprintf("loopback HTTP health check returned %d", resp.StatusCode),
				"inspect OpenClaw Gateway state inside the sandbox",
				nil,
			)
		}
	}

	outRes.Healthy = true
	outRes.GatewayReady = true
	outRes.EventLoopOK = eventLoopOK
	outRes.Latency = nowFn().Sub(start)
	if outRes.Details == "" {
		outRes.Details = "gateway health check passed"
	}
	return outRes, nil
}

func joinOutput(stdout, stderr []byte) string {
	out := strings.TrimSpace(string(stdout))
	errOut := strings.TrimSpace(string(stderr))
	switch {
	case out != "" && errOut != "":
		return out + "; " + errOut
	case errOut != "":
		return errOut
	default:
		return out
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
