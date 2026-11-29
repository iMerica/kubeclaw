package diag

import (
	"fmt"
	"strings"
)

// User-facing copy for kubeclaw status, doctor, logs and connect.

const (
	StatusUse   = "status"
	StatusShort = "Show OpenClaw health and policy status"
	StatusLong  = `Show whether OpenClaw is running, where to reach it, and what it may do.

Reads your config (-f). Checks the local run by default; add --deployed to
check the copy running in your Kubernetes cluster.`

	DoctorUse   = "doctor"
	DoctorShort = "Diagnose problems and suggest fixes"
	DoctorLong  = `Check every part of the OpenClaw setup and explain how to fix what fails.

Checks the local run by default; add --deployed for the cluster.
Exit codes: 0 healthy, 1 a check failed, 2 the config asks for something the
target cannot enforce, 3 the local runtime or the cluster is unavailable.`

	LogsUse   = "logs"
	LogsShort = "Show OpenClaw Gateway logs"
	LogsLong  = `Print the OpenClaw Gateway's output. Secrets are redacted.

Shows the local run by default (written by kubeclaw dev); add --deployed for
the cluster. Use --follow to keep streaming.`

	ConnectUse   = "connect"
	ConnectShort = "Open a local tunnel to the deployed OpenClaw Gateway"
	ConnectLong  = `Forward a localhost port to the OpenClaw Gateway running in your cluster
and check its health. Stays open until Ctrl-C.

Signing in through the tunnel is not available yet: the gateway token of a
deployed OpenClaw is not delivered to your machine yet.`

	FlagDeployed   = "Check the copy deployed to Kubernetes instead of the local run"
	FlagContext    = "Kubernetes context to use (default: current context)"
	FlagAdvanced   = "Also show implementation details and identifiers"
	FlagFollow     = "Keep streaming new output until Ctrl-C"
	FlagPort       = "Local port for the tunnel"
	FlagConnWait   = "Stay open until Ctrl-C (false: check health, then exit)"
	FlagFileUsage  = "Path to the KubeClaw config file"
	DefaultCfgFile = "openclaw.yaml"

	StepConnecting = "Connecting to the deployed OpenClaw Gateway..."
	ConnectCtrlC   = "Ctrl-C to disconnect."
	ConnectNoAuth  = "Note: signing in is not available through this tunnel yet. The gateway token of a deployed OpenClaw is not delivered to your machine yet, so browsers and clients cannot authenticate. Health and status work now."
	Disconnected   = "Disconnected."

	DoctorHint         = "Run kubeclaw doctor for details and fixes."
	DoctorHintDeployed = "Run kubeclaw doctor --deployed for details and fixes."
	StatusOK           = "All checks passed."
	NotRunningLocal    = "not running. Start it with kubeclaw dev."
	LocalURLNone       = "none (not running)"
	DeployedURL        = "cluster-internal; run kubeclaw connect for a localhost URL"

	TargetLocal    = "local"
	TargetDeployed = "deployed"
)

// StatusBlock is the status summary.
func StatusBlock(name, target, health, url string, allow []string, creds int, unsafeEnv bool, model string, issues []string) string {
	hosts := "none"
	if len(allow) > 0 {
		hosts = strings.Join(allow, ", ")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "OpenClaw %q (%s): %s\n", name, target, health)
	fmt.Fprintf(&b, "  URL          %s\n", url)
	fmt.Fprintf(&b, "  Egress policy (configured)  deny by default; allowed: %s\n", hosts)
	fmt.Fprintf(&b, "  Credentials  %d configured", creds)
	if unsafeEnv {
		b.WriteString(" (includes unsafe environment exposure)")
	}
	b.WriteByte('\n')
	fmt.Fprintf(&b, "  Model        %s", model)
	for _, i := range issues {
		fmt.Fprintf(&b, "\n  ! %s", i)
	}
	return b.String()
}

// Issue is one failing check in the status summary.
func Issue(title, msg string) string { return title + ": " + msg }

// ModelRoute describes how model calls leave OpenClaw.
func ModelRoute(provider string, gateway, unsafe bool) string {
	switch {
	case unsafe:
		return fmt.Sprintf("%s, direct to the provider (unsafe route, audited)", provider)
	case gateway:
		return fmt.Sprintf("%s, through the model gateway", provider)
	default:
		return provider
	}
}

func Connected(name, url string) string {
	return fmt.Sprintf("OpenClaw %q is reachable at %s (health check passed).", name, url)
}

// Errors. Each says what failed and what to do.

func ErrNoConfig(path string) string {
	return fmt.Sprintf("no config at %s. Pass -f <path>, or run kubeclaw dev --init to write one.", path)
}

func ErrLoad(path string, err error) string {
	return fmt.Sprintf("could not read %s: %v. Fix the file, then run kubeclaw policy check.", path, err)
}

func ErrInvalid(err error) string {
	return fmt.Sprintf("config is invalid: %v. Fix the file, then run kubeclaw policy check.", err)
}

func ErrCapability(err error) string {
	return fmt.Sprintf("the target cannot enforce this config: %v. Change the config (kubeclaw policy check shows what is portable).", err)
}

func ErrNotLocal(target string) string {
	return fmt.Sprintf("config targets %q, not a local run. Add --deployed to check the cluster.", target)
}

func ErrLocalUnavailable(detail string) string {
	return fmt.Sprintf("the local sandbox runtime is not ready: %s Fix it, then rerun.", detail)
}

func ErrClusterUnavailable(cluster string) string {
	return fmt.Sprintf("cannot reach the cluster%s. Check your Kubernetes context (--context) and that the cluster is running, then rerun.", cluster)
}

func ErrUnhealthy(target string) string {
	if target == TargetDeployed {
		return "some checks failed. Apply the fixes above, then rerun kubeclaw doctor --deployed."
	}
	return "some checks failed. Apply the fixes above, then rerun kubeclaw doctor."
}

const (
	MsgLocalInspect = "Could not inspect the local OpenClaw Gateway. Run kubeclaw doctor for details."
	MsgNoLocalLogs  = "no OpenClaw Gateway output yet for this config. Start it with kubeclaw dev, then rerun."
	MsgNotDeployed  = "OpenClaw is not deployed to this cluster and namespace. Run kubeclaw deploy first."
	MsgNotRunning   = "OpenClaw is deployed but not running. Run kubeclaw doctor --deployed to see why."
)

func ErrLogs(err error) string {
	return fmt.Sprintf("could not read OpenClaw Gateway logs: %v. Run kubeclaw doctor, then rerun.", err)
}

func ErrPortBusy(port int, err error) string {
	return fmt.Sprintf("cannot listen on localhost:%d: %v. Pass --port <free port>.", port, err)
}

func ErrTunnel(err error) string {
	return fmt.Sprintf("could not open the tunnel: %v. Run kubeclaw doctor --deployed, then rerun.", err)
}

func ErrGatewayUnhealthy(err error) string {
	return fmt.Sprintf("the tunnel is open but the OpenClaw Gateway did not answer its health check: %v. Run kubeclaw logs --deployed to see why.", err)
}

// Preflight check guidance, keyed by check name.
var checkGuidance = map[string]string{
	"sbx-binary":              "Docker Sandboxes is not installed. Install it (v0.54.0 or newer).",
	"sbx-version":             "Docker Sandboxes is too old. Upgrade to v0.54.0 or newer.",
	"hardware-virtualization": "hardware virtualization is off. Enable it (Apple Silicon, or /dev/kvm on Linux).",
	"sbx-daemon":              "the sandbox daemon is not running. Start Docker Desktop.",
	"docker-login":            "you are not signed in to Docker. Sign in (in CI, use a token on stdin).",
	"default-deny-all":        "the global sandbox policy is not deny-by-default. Restore the Locked Down policy.",
}

// CheckGuidance returns the guidance for a failed preflight check.
func CheckGuidance(name string) string {
	if g, ok := checkGuidance[name]; ok {
		return g
	}
	return "a required check failed."
}
