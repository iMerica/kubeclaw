package dev

import (
	"fmt"
	"strings"
)

// User-facing copy for kubeclaw dev. Every string a user reads lives here.

const (
	FlagInit          = "Write a starter local config to the config file path, then exit"
	FlagWait          = "Stay attached until Ctrl-C (false: start, check health, stop, exit)"
	FlagDown          = "Stop OpenClaw and delete its local sandbox, then exit (state is kept)"
	FlagTimeout       = "How long to wait for OpenClaw to become healthy"
	FlagModelEndpoint = "Model endpoint URL for the direct local route (default: the provider's public API)"

	StepCheck    = "Checking the local sandbox runtime..."
	StepStart    = "Starting OpenClaw in an isolated sandbox..."
	StepStopping = "Stopping OpenClaw..."
	StepStopped  = "OpenClaw stopped. Your state is kept; run kubeclaw dev to start again."
	StepDown     = "OpenClaw stopped and its local sandbox deleted. Your state is kept."
	StepSmokeOK  = "OpenClaw started and passed its health check; stopped (--wait=false)."

	NextSteps = `Next:
  Open the URL above and sign in with the gateway token
  kubeclaw status    Show health and policy
  kubeclaw doctor    Diagnose problems
  Ctrl-C             Stop OpenClaw`

	// Config template comment for the unsafe direct model route.
	InitWritten = "Wrote %s. Set %s in your shell, then run kubeclaw dev."
)

// InitDone reports the starter config path and the env var holding the model key.
func InitDone(path, env string) string { return fmt.Sprintf(InitWritten, path, env) }

// Running prints the status block.
func Running(name, url, tokenFile string, allow []string, creds int, browser bool) string {
	hosts := "none"
	if len(allow) > 0 {
		hosts = strings.Join(allow, ", ")
	}
	b := "off"
	if browser {
		b = "on"
	}
	return fmt.Sprintf(`OpenClaw %q is running.
  URL          %s
  Egress       deny by default; allowed: %s
  Credentials  %d, injected on the way out (OpenClaw never holds them)
  Browser      %s
  Token        OPENCLAW_GATEWAY_TOKEN in %s (new on every start)`, name, url, hosts, creds, b, tokenFile)
}

// UnsafeAudit is printed whenever the unsafe direct model route is active.
func UnsafeAudit(name string) string {
	return fmt.Sprintf("warning: %q uses model.gateway.unsafeAllowDirectEgress: model calls go straight to the provider with no model policy (allowed models, rate limits). This was recorded in the audit log.", name)
}

// Errors. Each says what failed and what to do.

func ErrNoConfig(path string) string {
	return fmt.Sprintf("no config at %s. Run kubeclaw dev --init to write a starter config, or pass -f <path>.", path)
}

func ErrConfigExists(path string) string {
	return fmt.Sprintf("%s already exists; nothing was written. Remove it or pass -f <new path> with --init.", path)
}

func ErrWriteConfig(path string, err error) string {
	return fmt.Sprintf("could not write %s: %v. Check the directory exists and is writable.", path, err)
}

func ErrLoad(path string, err error) string {
	return fmt.Sprintf("could not read %s: %v. Fix the file, then run kubeclaw policy check.", path, err)
}

func ErrInvalid(err error) string {
	return fmt.Sprintf("config is invalid: %v. Fix the file, then run kubeclaw policy check.", err)
}

func ErrNotLocal(target string) string {
	return fmt.Sprintf("config targets %q; kubeclaw dev runs only local configs. Use kubeclaw deploy, or set spec.runtime.target: local.", target)
}

func ErrCapability(err error) string {
	return fmt.Sprintf("the local runtime cannot enforce this config: %v. Change the config (kubeclaw policy check shows what is portable); nothing was started.", err)
}

const ErrNoLocalGateway = "this config sends model calls through a model gateway, and local runs have none. Set spec.model.gateway.unsafeAllowDirectEgress: true to call the provider directly (audited), or use kubeclaw deploy. Nothing was started."

func ErrNoModelEndpoint(provider string) string {
	return fmt.Sprintf("no default model endpoint for provider %q on the direct local route. Pass --model-endpoint https://<provider API>.", provider)
}

func ErrBadModelEndpoint(raw string) string {
	return fmt.Sprintf("--model-endpoint %q must be an https URL with a host. Fix the flag and rerun.", raw)
}

func ErrRuntimeUnavailable(detail string) string {
	return fmt.Sprintf("the local sandbox runtime is not ready: %s Run kubeclaw doctor for details, fix it, then rerun kubeclaw dev.", detail)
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

func ErrStart(err error) string {
	return fmt.Sprintf("OpenClaw did not start: %v. Run kubeclaw doctor, fix the reported problem, then rerun kubeclaw dev.", err)
}

func ErrUnhealthy(timeout string) string {
	return fmt.Sprintf("OpenClaw started but was not healthy within %s. Run kubeclaw doctor, or rerun with a longer --timeout.", timeout)
}

func ErrAlreadyRunning(name string, pid int) string {
	return fmt.Sprintf("OpenClaw %q is already running from kubeclaw dev (pid %d). Use that terminal, or stop it with Ctrl-C there.", name, pid)
}

func ErrLock(err error) string {
	return fmt.Sprintf("could not take the local run lock: %v. Check that ~/.kubeclaw is writable.", err)
}

func ErrStop(err error) string {
	return fmt.Sprintf("OpenClaw did not stop cleanly: %v. Run kubeclaw dev --down to clean up.", err)
}

const MsgOversizeLogLine = "[oversized log line omitted]"
