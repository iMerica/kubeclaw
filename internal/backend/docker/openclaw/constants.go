package openclaw

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	dockerstorage "github.com/iMerica/kubeclaw/internal/backend/docker/storage"
	"github.com/iMerica/kubeclaw/internal/intent"
	coreopenclaw "github.com/iMerica/kubeclaw/internal/openclaw"
)

const (
	// DefaultSBXBinary is the default Docker Sandboxes CLI binary name.
	DefaultSBXBinary = dockerruntime.DefaultSBXBinary

	// DefaultGatewayPort is the OpenClaw Gateway WebSocket/HTTP port inside the microVM.
	DefaultGatewayPort = coreopenclaw.DefaultGatewayPort

	// DefaultHostBindIP restricts published OpenClaw Gateway ports strictly to loopback.
	DefaultHostBindIP = dockerruntime.DefaultHostBindIP

	// DefaultConfigFileName is the canonical OpenClaw configuration filename.
	DefaultConfigFileName = "openclaw.json"

	// DefaultSupervisingKitName is the canonical v3 kit name for supervised OpenClaw Gateway.
	DefaultSupervisingKitName = "kubeclaw-openclaw"

	// DefaultSupervisingKitDirName is the subdirectory storing the generated v3 kit spec.
	DefaultSupervisingKitDirName = "openclaw-kit"

	// OpenClawNodeBinary is the Node.js binary invoked inside the sandbox.
	OpenClawNodeBinary = "node"

	// BrowserBrokerSandboxHost is the host alias OpenClaw inside the sbx microVM uses to reach the
	// host CDP broker (via the sbx proxy, W0-P03 §5). The port and capability are per workload
	// and always come from BrowserCDPURLFunc (ADR-015).
	BrowserBrokerSandboxHost = "host.docker.internal"

	// RawCDPPort is Chromium's raw CDP port; the broker endpoint must never name it.
	RawCDPPort = 9222

	// OpenClawEntrypointScript is the upstream OpenClaw entrypoint inside the image.
	OpenClawEntrypointScript = "/app/dist/index.js"
)

// GatewayArgv returns a fresh copy of the argv slice for launching OpenClaw Gateway.
func GatewayArgv() []string {
	return []string{OpenClawNodeBinary, OpenClawEntrypointScript, "gateway"}
}

// HealthArgv returns a fresh copy of the argv slice for probing OpenClaw Gateway health.
func HealthArgv() []string {
	return []string{OpenClawNodeBinary, OpenClawEntrypointScript, "health"}
}

var secretRedactPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)\bsk-ant-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-(?:proj|svcacct)-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-live-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`(?i)\bsk-[a-z0-9]{16,}`),
	regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}`),
	regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{16,}`),
	regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{20,}`),
	regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	regexp.MustCompile(`(?i)\btskey-(?:auth|api)-[a-z0-9_-]{8,}`),
	regexp.MustCompile(`\bkc-cdp-[0-9a-fA-F]{8,}\b`),
	regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]{12,}`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`(?i)(OPENCLAW_GATEWAY_TOKEN|KUBECLAW_MODEL_GATEWAY_TOKEN|api_?key|secret_?key|access_?token|auth_?token|gateway_?token|password)\s*[:=]\s*("[^"]+"|'[^']+'|[^\s,;]+)`),
}

// cdpCapabilityPathPattern matches the capability segment of a brokered CDP URL (/s/<cap>).
var cdpCapabilityPathPattern = regexp.MustCompile(`/s/[A-Za-z0-9_%.-]+`)

// RedactSecrets replaces any recognized credential or token literals in raw text
// while preserving non-secret kc-ph-* placeholders.
func RedactSecrets(raw string) string {
	if raw == "" {
		return ""
	}
	// ADR-015: a CDP capability URL path segment is a bearer secret even though it has the
	// kc-ph-* shape, so it is redacted before the placeholder-preserving patterns run.
	out := cdpCapabilityPathPattern.ReplaceAllString(raw, "/s/[REDACTED]")
	for _, pat := range secretRedactPatterns {
		out = pat.ReplaceAllStringFunc(out, func(match string) string {
			if strings.Contains(match, "kc-ph-") {
				return match
			}
			return "[REDACTED]"
		})
	}
	return out
}

func sanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var be *backend.BackendError
	if errors.As(err, &be) {
		return err
	}
	msg := err.Error()
	redacted := RedactSecrets(msg)
	if redacted == msg {
		return err
	}
	return errors.New(redacted)
}

func validateSBXBinary(raw string) (string, error) {
	bin := strings.TrimSpace(raw)
	if bin == "" {
		bin = DefaultSBXBinary
	}
	if strings.TrimSpace(raw) != raw || strings.HasPrefix(bin, "-") || strings.ContainsAny(bin, "\x00\n\r\t ") {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"sbx binary must be non-empty without leading '-' or control characters (C-01)",
			"configure a valid sbx binary path",
			intent.ErrValidation,
		)
	}
	// Allowlist, not a shell denylist: only a binary named exactly "sbx" may be executed.
	if base := filepath.Base(bin); base != DefaultSBXBinary {
		return "", backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("sbx binary base name %q must be %q; shells and arbitrary binaries are forbidden (C-01)", base, DefaultSBXBinary),
			"invoke sbx directly via argv slices",
			backend.ErrPolicyViolation,
		)
	}
	return bin, nil
}

func validateNoSecretOutput(label, raw string) error {
	if err := dockerstorage.ScanZeroSecrets([]byte(raw)); err != nil {
		return backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			fmt.Sprintf("%s contained secret-like material and was blocked", label),
			"ensure OpenClaw config and probe output contain zero plaintext credentials",
			err,
		)
	}
	return nil
}
