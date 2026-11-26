package tools

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/iMerica/kubeclaw/internal/backend"
	dockerruntime "github.com/iMerica/kubeclaw/internal/backend/docker/runtime"
	"github.com/iMerica/kubeclaw/internal/intent"
)

const (
	// DefaultSBXBinary is the default Docker Sandboxes CLI binary name.
	DefaultSBXBinary = dockerruntime.DefaultSBXBinary

	// DefaultDockerBinary is the Docker CLI binary invoked inside the sbx microVM.
	DefaultDockerBinary = "docker"

	// DefaultBrowserImage is the immutable digest-pinned headless-shell Chromium image (ADR-012 / COMPATIBILITY.md).
	DefaultBrowserImage = "chromedp/headless-shell@sha256:381353d3530ab9d579d2fe8b9c0f4519c995617f5a71daf6bb649e2d12005bd9"

	// DefaultBrowserEntrypoint invokes Chromium headless-shell directly (bypassing run.sh which hardcodes --no-sandbox + socat).
	DefaultBrowserEntrypoint = "/headless-shell/headless-shell"

	// ForbiddenBrowserEntrypoint is the upstream wrapper script that injects --no-sandbox and socat (W0-P08 / NT-10).
	ForbiddenBrowserEntrypoint = "/headless-shell/run.sh"

	// DefaultCDPRawPort is Chromium's internal loopback CDP port (never exposed outside the browser network namespace).
	DefaultCDPRawPort = 9222

	// DefaultCDPBrokerPort is the authenticated, policy-filtering CDP Broker port (ADR-012 / C-08).
	DefaultCDPBrokerPort = 9443

	// DefaultHostBindIP restricts all local published endpoints strictly to loopback.
	DefaultHostBindIP = "127.0.0.1"

	// DefaultBrowserUser is the non-root UID:GID inside the browser container (W0-P08 Case 7b).
	DefaultBrowserUser = "1000:1000"

	// DefaultBrowserShmSize sets /dev/shm size to prevent Chromium renderer crashes (ADR-012).
	DefaultBrowserShmSize = "512m"

	// DefaultBrowserTmpfsMount sets an ephemeral non-executable /tmp mount inside the read-only browser container.
	DefaultBrowserTmpfsMount = "/tmp:rw,noexec,nosuid,size=256m"

	// DefaultBrowserUserDataDir stores isolated ephemeral session state inside /tmp.
	DefaultBrowserUserDataDir = "/tmp/chrome-session"

	// SeccompProfileFileName is the filename of the least-privilege Chromium seccomp profile (W0-P08).
	SeccompProfileFileName = "seccomp-chromium.json"
)

//go:embed seccomp-chromium.json
var embeddedSeccompChromiumJSON []byte

// EmbeddedSeccompProfile returns a validated copy of seccomp-chromium.json (W0-P08).
func EmbeddedSeccompProfile() ([]byte, error) {
	if len(embeddedSeccompChromiumJSON) == 0 {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"embedded seccomp-chromium.json is empty",
			"restore internal/backend/docker/tools/seccomp-chromium.json",
			backend.ErrPolicyViolation,
		)
	}
	var parsed struct {
		DefaultAction string `json:"defaultAction"`
		Syscalls      []any  `json:"syscalls"`
	}
	if err := json.Unmarshal(embeddedSeccompChromiumJSON, &parsed); err != nil {
		return nil, fmt.Errorf("invalid embedded seccomp-chromium.json: %w", err)
	}
	if strings.TrimSpace(parsed.DefaultAction) != "SCMP_ACT_ERRNO" || len(parsed.Syscalls) == 0 {
		return nil, backend.NewError(
			intent.TargetLocal,
			backend.ComponentRuntime,
			backend.ErrorCodePolicyViolation,
			"embedded seccomp-chromium.json must default to SCMP_ACT_ERRNO with an explicit allowlist",
			"use the verified W0-P08 seccomp-chromium.json profile",
			backend.ErrPolicyViolation,
		)
	}
	return bytes.Clone(embeddedSeccompChromiumJSON), nil
}
