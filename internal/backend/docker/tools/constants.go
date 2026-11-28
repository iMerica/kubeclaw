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

	// DefaultBrowserEntrypoint is the in-container launcher: the image's own socat, which serves
	// Chromium's --remote-debugging-pipe on a unix socket (bypassing run.sh, which hardcodes
	// --no-sandbox and a TCP socat forwarder).
	DefaultBrowserEntrypoint = "socat"

	// PinnedBrowserProduct, PinnedBrowserRevision and PinnedBrowserProtocol are the
	// Browser.getVersion values of DefaultBrowserImage, captured live over the pipe
	// (`--version` prints "Chromium 159.0.8154.13"; the pipe reports product "Chrome/...").
	PinnedBrowserProduct  = "Chrome/159.0.8154.13"
	PinnedBrowserRevision = "@4d790f9eb4c8abe65b8aaa3feba664e7c734ba56"
	PinnedBrowserProtocol = "1.3"

	// ChromiumBinary is the headless-shell binary the launcher execs.
	ChromiumBinary = "/headless-shell/headless-shell"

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

	// SeccompVMDir is the only directory inside the sbx microVM from which the Docker CLI may read
	// the browser seccomp profile. It must be a read-only mount the agent uid cannot write; the
	// Manager verifies content hash and non-writability before every launch.
	SeccompVMDir = "/opt/kubeclaw"

	// DefaultBrowserPidsLimit caps processes in the browser container.
	DefaultBrowserPidsLimit = "512"

	// DefaultBrowserMemory caps browser container memory (swap capped to the same value).
	DefaultBrowserMemory = "1g"

	// DefaultBrowserProxyServer is the sbx egress proxy inside the microVM (W0-P03). All browser
	// traffic, including loopback and bridge addresses, is forced through it so network policy
	// applies to page JavaScript too.
	DefaultBrowserProxyServer = "http://gateway.docker.internal:3128"

	// BrowserProxyBypassList removes Chromium's implicit loopback proxy bypass.
	BrowserProxyBypassList = "<-loopback>"

	// BrowserWebRTCPolicy stops WebRTC UDP from bypassing the proxy.
	BrowserWebRTCPolicy = "disable_non_proxied_udp"

	// BrokerHostAlias is the name OpenClaw inside the microVM uses to reach the host broker
	// through the sbx proxy, which also substitutes the broker token placeholder (W0-P03 §5).
	BrokerHostAlias = "host.docker.internal"

	// BrokerTokenSecretHost is the only host the broker token secret is bound to. The sbx v0.54
	// proxy rewrites host.docker.internal to localhost before matching secrets, so a binding for
	// host.docker.internal is never substituted (W3-P07 B11, live 401); a localhost binding is
	// (live 101 upgrade). sbx substitutes per host, not per port: the real token is injected on
	// any localhost:<port> the sandbox's network policy admits. The network backend only ever
	// admits the single internal localhost:<broker port> rule and rejects every user localhost
	// or host-alias rule, which keeps substitution confined to the broker.
	BrokerTokenSecretHost = "localhost"

	// BrokerTokenEnv is the sandbox env var holding the broker token placeholder (never the token).
	BrokerTokenEnv = "KUBECLAW_BROWSER_BROKER_TOKEN"

	// BrowserTunnelBinary is the forwarder run via `docker exec -i <containerID>` inside the
	// browser container's network namespace (shipped in chromedp/headless-shell, W0-P08).
	BrowserTunnelBinary = "socat"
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
