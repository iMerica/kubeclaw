package docker

// User-facing diagnostic copy for local doctor/status output. Normal-mode strings must use
// KubeClaw terminology only (no upstream sandbox product names, container IDs or proxy ports).

const (
	CheckTitleRuntime    = "Local runtime"
	CheckTitleSandbox    = "Workload sandbox"
	CheckTitlePolicy     = "Network policy"
	CheckTitleCredential = "Credentials"
	CheckTitleOpenClaw   = "OpenClaw Gateway"
	CheckTitleTools      = "Agent tools"
	CheckTitleBrowser    = "Browser tool"

	MsgProbeMissing     = "This check could not run, so its health is unknown."
	MsgProbeFailed      = "This check failed to report, so its health is unknown."
	MsgRuntimeReady     = "Local runtime prerequisites are satisfied."
	MsgRuntimeNotReady  = "Local runtime prerequisites are not satisfied."
	MsgSandboxReady     = "The workload is running in a verified sandbox."
	MsgSandboxNotReady  = "The workload sandbox is not running or not verified."
	MsgPolicyReady      = "Default-deny network policy is enforced."
	MsgPolicyNotReady   = "Network policy is not enforced or default-deny is not verified."
	MsgCredReady        = "Credentials are mediated and their sources are validated."
	MsgCredUnsafeEnv    = "Some credentials are exposed through environment variables."
	MsgCredNotReady     = "Credentials are not mediated or their sources could not be validated."
	MsgOpenClawReady    = "The OpenClaw Gateway is running and healthy."
	MsgOpenClawNotReady = "The OpenClaw Gateway is not running or not healthy."
	MsgToolsReady       = "Enabled agent tools are configured."
	MsgBrowserDisabled  = "The browser tool is disabled."
	MsgBrowserReady     = "The browser tool is ready behind its authenticated broker."
	MsgBrowserNotReady  = "The browser tool is not ready or its sandbox is not verified."

	RemediationRuntime    = "Run `kubeclaw doctor --advanced` for details and install or start the local runtime."
	RemediationGeneric    = "Run `kubeclaw doctor --advanced` for details, then re-apply the workload."
	RemediationCredential = "Switch credentials to mediated exposure or fix their sources."

	StatusHealthy   = "healthy"
	StatusDegraded  = "degraded"
	StatusUnhealthy = "unhealthy"
	StatusUnknown   = "unknown"

	RedactedValue = "[REDACTED]"
)
