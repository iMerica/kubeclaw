package production

// User-facing diagnostic copy for production doctor/status output. Normal-mode strings use
// KubeClaw terms only; implementation IDs appear only under --advanced.

const (
	TitleCluster    = "Cluster preparation"
	TitleWorkload   = "Workload"
	TitleSandbox    = "Sandbox isolation"
	TitlePolicy     = "Network policy configuration"
	TitleCredential = "Credentials"
	TitleModel      = "Model gateway"
	TitleOpenClaw   = "OpenClaw Gateway"
	TitlePlacement  = "Placement"

	MsgProbeMissing = "This check could not run, so its health is unknown."
	MsgProbeFailed  = "This check failed to report, so its health is unknown."

	MsgClusterReady    = "The cluster is prepared for isolated workloads."
	MsgClusterPending  = "The cluster still needs preparation before workloads can run."
	MsgClusterUnknown  = "Cluster preparation could not be verified on this cluster."
	MsgWorkloadReady   = "OpenClaw is deployed and running."
	MsgWorkloadMissing = "OpenClaw is not deployed to this cluster and namespace."
	MsgWorkloadDown    = "OpenClaw is deployed but not running."
	MsgSandboxReady    = "OpenClaw runs in a verified isolated sandbox."
	MsgSandboxNot      = "The sandbox isolation of OpenClaw is not verified."
	MsgPolicyReady     = "Installed rules match the default-deny policy in your config. This check compares rules only."
	MsgPolicyNot       = "The installed network policy is missing or differs from your config."
	MsgCredReady       = "Every credential source exists in the cluster."
	MsgCredNone        = "The config uses no credentials."
	MsgCredNot         = "A credential source is missing or invalid."
	MsgModelReady      = "Model calls go through the model gateway with strict auth."
	MsgModelNot        = "The model gateway is not ready, so model calls fail closed."
	MsgModelDirect     = "Model calls go straight to the provider (audited unsafe route)."
	MsgOpenClawReady   = "The OpenClaw Gateway answers its health check."
	MsgOpenClawNot     = "The OpenClaw Gateway does not answer its health check."
	MsgPlacement       = "Implementation identifiers for this workload."

	FixCluster    = "Run `kubeclaw deploy --dry-run` to see the preparation, then `kubeclaw deploy` (needs cluster-admin)."
	FixClusterUnk = "Run `kubeclaw doctor --deployed --advanced` and check the nodes allow isolated networking."
	FixDeploy     = "Run `kubeclaw deploy` to deploy it."
	FixRedeploy   = "Run `kubeclaw deploy` again; if it keeps failing, run `kubeclaw logs --deployed`."
	FixPolicy     = "Run `kubeclaw deploy` to re-apply the policy. Verify enforcement with `kubeclaw doctor --deployed` before relying on the policy."
	FixCredential = "Create the missing source with `kubeclaw credential set`, then run `kubeclaw deploy`."
	FixModel      = "Check the model key Secret named in spec.model exists in the cluster, then run `kubeclaw deploy`."
	FixOpenClaw   = "Run `kubeclaw logs --deployed` to see why, then `kubeclaw deploy`."
	FixGeneric    = "Run `kubeclaw doctor --deployed --advanced` for details."

	StatusHealthy   = "healthy"
	StatusDegraded  = "degraded"
	StatusUnhealthy = "unhealthy"
	StatusUnknown   = "unknown"
)
