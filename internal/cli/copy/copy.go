// Package copy holds the user-facing copy for the kubeclaw root command and
// the top-level command surface. Every string a user reads lives here.
package copy

import "fmt"

const (
	RootShort = "Run OpenClaw locally and in production with one config"
	RootLong  = `KubeClaw runs OpenClaw in an isolated sandbox with default-deny egress,
mediated credentials and governed model access.

One config file (openclaw.yaml) describes what OpenClaw may do. Run it on
your machine with "kubeclaw dev", then ship the same file to Kubernetes with
"kubeclaw deploy". Only the runtime target changes.

Get started:
  kubeclaw dev                 Run OpenClaw locally
  kubeclaw allow api.github.com Allow one outbound host
  kubeclaw policy list         Show what OpenClaw may reach
  kubeclaw deploy --dry-run    Check the config against production`

	GroupCore       = "core"
	GroupCoreName   = "Run OpenClaw:"
	GroupPolicy     = "policy"
	GroupPolicyName = "Policy, models and credentials:"
	GroupOps        = "ops"
	GroupOpsName    = "Health:"

	FlagFile    = "Path to the KubeClaw config file"
	FlagDryRun  = "Show what would change without changing anything"
	DefaultFile = "openclaw.yaml"

	DevUse   = "dev"
	DevShort = "Run OpenClaw locally in an isolated sandbox"
	DevLong  = `Start OpenClaw on this machine from your KubeClaw config.

OpenClaw runs in a local isolated sandbox. Outbound traffic is denied except
for the hosts your policy allows, and credentials are injected on the way
out so OpenClaw never holds them.`

	DeployUse   = "deploy"
	DeployShort = "Deploy the same config to Kubernetes"
	DeployLong  = `Deploy OpenClaw to your Kubernetes cluster from the same config you use
with "kubeclaw dev".

The cluster is checked first. If it cannot enforce your isolation, egress or
credential policy, nothing is changed and the command exits with code 2.`

	ModelUse   = "model"
	ModelShort = "Show or change the model OpenClaw uses"
	ModelLong  = `Manage the model provider and model in your KubeClaw config.

Model calls go through the model gateway. Provider keys stay out of the
OpenClaw sandbox.`

	CredentialUse   = "credential"
	CredentialShort = "Manage credential references"
	CredentialLong  = `Manage the credentials OpenClaw may use.

The config stores references only. Secret values are never written to the
config file and never printed.`

	StatusShort  = "Show OpenClaw health and policy status"
	DoctorShort  = "Diagnose problems and suggest fixes"
	VersionShort = "Print the KubeClaw version"
)

// Deprecated is the notice shown when an obsolete command runs.
func Deprecated(name string) string {
	return fmt.Sprintf("%s is obsolete and will be removed. Use kubeclaw dev or kubeclaw deploy.", name)
}

// ErrNotAvailable reports a command whose implementation is not in this build.
func ErrNotAvailable(name string) string {
	return fmt.Sprintf("kubeclaw %s is not available in this build yet; nothing was changed", name)
}
