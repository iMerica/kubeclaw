package deploy

import (
	"fmt"
	"strings"
)

// User-facing copy for kubeclaw deploy. Every string a user reads lives here.

const (
	FlagContext = "Kubernetes context to deploy to (default: the current context)"
	FlagWait    = "Wait until OpenClaw is ready (false: apply and exit)"
	FlagTimeout = "How long to wait for OpenClaw to become ready"
	FlagDelete  = "Delete OpenClaw from the cluster, then exit (Secrets you created are kept)"

	StepCheckConfig  = "Checking the config for Kubernetes..."
	StepConnect      = "Connecting to the cluster..."
	StepCheckCluster = "Checking that the cluster can enforce isolation, egress and credential policy..."
	StepApply        = "Applying..."
	StepWait         = "Waiting for OpenClaw to become ready..."
	StepDeleting     = "Deleting OpenClaw from the cluster..."
	StepDeleted      = "OpenClaw deleted. Secrets you created are kept."
	StepNotWaiting   = "Applied. Not waiting for readiness (--wait=false)."

	NextSteps = `Next:
  kubeclaw status           Show health and policy
  kubeclaw doctor           Diagnose problems
  kubeclaw deploy           Apply config changes (safe to rerun)
  kubeclaw deploy --delete  Remove it from the cluster`

	CurrentContext  = "the current context"
	ErrNotPortable  = "this config has local-only settings that production cannot enforce (see above). Fix them and rerun. Nothing was changed."
	ErrDeleteDryRun = "--delete and --dry-run cannot be combined; nothing was changed. Run kubeclaw deploy --dry-run to see the plan, or --delete to remove OpenClaw."

	DryRunFooter = "Dry run: nothing was changed. Cluster checks that start short-lived test pods run on a real deploy, before anything else changes."
)

// Plan prints what a deploy would do.
func PlanText(name, ns, cluster string, exists bool, allow []string, creds int, prep []string) string {
	action := "create"
	if exists {
		action = "update (already deployed)"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Plan for OpenClaw %q in namespace %q on %s:\n", name, ns, cluster)
	fmt.Fprintf(&b, "  Action       %s\n", action)
	fmt.Fprintf(&b, "  Egress       deny by default; allowed: %s\n", hostsOrNone(allow))
	fmt.Fprintf(&b, "  Credentials  %d, injected on the way out (OpenClaw never holds them)\n", creds)
	fmt.Fprintf(&b, "  Persistence  kept on the cluster volume across restarts\n")
	if len(prep) == 0 {
		b.WriteString("  Cluster      ready")
	} else {
		b.WriteString("  Cluster      needs preparation before deploy can run:")
		for _, p := range prep {
			b.WriteString("\n    - " + p)
		}
	}
	return b.String()
}

// Ready prints the status block after a deploy.
func Ready(name, ns, cluster string, allow []string, creds int) string {
	return fmt.Sprintf(`OpenClaw %q is ready in namespace %q on %s.
  Sandbox      verified isolated runtime
  Egress       deny by default; allowed: %s
  Credentials  %d, injected on the way out (OpenClaw never holds them)
  Model calls  through the model gateway`, name, ns, cluster, hostsOrNone(allow), creds)
}

func hostsOrNone(allow []string) string {
	if len(allow) == 0 {
		return "none"
	}
	return strings.Join(allow, ", ")
}

// PrepChange describes one cluster preparation step a user must apply.
func PrepChange(kind, target, field, to string) string {
	switch kind {
	case "NodeSysctl":
		return fmt.Sprintf("set %s=%s on node %s", field, to, target)
	case "ConfigMap", "Deployment":
		return fmt.Sprintf("set %s to %s on %s", field, to, target)
	default:
		return fmt.Sprintf("%s %s: %s -> %s", kind, target, field, to)
	}
}

const PrepUnverifiable = "node settings could not be read for this cluster; deploy cannot verify them"

// UnsafeAudit is printed whenever the unsafe direct model route is active.
func UnsafeAudit(name string) string {
	return fmt.Sprintf("warning: %q uses model.gateway.unsafeAllowDirectEgress: model calls go straight to the provider with no model policy (allowed models, rate limits). This was recorded in the audit log.", name)
}

// Errors. Each says what failed and what to do.

func ErrNoConfig(path string) string {
	return fmt.Sprintf("no config at %s. Run kubeclaw dev --init to write one, or pass -f <path>.", path)
}

func ErrLoad(path string, err error) string {
	return fmt.Sprintf("could not read %s: %v. Fix the file, then run kubeclaw policy check.", path, err)
}

func ErrInvalid(err error) string {
	return fmt.Sprintf("config is invalid for Kubernetes: %v. Fix the file, then run kubeclaw policy check.", err)
}

func ErrCapability(err error) string {
	return fmt.Sprintf("the cluster cannot enforce this config: %v. Change the config (kubeclaw policy check shows what is portable). Nothing was changed.", err)
}

func ErrClusterUnavailable(cluster string, err error) string {
	return fmt.Sprintf("could not reach the cluster %s or its sandbox control plane: %v. Check your kubeconfig and --context, then rerun. Nothing was changed.", cluster, err)
}

func ErrPrep(steps []string) string {
	return fmt.Sprintf("the cluster needs preparation first; kubeclaw deploy never changes nodes or cluster DNS:\n  - %s\nAsk your cluster admin to apply these, then rerun. Nothing was changed.", strings.Join(steps, "\n  - "))
}

func ErrPreflight(check, msg, fix string) string {
	if g, ok := checkGuidance[check]; ok {
		return fmt.Sprintf("the cluster failed a required check: %s Nothing was changed.", g)
	}
	return fmt.Sprintf("the cluster failed a required check: %s. %s. Nothing was changed.", msg, fix)
}

var checkGuidance = map[string]string{
	"substrate-control-plane":       "the sandbox control plane is not ready. Install or repair it, then rerun.",
	"substrate-trust-bundles":       "the sandbox control plane trust bundles are missing. Repair the control plane install, then rerun.",
	"gvisor-sandboxconfig":          "no isolated sandbox runtime is configured on the cluster. Install it, then rerun.",
	"node-proxy-arp":                "node networking is not set up for sandboxes (proxy_arp). Ask your cluster admin to enable it, then rerun.",
	"egress-dns-lookup-family":      "egress DNS is not set to IPv4 lookups. Ask your cluster admin to fix it, then rerun.",
	"cni-networkpolicy-enforcement": "the cluster network does not enforce NetworkPolicy, so egress cannot be denied by default. Use a cluster with an enforcing network plugin.",
	"cluster-probe":                 "the cluster checks could not run. Check your access rights, then rerun.",
}

func ErrApply(err error) string {
	return fmt.Sprintf("deploy did not finish: %v. Fix the reported problem and rerun kubeclaw deploy (it is safe to rerun).", err)
}

func ErrNotReady(timeout string) string {
	return fmt.Sprintf("OpenClaw was applied but not ready within %s. Run kubeclaw status, or rerun with a longer --timeout.", timeout)
}

func ErrDelete(err error) string {
	return fmt.Sprintf("delete did not finish: %v. Rerun kubeclaw deploy --delete.", err)
}

func ErrBadTimeout(d string) string {
	return fmt.Sprintf("--timeout %s must be greater than zero.", d)
}

func ErrAudit(err error) string {
	return fmt.Sprintf("could not write the audit log: %v. Check that ~/.kubeclaw is writable. Nothing was changed.", err)
}
