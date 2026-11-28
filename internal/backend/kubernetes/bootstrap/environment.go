package bootstrap

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/iMerica/kubeclaw/internal/backend"
	"github.com/iMerica/kubeclaw/internal/intent"
)

// ADR-016.3: bootstrap owns two environment settings that upstream Agent
// Substrate leaves to the operator:
//
//   - E1: upstream manifests/ate-install/atenet-egress.yaml ships
//     dns_lookup_family: ALL in every dns_cache_config of ConfigMap
//     ate-system/atenet-egress (key envoy.yaml). On IPv4-only clusters that
//     yields 503 UF, so bootstrap rewrites every occurrence to V4_ONLY and
//     rolls the atenet-egress Deployment (Envoy reads the file at start).
//   - E2: upstream hack/create-kind-cluster.sh runs
//     `docker exec <node> sysctl net.ipv4.conf.all.proxy_arp=1` (and
//     `sysctl -e net.ipv6.conf.all.proxy_ndp=1`) once at cluster creation.
//     It does not survive a node restart. Bootstrap plans the same change per
//     failing node and applies it through a NodeSysctlSetter.

const (
	// AnnotationEgressDNSFamily is set on the atenet-egress pod template so a
	// ConfigMap rewrite rolls the Envoy pods.
	AnnotationEgressDNSFamily = "kubeclaw.ai/egress-dns-lookup-family"
	// ProxyNDPSysctl is set best effort alongside proxy_arp, as upstream does.
	ProxyNDPSysctl = "net.ipv6.conf.all.proxy_ndp"

	EnvChangeConfigMap  = "ConfigMap"
	EnvChangeDeployment = "Deployment"
	EnvChangeNodeSysctl = "NodeSysctl"
)

// EnvironmentChange is one planned or applied environment mutation.
type EnvironmentChange struct {
	Kind   string `json:"kind"`
	Target string `json:"target"`
	Field  string `json:"field"`
	From   string `json:"from"`
	To     string `json:"to"`
}

// String renders the change for dry-run output.
func (c EnvironmentChange) String() string {
	return fmt.Sprintf("%s %s: %s %s -> %s", c.Kind, c.Target, c.Field, c.From, c.To)
}

// EnvironmentPlan is the result of ReconcileEnvironment.
type EnvironmentPlan struct {
	DryRun       bool                `json:"dryRun"`
	IPv4Only     bool                `json:"ipv4Only"`
	TargetFamily string              `json:"targetFamily"`
	Changes      []EnvironmentChange `json:"changes"`
	Notes        []string            `json:"notes,omitempty"`
}

// NodeSysctlSetter writes a sysctl on a node. Implementations must not use a
// shell; values are fixed by bootstrap, never user input.
type NodeSysctlSetter interface {
	SetSysctl(ctx context.Context, node, key, value string, bestEffort bool) error
}

// EnvironmentOptions configures ReconcileEnvironment.
type EnvironmentOptions struct {
	// Namespace hosting atenet-egress (defaults to ate-system).
	Namespace string
	// DualStackIPv6Verified keeps dns_lookup_family: ALL (no rewrite).
	DualStackIPv6Verified bool
	// AllowPrivilegedInstall is required for any mutation: the atenet-egress
	// ConfigMap rewrite and rollout (E1) and node sysctls (E2). All consents
	// are checked before the first write.
	AllowPrivilegedInstall bool
	// NodeInspector reads proxy_arp per node (required for the sysctl step).
	NodeInspector NodeSysctlInspector
	// SysctlSetter applies node sysctls (required when a node needs a change and DryRun is false).
	SysctlSetter NodeSysctlSetter
	// DryRun computes and returns the plan without mutating anything.
	DryRun bool
}

// ReconcileEnvironment plans, and unless DryRun applies, the ADR-016.3
// environment settings. It is idempotent: a converged cluster yields no changes.
// Every failure is returned as an error (fail closed); nothing is skipped silently.
func ReconcileEnvironment(ctx context.Context, cs kubernetes.Interface, opts EnvironmentOptions) (*EnvironmentPlan, error) {
	if cs == nil {
		return nil, envError(backend.ErrorCodeBackendUnavailable, "kubernetes clientset is nil", "provide a clientset", nil)
	}
	ns := valueOrDefault(strings.TrimSpace(opts.Namespace), SubstrateNamespace)
	plan := &EnvironmentPlan{DryRun: opts.DryRun}

	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, envError(backend.ErrorCodeTransient, "list nodes failed", "verify API access", err)
	}
	if len(nodes.Items) == 0 {
		return nil, envError(backend.ErrorCodeCapabilityUnsupported, "cluster has no nodes", "add nodes before bootstrap", nil)
	}
	plan.IPv4Only = clusterIPv4Only(nodes.Items)

	// Plan everything first; no write happens before every consent and
	// prerequisite check passes.
	var applyE1 func() error
	switch {
	case opts.DualStackIPv6Verified:
		plan.TargetFamily = DNSLookupFamilyDualStack
		plan.Notes = append(plan.Notes, "DualStackIPv6Verified=true: dns_lookup_family left unchanged")
	case !plan.IPv4Only:
		plan.Notes = append(plan.Notes, "cluster has IPv6 node or pod addresses: dns_lookup_family left unchanged (V4_ONLY would strand IPv6)")
	default:
		plan.TargetFamily = DNSLookupFamilyV4Only
		if applyE1, err = planEgressDNS(ctx, cs, ns, plan); err != nil {
			return nil, err
		}
	}
	failing, err := planProxyARP(ctx, nodes.Items, plan, opts)
	if err != nil {
		return nil, err
	}
	if opts.DryRun || len(plan.Changes) == 0 {
		return plan, nil
	}
	if !opts.AllowPrivilegedInstall {
		targets := make([]string, 0, len(plan.Changes))
		for _, c := range plan.Changes {
			targets = append(targets, c.Kind+" "+c.Target)
		}
		return nil, backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, backend.ErrorCodePolicyViolation,
			fmt.Sprintf("environment changes need explicit privileged consent: %s", strings.Join(targets, ", ")),
			"set AllowPrivilegedInstall=true, or run with DryRun to review", intent.ErrValidation)
	}
	if len(failing) > 0 && opts.SysctlSetter == nil {
		return nil, envError(backend.ErrorCodeCapabilityUnsupported, "no NodeSysctlSetter configured", "configure a node sysctl setter for this cluster type", nil)
	}
	if applyE1 != nil {
		if err := applyE1(); err != nil {
			return nil, err
		}
	}
	if err := applyProxyARP(ctx, nodes.Items, failing, opts); err != nil {
		return nil, err
	}
	return plan, nil
}

// planEgressDNS records E1 changes and returns the function that applies them.
func planEgressDNS(ctx context.Context, cs kubernetes.Interface, ns string, plan *EnvironmentPlan) (func() error, error) {
	cm, err := cs.CoreV1().ConfigMaps(ns).Get(ctx, "atenet-egress", metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, envError(backend.ErrorCodeBackendUnavailable, fmt.Sprintf("ConfigMap %s/atenet-egress not found", ns), "install Agent Substrate atenet-egress first", nil)
	}
	if err != nil {
		return nil, envError(backend.ErrorCodeTransient, "get atenet-egress ConfigMap failed", "verify API access", err)
	}
	patched, changes := RewriteDNSLookupFamily(cm.Data, DNSLookupFamilyV4Only)
	for i := range changes {
		changes[i].Target = ns + "/atenet-egress" + changes[i].Target
	}
	if fams := dnsLookupFamilies(patched); len(fams) == 0 || slices.ContainsFunc(fams, func(f string) bool { return f != DNSLookupFamilyV4Only }) {
		return nil, envError(backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("ConfigMap %s/atenet-egress dns_lookup_family cannot be rewritten to %s safely (found %v after rewrite)", ns, DNSLookupFamilyV4Only, fams),
			"edit the ConfigMap to block-style dns_lookup_family: V4_ONLY lines and rerun", nil)
	}
	plan.Changes = append(plan.Changes, changes...)

	dep, err := cs.AppsV1().Deployments(ns).Get(ctx, "atenet-egress", metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, envError(backend.ErrorCodeBackendUnavailable, fmt.Sprintf("Deployment %s/atenet-egress not found", ns), "install Agent Substrate atenet-egress first", nil)
	}
	if err != nil {
		return nil, envError(backend.ErrorCodeTransient, "get atenet-egress Deployment failed", "verify API access", err)
	}
	cur := dep.Spec.Template.Annotations[AnnotationEgressDNSFamily]
	rollout := len(changes) > 0 || cur != DNSLookupFamilyV4Only
	if rollout {
		plan.Changes = append(plan.Changes, EnvironmentChange{
			Kind: EnvChangeDeployment, Target: ns + "/atenet-egress",
			Field: "spec.template.metadata.annotations[" + AnnotationEgressDNSFamily + "]",
			From:  valueOrDefault(cur, "<unset>"), To: DNSLookupFamilyV4Only,
		})
	}
	if !rollout {
		return nil, nil
	}
	return func() error {
		if len(changes) > 0 {
			upd := cm.DeepCopy()
			upd.Data = patched
			if _, err := cs.CoreV1().ConfigMaps(ns).Update(ctx, upd, metav1.UpdateOptions{}); err != nil {
				return envError(backend.ErrorCodeTransient, "update atenet-egress ConfigMap failed", "retry", err)
			}
		}
		{
			upd := dep.DeepCopy()
			if upd.Spec.Template.Annotations == nil {
				upd.Spec.Template.Annotations = map[string]string{}
			}
			upd.Spec.Template.Annotations[AnnotationEgressDNSFamily] = DNSLookupFamilyV4Only
			if _, err := cs.AppsV1().Deployments(ns).Update(ctx, upd, metav1.UpdateOptions{}); err != nil {
				return envError(backend.ErrorCodeTransient, "roll atenet-egress Deployment failed", "retry", err)
			}
		}
		return nil
	}, nil
}

// RewriteDNSLookupFamily returns a copy of data with every dns_lookup_family
// value set to family, preserving indentation and trailing comments, plus one
// change per rewritten line. It is pure and idempotent.
func RewriteDNSLookupFamily(data map[string]string, family string) (map[string]string, []EnvironmentChange) {
	out := make(map[string]string, len(data))
	var changes []EnvironmentChange
	keys := make([]string, 0, len(data))
	for k := range data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		lines := strings.Split(data[k], "\n")
		for i, line := range lines {
			v, ok := parseDNSFamilyLine(line)
			if !ok || v == family {
				continue
			}
			idx := strings.Index(line, "dns_lookup_family:")
			rest := line[idx+len("dns_lookup_family:"):]
			comment := ""
			if c := strings.IndexByte(rest, '#'); c >= 0 {
				comment = " " + rest[c:]
			}
			lines[i] = line[:idx] + "dns_lookup_family: " + family + comment
			changes = append(changes, EnvironmentChange{
				Kind: EnvChangeConfigMap, Target: fmt.Sprintf("[%s]:%d", k, i+1),
				Field: "dns_lookup_family", From: v, To: family,
			})
		}
		out[k] = strings.Join(lines, "\n")
	}
	return out, changes
}

// planProxyARP records E2 changes and returns the failing nodes.
func planProxyARP(ctx context.Context, nodes []corev1.Node, plan *EnvironmentPlan, opts EnvironmentOptions) ([]string, error) {
	if opts.NodeInspector == nil {
		return nil, envError(backend.ErrorCodeCapabilityUnsupported, "no NodeSysctlInspector configured; cannot verify "+RequiredProxyARPSysctl, "configure a node sysctl inspector", nil)
	}
	st, err := opts.NodeInspector.InspectNodes(ctx, nodes)
	if err != nil {
		return nil, envError(backend.ErrorCodeTransient, "inspect node sysctls failed", "retry", err)
	}
	failing := st.FailingNodes
	if !st.AllProxyARPEnabled && len(failing) == 0 {
		for _, n := range nodes {
			failing = append(failing, n.Name)
		}
	}
	for _, n := range failing {
		plan.Changes = append(plan.Changes, EnvironmentChange{Kind: EnvChangeNodeSysctl, Target: n, Field: RequiredProxyARPSysctl, From: "!=1", To: "1"})
	}
	return failing, nil
}

func applyProxyARP(ctx context.Context, nodes []corev1.Node, failing []string, opts EnvironmentOptions) error {
	if len(failing) == 0 {
		return nil
	}
	for _, n := range failing {
		if err := opts.SysctlSetter.SetSysctl(ctx, n, RequiredProxyARPSysctl, "1", false); err != nil {
			return envError(backend.ErrorCodeBackendUnavailable, "set "+RequiredProxyARPSysctl+" on node "+n+" failed", "set it manually and rerun", err)
		}
		if err := opts.SysctlSetter.SetSysctl(ctx, n, ProxyNDPSysctl, "1", true); err != nil {
			return envError(backend.ErrorCodeBackendUnavailable, "set "+ProxyNDPSysctl+" on node "+n+" failed", "set it manually and rerun", err)
		}
	}
	// Verify: never report success on a write that did not take.
	after, err := opts.NodeInspector.InspectNodes(ctx, nodes)
	if err != nil {
		return envError(backend.ErrorCodeTransient, "re-inspect node sysctls failed", "retry", err)
	}
	if !after.AllProxyARPEnabled {
		return envError(backend.ErrorCodeCapabilityUnsupported,
			fmt.Sprintf("%s still not 1 on nodes [%s] after apply", RequiredProxyARPSysctl, strings.Join(after.FailingNodes, ", ")),
			"set the sysctl manually", nil)
	}
	return nil
}

// clusterIPv4Only reports true only when every node InternalIP and pod CIDR
// is IPv4. Unknown or unparsable addresses count as not IPv4-only.
func clusterIPv4Only(nodes []corev1.Node) bool {
	sawV4 := false
	for _, n := range nodes {
		for _, a := range n.Status.Addresses {
			if a.Type != corev1.NodeInternalIP {
				continue
			}
			ip, err := netip.ParseAddr(a.Address)
			if err != nil || !ip.Is4() {
				return false
			}
			sawV4 = true
		}
		cidrs := n.Spec.PodCIDRs
		if len(cidrs) == 0 && n.Spec.PodCIDR != "" {
			cidrs = []string{n.Spec.PodCIDR}
		}
		for _, c := range cidrs {
			pfx, err := netip.ParsePrefix(c)
			if err != nil || !pfx.Addr().Is4() {
				return false
			}
		}
	}
	return sawV4
}

var kindNodeNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)

// KindClusterLabel is the Docker label kind sets on every node container.
const KindClusterLabel = "io.x-k8s.kind.cluster"

var allowedSysctls = map[string]bool{RequiredProxyARPSysctl: true, ProxyNDPSysctl: true}

// KindDockerSysctlSetter mirrors upstream hack/create-kind-cluster.sh for kind
// clusters, where the node name is the Docker container name. It runs
// `docker exec <node> sysctl [-e] -w key=value` without a shell.
type KindDockerSysctlSetter struct {
	// ClusterName is the expected kind cluster; the target container must
	// carry label io.x-k8s.kind.cluster=<ClusterName>. Required.
	ClusterName string
	// Run executes a command (defaults to os/exec). Injected in tests.
	Run func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// SetSysctl implements NodeSysctlSetter.
func (k KindDockerSysctlSetter) SetSysctl(ctx context.Context, node, key, value string, bestEffort bool) error {
	if !kindNodeNameRe.MatchString(node) {
		return fmt.Errorf("invalid node name %q", node)
	}
	if !allowedSysctls[key] || value != "1" {
		return fmt.Errorf("sysctl %s=%s is not permitted", key, value)
	}
	if !kindNodeNameRe.MatchString(k.ClusterName) {
		return fmt.Errorf("KindDockerSysctlSetter.ClusterName %q is invalid or empty", k.ClusterName)
	}
	run := k.Run
	if run == nil {
		run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	// Confirm the container is a node of the expected kind cluster before exec.
	out, err := run(ctx, "docker", "inspect", "--type", "container", "--format", `{{index .Config.Labels "`+KindClusterLabel+`"}}`, node)
	if err != nil {
		return fmt.Errorf("docker inspect %s: %w", node, err)
	}
	if got := strings.TrimSpace(string(out)); got != k.ClusterName {
		return fmt.Errorf("container %q is not a node of kind cluster %q (label %s=%q)", node, k.ClusterName, KindClusterLabel, got)
	}
	args := []string{"exec", node, "sysctl"}
	if bestEffort {
		args = append(args, "-e")
	}
	args = append(args, "-w", key+"="+value)
	if out, err := run(ctx, "docker", args...); err != nil {
		return fmt.Errorf("docker %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func envError(code backend.ErrorCode, msg, remediation string, cause error) error {
	return backend.NewError(intent.TargetKubernetes, backend.ComponentPreflight, code, msg, remediation, cause)
}
