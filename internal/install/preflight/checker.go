package preflight

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrPreflightBlocked is returned when one or more blocking preflight checks fail.
var ErrPreflightBlocked = errors.New("production preflight blocked")

// Checker runs read-only production cluster preflight checks and classifies
// failures into blocking vs remediable findings.
type Checker struct {
	probe Probe
	opts  Options
}

// NewChecker creates a Checker with the given read-only Probe and Options.
func NewChecker(probe Probe, opts Options) *Checker {
	return &Checker{
		probe: probe,
		opts:  opts,
	}
}

// Run executes all read-only preflight checks. It fails closed: any blocking
// failure sets Report.Ready=false and returns an error wrapping ErrPreflightBlocked.
func (c *Checker) Run(ctx context.Context) (Report, error) {
	rep := Report{
		Ready:     false,
		CheckedAt: c.opts.now(),
	}

	if c == nil || c.probe == nil {
		rep.add(CheckResult{
			Name:        "cluster-probe",
			Category:    CategoryVersion,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     "preflight probe is nil",
			Remediation: "configure a valid Kubernetes kubeconfig and Probe",
		})
		return rep, fmt.Errorf("%w: preflight probe is nil", ErrPreflightBlocked)
	}

	c.checkVersion(ctx, &rep)
	c.checkArchitecture(ctx, &rep)
	caps := c.checkAPIResources(ctx, &rep)
	c.checkCNI(ctx, caps, &rep)
	c.checkIsolation(ctx, caps, &rep)
	c.checkStorage(ctx, &rep)
	c.checkGatewayAPI(caps, &rep)
	if c.opts.requirePrivileged() {
		c.checkPrivileges(ctx, &rep)
	}

	if len(rep.Blocking) > 0 {
		rep.Ready = false
		names := make([]string, 0, len(rep.Blocking))
		for _, b := range rep.Blocking {
			names = append(names, b.Name)
		}
		return rep, fmt.Errorf("%w: %s", ErrPreflightBlocked, strings.Join(names, ", "))
	}

	rep.Ready = true
	return rep, nil
}

func (r *Report) add(res CheckResult) {
	r.Checks = append(r.Checks, res)
	switch res.Severity {
	case SeverityBlocking:
		r.Blocking = append(r.Blocking, res)
	case SeverityRemediable:
		r.Remediable = append(r.Remediable, res)
	}
}

func (c *Checker) checkVersion(ctx context.Context, rep *Report) {
	ver, err := c.probe.ServerVersion(ctx)
	if err != nil {
		rep.add(CheckResult{
			Name:        "kubernetes-version",
			Category:    CategoryVersion,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("failed to query Kubernetes version: %v", err),
			Remediation: "verify kubeconfig connectivity to the target cluster API server",
		})
		return
	}
	rep.Cluster.KubernetesVersion = ver.GitVersion
	rep.Cluster.MajorVersion = ver.Major
	rep.Cluster.MinorVersion = ver.Minor

	minMinor := c.opts.minMinor()
	if ver.Major < 1 || (ver.Major == 1 && ver.Minor < minMinor) {
		rep.add(CheckResult{
			Name:        "kubernetes-version",
			Category:    CategoryVersion,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("Kubernetes %s (1.%d) is below minimum supported 1.%d", ver.GitVersion, ver.Minor, minMinor),
			Remediation: fmt.Sprintf("upgrade cluster to Kubernetes >= 1.%d with certificates.k8s.io/v1beta1 enabled", minMinor),
		})
		return
	}
	rep.add(CheckResult{
		Name:     "kubernetes-version",
		Category: CategoryVersion,
		Severity: SeverityOK,
		Required: true,
		Message:  fmt.Sprintf("Kubernetes %s satisfies minimum 1.%d", ver.GitVersion, minMinor),
	})
}

func (c *Checker) checkArchitecture(ctx context.Context, rep *Report) {
	nodes, err := c.probe.Nodes(ctx)
	if err != nil {
		rep.add(CheckResult{
			Name:        "node-architecture",
			Category:    CategoryArchitecture,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("failed to list cluster nodes: %v", err),
			Remediation: "ensure caller has read access to cluster nodes",
		})
		return
	}
	rep.Cluster.NodeCount = len(nodes)
	if len(nodes) == 0 {
		rep.add(CheckResult{
			Name:        "node-architecture",
			Category:    CategoryArchitecture,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     "cluster has zero nodes",
			Remediation: "provision at least one Linux amd64 or arm64 worker node",
		})
		return
	}

	archSet := make(map[string]struct{})
	var unsupported []string
	readyCount := 0
	for _, n := range nodes {
		if n.Ready {
			readyCount++
		}
		if n.Architecture != "" {
			archSet[n.Architecture] = struct{}{}
		}
		if n.OS != "" && n.OS != "linux" {
			unsupported = append(unsupported, fmt.Sprintf("%s(%s/%s)", n.Name, n.OS, n.Architecture))
			continue
		}
		if n.Architecture != "amd64" && n.Architecture != "arm64" {
			unsupported = append(unsupported, fmt.Sprintf("%s(%s)", n.Name, n.Architecture))
		}
	}
	archs := make([]string, 0, len(archSet))
	for a := range archSet {
		archs = append(archs, a)
	}
	sort.Strings(archs)
	rep.Cluster.Architectures = archs

	if len(unsupported) > 0 {
		rep.add(CheckResult{
			Name:        "node-architecture",
			Category:    CategoryArchitecture,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("unsupported node platform(s): %s", strings.Join(unsupported, ", ")),
			Remediation: "use Linux amd64 or arm64 nodes",
		})
		return
	}
	if readyCount == 0 {
		rep.add(CheckResult{
			Name:        "node-architecture",
			Category:    CategoryArchitecture,
			Severity:    SeverityRemediable,
			Required:    true,
			Message:     fmt.Sprintf("0/%d nodes are Ready", len(nodes)),
			Remediation: "wait for worker nodes to reach Ready state before installing",
		})
		return
	}
	rep.add(CheckResult{
		Name:     "node-architecture",
		Category: CategoryArchitecture,
		Severity: SeverityOK,
		Required: true,
		Message:  fmt.Sprintf("%d/%d nodes Ready (%s)", readyCount, len(nodes), strings.Join(archs, ", ")),
	})
}

func (c *Checker) checkAPIResources(ctx context.Context, rep *Report) APICapabilities {
	caps, err := c.probe.APIResources(ctx)
	if err != nil {
		rep.add(CheckResult{
			Name:        "certificates-v1beta1",
			Category:    CategoryCertificates,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("failed to discover API resources: %v", err),
			Remediation: "verify API server discovery access",
		})
		return caps
	}
	rep.Cluster.GatewayAPIPresent = caps.HasGatewayAPI
	rep.Cluster.SubstrateSandboxCfg = caps.HasSubstrateSandboxCfg

	if !caps.HasPodCertificateRequest || !caps.HasClusterTrustBundle {
		var missing []string
		if !caps.HasPodCertificateRequest {
			missing = append(missing, "PodCertificateRequest")
		}
		if !caps.HasClusterTrustBundle {
			missing = append(missing, "ClusterTrustBundle")
		}
		rep.add(CheckResult{
			Name:        "certificates-v1beta1",
			Category:    CategoryCertificates,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("missing required certificate API(s): %s", strings.Join(missing, ", ")),
			Remediation: "enable certificates.k8s.io/v1beta1 (PodCertificateRequest, ClusterTrustBundle, ClusterTrustBundleProjection) on the Kubernetes API server",
		})
		return caps
	}
	rep.add(CheckResult{
		Name:     "certificates-v1beta1",
		Category: CategoryCertificates,
		Severity: SeverityOK,
		Required: true,
		Message:  "PodCertificateRequest and ClusterTrustBundle APIs are available",
	})
	return caps
}

func (c *Checker) checkCNI(ctx context.Context, caps APICapabilities, rep *Report) {
	if !caps.HasNetworkPolicy {
		rep.add(CheckResult{
			Name:        "cni-network-policy",
			Category:    CategoryCNI,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     "networking.k8s.io/v1 NetworkPolicy API is not available",
			Remediation: "use a Kubernetes cluster with NetworkPolicy API and an enforcing CNI (Cilium, Calico, GKE Dataplane V2, or kindnetd)",
		})
		return
	}
	cni, err := c.probe.CNI(ctx)
	if err != nil {
		rep.add(CheckResult{
			Name:        "cni-network-policy",
			Category:    CategoryCNI,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("failed to inspect cluster CNI: %v", err),
			Remediation: "ensure read access to kube-system DaemonSets and verify an enforcing CNI is installed",
		})
		return
	}
	rep.Cluster.CNI = cni.Name
	rep.Cluster.CNIEnforcesPolicy = cni.EnforcesPolicy
	if !cni.EnforcesPolicy {
		rep.add(CheckResult{
			Name:        "cni-network-policy",
			Category:    CategoryCNI,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("CNI %q does not enforce NetworkPolicy (%s)", cni.Name, cni.Details),
			Remediation: "install a NetworkPolicy-enforcing CNI (Cilium, Calico, GKE Dataplane V2, or kindnetd)",
		})
		return
	}
	rep.add(CheckResult{
		Name:     "cni-network-policy",
		Category: CategoryCNI,
		Severity: SeverityOK,
		Required: true,
		Message:  fmt.Sprintf("detected NetworkPolicy-enforcing CNI %q (%s)", cni.Name, cni.Details),
	})
}

func (c *Checker) checkIsolation(ctx context.Context, caps APICapabilities, rep *Report) {
	rcs, err := c.probe.RuntimeClasses(ctx)
	if err != nil {
		rep.add(CheckResult{
			Name:        "gvisor-isolation",
			Category:    CategoryIsolation,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     fmt.Sprintf("failed to list RuntimeClasses: %v", err),
			Remediation: "ensure read access to node.k8s.io/v1 RuntimeClasses and enable gVisor (runsc)",
		})
		return
	}
	hasGVisorRC := false
	names := make([]string, 0, len(rcs))
	for _, rc := range rcs {
		names = append(names, rc.Name)
		if rc.Name == "gvisor" || strings.EqualFold(rc.Handler, "runsc") {
			hasGVisorRC = true
		}
	}
	rep.Cluster.RuntimeClasses = names

	if !hasGVisorRC && !caps.HasSubstrateSandboxCfg {
		rep.add(CheckResult{
			Name:        "gvisor-isolation",
			Category:    CategoryIsolation,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     "no gVisor RuntimeClass (handler=runsc) or Agent Substrate SandboxConfig detected; refusing unsandboxed runc",
			Remediation: "enable gVisor (RuntimeClass gvisor / handler runsc) or install Agent Substrate SandboxConfig before deploying",
		})
		return
	}
	rep.add(CheckResult{
		Name:     "gvisor-isolation",
		Category: CategoryIsolation,
		Severity: SeverityOK,
		Required: true,
		Message:  fmt.Sprintf("gVisor isolation available (runtimeClass=%t, substrateSandboxConfig=%t)", hasGVisorRC, caps.HasSubstrateSandboxCfg),
	})
}

func (c *Checker) checkStorage(ctx context.Context, rep *Report) {
	scs, err := c.probe.StorageClasses(ctx)
	if err != nil {
		rep.add(CheckResult{
			Name:        "storage-class",
			Category:    CategoryStorage,
			Severity:    SeverityRemediable,
			Required:    false,
			Message:     fmt.Sprintf("failed to list StorageClasses: %v", err),
			Remediation: "grant read access to storage.k8s.io StorageClasses and configure a default StorageClass",
		})
		return
	}
	names := make([]string, 0, len(scs))
	for _, sc := range scs {
		names = append(names, sc.Name)
		if sc.IsDefault && rep.Cluster.DefaultStorageClass == "" {
			rep.Cluster.DefaultStorageClass = sc.Name
		}
	}
	rep.Cluster.StorageClasses = names

	if len(scs) == 0 || rep.Cluster.DefaultStorageClass == "" {
		rep.add(CheckResult{
			Name:        "storage-class",
			Category:    CategoryStorage,
			Severity:    SeverityRemediable,
			Required:    false,
			Message:     "no default StorageClass configured",
			Remediation: "configure a default StorageClass (storageclass.kubernetes.io/is-default-class=true) for durable persistence",
		})
		return
	}
	rep.add(CheckResult{
		Name:     "storage-class",
		Category: CategoryStorage,
		Severity: SeverityOK,
		Required: false,
		Message:  fmt.Sprintf("default StorageClass %q available", rep.Cluster.DefaultStorageClass),
	})
}

func (c *Checker) checkGatewayAPI(caps APICapabilities, rep *Report) {
	if caps.HasGatewayAPI {
		rep.add(CheckResult{
			Name:     "gateway-api",
			Category: CategoryGatewayAPI,
			Severity: SeverityOK,
			Required: c.opts.RequireGatewayAPI,
			Message:  "gateway.networking.k8s.io/v1 Gateway API is installed",
		})
		return
	}
	if c.opts.RequireGatewayAPI {
		rep.add(CheckResult{
			Name:        "gateway-api",
			Category:    CategoryGatewayAPI,
			Severity:    SeverityBlocking,
			Required:    true,
			Message:     "gateway.networking.k8s.io/v1 Gateway API is required but not installed",
			Remediation: "install pinned Gateway API CRDs (v1) and a GatewayClass controller",
		})
		return
	}
	rep.add(CheckResult{
		Name:     "gateway-api",
		Category: CategoryGatewayAPI,
		Severity: SeverityOK,
		Required: false,
		Message:  "optional gateway.networking.k8s.io/v1 not installed (not required by core architecture)",
	})
}

func (c *Checker) checkPrivileges(ctx context.Context, rep *Report) {
	priv, err := c.probe.PrivilegedInstallAccess(ctx)
	if err != nil {
		rep.add(CheckResult{
			Name:        "privileged-install-access",
			Category:    CategoryPrivileges,
			Severity:    SeverityRemediable,
			Required:    false,
			Message:     fmt.Sprintf("failed to evaluate install RBAC via SelfSubjectAccessReview: %v", err),
			Remediation: "verify RBAC permissions to create CRDs, ClusterRoles, DaemonSets, and Namespaces",
		})
		return
	}
	if !priv.AllAllowed {
		var missing []string
		for _, m := range priv.Missing {
			missing = append(missing, fmt.Sprintf("%s %s", m.Verb, m.Resource))
		}
		rep.add(CheckResult{
			Name:        "privileged-install-access",
			Category:    CategoryPrivileges,
			Severity:    SeverityRemediable,
			Required:    false,
			Message:     fmt.Sprintf("caller lacks cluster-scoped install permissions: %s", strings.Join(missing, ", ")),
			Remediation: "re-run installer with a kubeconfig context that has cluster-admin or CRD/ClusterRole/DaemonSet install RBAC",
		})
		return
	}
	rep.add(CheckResult{
		Name:     "privileged-install-access",
		Category: CategoryPrivileges,
		Severity: SeverityOK,
		Required: false,
		Message:  "caller has required CRD, ClusterRole, DaemonSet, and Namespace install permissions",
	})
}
