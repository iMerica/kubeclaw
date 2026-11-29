package preflight

import (
	"fmt"
	"strings"
	"time"
)

// Severity classifies a preflight check outcome.
type Severity string

const (
	// SeverityOK indicates the check passed (or an optional capability is absent).
	SeverityOK Severity = "ok"
	// SeverityRemediable indicates an actionable prerequisite that can be fixed
	// before or during installation without replacing the cluster.
	SeverityRemediable Severity = "remediable"
	// SeverityBlocking indicates a hard capability or security failure that
	// prevents safe production installation (fail closed).
	SeverityBlocking Severity = "blocking"
)

// Category groups related preflight checks.
type Category string

const (
	CategoryVersion      Category = "version"
	CategoryArchitecture Category = "architecture"
	CategoryCertificates Category = "certificates"
	CategoryCNI          Category = "cni"
	CategoryIsolation    Category = "isolation"
	CategoryStorage      Category = "storage"
	CategoryGatewayAPI   Category = "gateway-api"
	CategoryPrivileges   Category = "privileges"
)

// CheckResult records the outcome of a single read-only preflight check.
type CheckResult struct {
	Name        string   `json:"name"`
	Category    Category `json:"category"`
	Severity    Severity `json:"severity"`
	Required    bool     `json:"required"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation,omitempty"`
}

// ClusterInfo summarizes read-only facts discovered from the target cluster.
type ClusterInfo struct {
	KubernetesVersion   string   `json:"kubernetesVersion"`
	MajorVersion        int      `json:"majorVersion"`
	MinorVersion        int      `json:"minorVersion"`
	NodeCount           int      `json:"nodeCount"`
	Architectures       []string `json:"architectures,omitempty"`
	CNI                 string   `json:"cni,omitempty"`
	CNIEnforcesPolicy   bool     `json:"cniEnforcesPolicy"`
	RuntimeClasses      []string `json:"runtimeClasses,omitempty"`
	SubstrateSandboxCfg bool     `json:"substrateSandboxConfig"`
	StorageClasses      []string `json:"storageClasses,omitempty"`
	DefaultStorageClass string   `json:"defaultStorageClass,omitempty"`
	GatewayAPIPresent   bool     `json:"gatewayAPIPresent"`
}

// Report is the structured output of a read-only production preflight run.
type Report struct {
	Ready      bool          `json:"ready"`
	CheckedAt  time.Time     `json:"checkedAt"`
	Cluster    ClusterInfo   `json:"cluster"`
	Checks     []CheckResult `json:"checks"`
	Blocking   []CheckResult `json:"blocking,omitempty"`
	Remediable []CheckResult `json:"remediable,omitempty"`
}

// Summary returns a concise human-readable summary of the preflight report.
func (r Report) Summary() string {
	var b strings.Builder
	status := "READY"
	if !r.Ready {
		status = "NOT READY"
	}
	fmt.Fprintf(&b, "Production preflight: %s (blocking=%d, remediable=%d, total=%d)\n",
		status, len(r.Blocking), len(r.Remediable), len(r.Checks))
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "  [%s] %s: %s\n", strings.ToUpper(string(c.Severity)), c.Name, c.Message)
		if c.Severity != SeverityOK && c.Remediation != "" {
			fmt.Fprintf(&b, "       remediation: %s\n", c.Remediation)
		}
	}
	return b.String()
}

// Options configures production preflight evaluation thresholds.
type Options struct {
	// MinKubernetesMinor is the minimum Kubernetes 1.x minor version required.
	// Defaults to 34 (certificates.k8s.io/v1beta1 PodCertificateRequest support).
	MinKubernetesMinor int
	// RequireGatewayAPI makes gateway.networking.k8s.io/v1 a blocking requirement.
	// Defaults to false (optional per ADR-014).
	RequireGatewayAPI bool
	// RequirePrivilegedInstall checks RBAC permissions needed to install CRDs,
	// ClusterRoles, DaemonSets, and Namespaces. Defaults to true.
	RequirePrivilegedInstall *bool
	// Now overrides the report timestamp for deterministic testing.
	Now func() time.Time
}

func (o Options) minMinor() int {
	if o.MinKubernetesMinor > 0 {
		return o.MinKubernetesMinor
	}
	return 34
}

func (o Options) requirePrivileged() bool {
	if o.RequirePrivilegedInstall == nil {
		return true
	}
	return *o.RequirePrivilegedInstall
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now().UTC()
	}
	return time.Now().UTC()
}
